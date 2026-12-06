use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cedar_policy::{Authorizer, Decision, Policy, PolicySet, RequestEnv, Schema};
use cedar_policy_symcc::{
    CedarSymCompiler, CompiledPolicy, CompiledPolicySet, CompiledSchema, Env, WellFormedAsserts,
    solver::LocalSolver, term::Term,
};
use tokio::process::Command;

use crate::model::{
    AnalyzerConfig, Error, Result, Witness, WitnessDecision, WitnessEntity,
    validate_config_against_schema,
};

const HOMEBREW_CVC5_FALLBACK: &str = "/opt/homebrew/bin/cvc5";

fn find_in_path_var(binary: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    let path_var = path_var?;
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Pure path resolver used by [`resolve_cvc5_path`] and unit/integration tests without mutating env vars.
pub fn resolve_cvc5_path_with(
    configured: Option<&Path>,
    env_cvc5: Option<&OsStr>,
    env_path: Option<&OsStr>,
    fallback: &Path,
) -> Result<PathBuf> {
    if let Some(path) = configured {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(Error::SolverNotFound(format!(
            "configured cvc5_path does not exist: {}",
            path.display()
        )));
    }

    if let Some(env_val) = env_cvc5.filter(|v| !v.is_empty()) {
        let env_path_buf = PathBuf::from(env_val);
        if env_path_buf.is_file() {
            return Ok(env_path_buf);
        }
        if env_path_buf.components().count() == 1
            && let Some(found) = find_in_path_var(&env_path_buf.to_string_lossy(), env_path)
        {
            return Ok(found);
        }
        return Err(Error::SolverNotFound(format!(
            "CVC5 environment variable points to missing executable: {}",
            env_path_buf.display()
        )));
    }

    if let Some(found) = find_in_path_var("cvc5", env_path) {
        return Ok(found);
    }

    if fallback.is_file() {
        return Ok(fallback.to_path_buf());
    }

    Err(Error::SolverNotFound(format!(
        "checked config.cvc5_path, CVC5 env var, PATH, and {}",
        fallback.display()
    )))
}

/// Resolve the `cvc5` executable path using priority:
/// `config.cvc5_path` -> `CVC5` env var -> `PATH` -> `/opt/homebrew/bin/cvc5`.
pub fn resolve_cvc5_path(configured: Option<&Path>) -> Result<PathBuf> {
    let env_cvc5 = std::env::var_os("CVC5");
    let env_path = std::env::var_os("PATH");
    resolve_cvc5_path_with(
        configured,
        env_cvc5.as_deref(),
        env_path.as_deref(),
        Path::new(HOMEBREW_CVC5_FALLBACK),
    )
}

fn spawn_local_solver(config: &AnalyzerConfig) -> Result<LocalSolver> {
    let path = resolve_cvc5_path(config.cvc5_path.as_deref())?;
    let tlimit_per = format!("--tlimit-per={}", config.solver_timeout_ms);
    let mut cmd = Command::new(&path);
    cmd.kill_on_drop(true).args(["--lang", "smt", &tlimit_per]);
    let solver =
        LocalSolver::from_command(&mut cmd).map_err(cedar_policy_symcc::err::Error::from)?;
    Ok(solver)
}

/// Stateful symbolic verification session backed by a precompiled schema and local `cvc5` process.
pub struct SymEngine {
    compiled_schema: CompiledSchema,
    compiler: CedarSymCompiler<LocalSolver>,
}

impl SymEngine {
    /// Compile `schema` once and start a local `cvc5` solver session configured with `config`.
    pub fn new(schema: &Schema, config: &AnalyzerConfig) -> Result<Self> {
        validate_config_against_schema(config, schema)?;
        let compiled_schema = CompiledSchema::new(schema)?;
        let solver = spawn_local_solver(config)?;
        let compiler = CedarSymCompiler::new(solver)?;
        Ok(Self {
            compiled_schema,
            compiler,
        })
    }

    pub fn schema(&self) -> &Schema {
        self.compiled_schema.schema()
    }

    /// Mutable access to the underlying `CedarSymCompiler` for advanced or low-level queries.
    pub fn compiler_mut(&mut self) -> &mut CedarSymCompiler<LocalSolver> {
        &mut self.compiler
    }

    pub fn request_envs(&self) -> Vec<RequestEnv> {
        self.compiled_schema.schema().request_envs().collect()
    }

    pub fn compile_pset(&self, pset: &PolicySet, env: &RequestEnv) -> Result<CompiledPolicySet> {
        Ok(CompiledPolicySet::compile(
            pset,
            env,
            &self.compiled_schema,
        )?)
    }

    pub fn compile_policy(&self, policy: &Policy, env: &RequestEnv) -> Result<CompiledPolicy> {
        Ok(CompiledPolicy::compile(policy, env, &self.compiled_schema)?)
    }

    // --- Low-level assertion queries ---

    pub async fn check_unsat(&mut self, asserts: &WellFormedAsserts<'_>) -> Result<bool> {
        Ok(self.compiler.check_unsat(asserts).await?)
    }

    /// Check unsatisfiability of `base` combined with extra custom `Term` assertions
    /// (for example, single-parent mutual exclusion axioms or incremental predicates).
    pub async fn check_unsat_with_extra_asserts(
        &mut self,
        base: &WellFormedAsserts<'_>,
        extra: &[Term],
    ) -> Result<bool> {
        if extra.is_empty() {
            return Ok(self.compiler.check_unsat(base).await?);
        }
        let mut terms: Vec<Term> = base.asserts().as_ref().clone();
        terms.extend(extra.iter().cloned());
        Ok(self
            .compiler
            .check_unsat_raw(Arc::new(terms), base.symenv())
            .await?)
    }

    // --- PolicySet-level `_opt` verification queries ---

    pub async fn check_implies_opt(
        &mut self,
        p1: &CompiledPolicySet,
        p2: &CompiledPolicySet,
    ) -> Result<bool> {
        Ok(self.compiler.check_implies_opt(p1, p2).await?)
    }

    pub async fn check_implies_with_counterexample_opt(
        &mut self,
        p1: &CompiledPolicySet,
        p2: &CompiledPolicySet,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_implies_with_counterexample_opt(p1, p2)
            .await?)
    }

    pub async fn check_equivalent_opt(
        &mut self,
        p1: &CompiledPolicySet,
        p2: &CompiledPolicySet,
    ) -> Result<bool> {
        Ok(self.compiler.check_equivalent_opt(p1, p2).await?)
    }

    pub async fn check_disjoint_opt(
        &mut self,
        p1: &CompiledPolicySet,
        p2: &CompiledPolicySet,
    ) -> Result<bool> {
        Ok(self.compiler.check_disjoint_opt(p1, p2).await?)
    }

    pub async fn check_disjoint_with_counterexample_opt(
        &mut self,
        p1: &CompiledPolicySet,
        p2: &CompiledPolicySet,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_disjoint_with_counterexample_opt(p1, p2)
            .await?)
    }

    pub async fn check_always_allows_opt(&mut self, pset: &CompiledPolicySet) -> Result<bool> {
        Ok(self.compiler.check_always_allows_opt(pset).await?)
    }

    pub async fn check_always_denies_opt(&mut self, pset: &CompiledPolicySet) -> Result<bool> {
        Ok(self.compiler.check_always_denies_opt(pset).await?)
    }

    pub async fn check_always_denies_with_counterexample_opt(
        &mut self,
        pset: &CompiledPolicySet,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_always_denies_with_counterexample_opt(pset)
            .await?)
    }

    // --- Single-policy `_opt` verification queries ---

    pub async fn check_never_errors_with_counterexample_opt(
        &mut self,
        policy: &CompiledPolicy,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_never_errors_with_counterexample_opt(policy)
            .await?)
    }

    pub async fn check_never_matches_opt(&mut self, policy: &CompiledPolicy) -> Result<bool> {
        Ok(self.compiler.check_never_matches_opt(policy).await?)
    }

    pub async fn check_never_matches_with_counterexample_opt(
        &mut self,
        policy: &CompiledPolicy,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_never_matches_with_counterexample_opt(policy)
            .await?)
    }

    pub async fn check_matches_disjoint_opt(
        &mut self,
        p1: &CompiledPolicy,
        p2: &CompiledPolicy,
    ) -> Result<bool> {
        Ok(self.compiler.check_matches_disjoint_opt(p1, p2).await?)
    }

    pub async fn check_matches_disjoint_with_counterexample_opt(
        &mut self,
        p1: &CompiledPolicy,
        p2: &CompiledPolicy,
    ) -> Result<Option<Env>> {
        Ok(self
            .compiler
            .check_matches_disjoint_with_counterexample_opt(p1, p2)
            .await?)
    }

    /// Terminate the underlying `cvc5` solver child process cleanly.
    pub async fn close(&mut self) -> Result<()> {
        self.compiler
            .solver_mut()
            .clean_up()
            .await
            .map_err(cedar_policy_symcc::err::Error::from)?;
        Ok(())
    }
}

fn format_entity_ref(value: &serde_json::Value) -> String {
    if let Ok(uid) = cedar_policy::EntityUid::from_json(value.clone()) {
        return uid.to_string();
    }
    if let Some(inner) = value.get("__entity") {
        return format_entity_ref(inner);
    }
    if let (Some(ty), Some(id)) = (
        value.get("type").and_then(|v| v.as_str()),
        value.get("id").and_then(|v| v.as_str()),
    ) {
        return format!("{ty}::{id:?}");
    }
    value.to_string()
}

/// Extract a serializable `Witness` from a concrete `cedar_policy_symcc::Env` with pre-recorded replay decisions.
pub fn extract_witness_with_decisions(
    env: &Env,
    decisions: Vec<WitnessDecision>,
) -> Result<Witness> {
    let principal = env
        .request
        .principal()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<unknown>".to_string());
    let action = env
        .request
        .action()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<unknown>".to_string());
    let resource = env
        .request
        .resource()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<unknown>".to_string());
    let context = match env.request.context() {
        Some(ctx) => ctx
            .to_json_value()
            .map_err(|e| Error::Serialization(e.to_string()))?,
        None => serde_json::json!({}),
    };

    let mut entities = Vec::new();
    for entity in env.entities.iter() {
        let json = entity
            .to_json_value()
            .map_err(|e| Error::Serialization(e.to_string()))?;
        let attrs = json
            .get("attrs")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let mut parents: Vec<String> = json
            .get("parents")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(format_entity_ref).collect())
            .unwrap_or_default();
        parents.sort();
        let tags = json
            .get("tags")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        entities.push(WitnessEntity {
            uid: entity.uid().to_string(),
            attrs,
            parents,
            tags,
        });
    }
    entities.sort_by(|a, b| a.uid.cmp(&b.uid));

    Ok(Witness {
        principal,
        action,
        resource,
        context,
        entities,
        decisions,
    })
}

fn verify_and_extract_witness_iter<'a, S: AsRef<str>>(
    env: &Env,
    checks: impl IntoIterator<Item = (S, &'a PolicySet, Decision)>,
) -> Result<Witness> {
    let authorizer = Authorizer::new();
    let mut decisions = Vec::new();

    for (index, (label, pset, expected)) in checks.into_iter().enumerate() {
        let label_str = label.as_ref();
        let actual = authorizer
            .is_authorized(&env.request, pset, &env.entities)
            .decision();
        if actual != expected {
            return Err(Error::WitnessVerification {
                index,
                label: label_str.to_string(),
                expected: expected.into(),
                actual: actual.into(),
            });
        }
        decisions.push(WitnessDecision {
            label: label_str.to_string(),
            decision: actual.into(),
        });
    }

    extract_witness_with_decisions(env, decisions)
}

/// Replay `env` through `cedar_policy::Authorizer` against each `(policy_set, expected_decision)` pair
/// and extract a serializable `Witness`. Fails if any replayed decision mismatches the expectation.
pub fn verify_and_extract_witness(env: &Env, checks: &[(&PolicySet, Decision)]) -> Result<Witness> {
    verify_and_extract_witness_iter(
        env,
        checks
            .iter()
            .enumerate()
            .map(|(i, (pset, dec))| (format!("policy_{i}"), *pset, *dec)),
    )
}

/// Same as [`verify_and_extract_witness`], with human-readable labels for each policy set check.
pub fn verify_and_extract_witness_labeled<S: AsRef<str>>(
    env: &Env,
    checks: &[(S, &PolicySet, Decision)],
) -> Result<Witness> {
    verify_and_extract_witness_iter(
        env,
        checks
            .iter()
            .map(|(label, pset, dec)| (label.as_ref(), *pset, *dec)),
    )
}
