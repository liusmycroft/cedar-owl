use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use cedar_policy::{Decision, PolicySet, RequestEnv, Schema, ValidationMode, Validator};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse schema: {0}")]
    SchemaParse(String),

    #[error("failed to parse policy set: {0}")]
    PolicyParse(String),

    #[error("strict schema validation failed ({} error(s)):\n{}", errors.len(), errors.join("\n"))]
    Validation { errors: Vec<String> },

    #[error("failed to parse analyzer config: {0}")]
    ConfigParse(String),

    #[error("invalid CLI arguments: {0}")]
    InvalidArgs(String),

    #[error("cvc5 executable not found: {0}")]
    SolverNotFound(String),

    #[error("symbolic verification error: {0}")]
    Symcc(#[source] Box<cedar_policy_symcc::err::Error>),

    #[error("failed to serialize counterexample data: {0}")]
    Serialization(String),

    #[error(
        "counterexample verification failed at check #{index} ({label}): expected {expected}, got {actual}"
    )]
    WitnessVerification {
        index: usize,
        label: String,
        expected: DecisionKind,
        actual: DecisionKind,
    },

    #[error("runtime error counterexample produced no evaluation error for policy `{policy_id}`")]
    RuntimeErrorVerification { policy_id: String },
}

impl Error {
    /// Returns `true` when the underlying SMT solver returned `unknown` (for example, on a `--tlimit-per` timeout).
    pub fn is_solver_unknown(&self) -> bool {
        matches!(
            self,
            Self::Symcc(inner)
                if matches!(inner.as_ref(), cedar_policy_symcc::err::Error::SolverUnknown)
        )
    }
}

impl From<cedar_policy_symcc::err::Error> for Error {
    fn from(err: cedar_policy_symcc::err::Error) -> Self {
        Self::Symcc(Box::new(err))
    }
}

/// Analyzer configuration loaded from JSON or defaulted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalyzerConfig {
    pub focus_dims: Option<Vec<String>>,
    pub single_parent_types: Vec<String>,
    pub max_dims: usize,
    pub max_queries: usize,
    pub solver_timeout_ms: u64,
    pub cvc5_path: Option<PathBuf>,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            focus_dims: None,
            single_parent_types: Vec::new(),
            max_dims: 8,
            max_queries: 512,
            solver_timeout_ms: 60_000,
            cvc5_path: None,
        }
    }
}

/// Load a Cedar schema from `.cedarschema` (human-readable) or `.json` file.
pub fn load_schema(path: &Path) -> Result<Schema> {
    let content = fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let hint = match path.extension().and_then(|s| s.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("json") => Some(true),
        Some(ext) if ext.eq_ignore_ascii_case("cedarschema") => Some(false),
        _ => None,
    };
    load_schema_str(&content, hint)
}

/// Parse a Cedar schema from string, auto-detecting JSON vs human-readable Cedar schema if `is_json` is `None`.
pub fn load_schema_str(content: &str, is_json: Option<bool>) -> Result<Schema> {
    let use_json = is_json.unwrap_or_else(|| content.trim_start().starts_with('{'));
    if use_json {
        Schema::from_json_str(content).map_err(|e| Error::SchemaParse(e.to_string()))
    } else {
        let (schema, _warnings) =
            Schema::from_cedarschema_str(content).map_err(|e| Error::SchemaParse(e.to_string()))?;
        Ok(schema)
    }
}

/// Parse a Cedar policy set string and reject unlinked policy templates (`?principal` / `?resource`).
pub fn parse_static_policy_set(content: &str) -> Result<PolicySet> {
    let pset = content
        .parse::<PolicySet>()
        .map_err(|e| Error::PolicyParse(e.to_string()))?;
    if pset.templates().next().is_some() {
        return Err(Error::PolicyParse(
            "unlinked policy templates (?principal / ?resource) are not supported; instantiate template links first"
                .into(),
        ));
    }
    Ok(pset)
}

/// Load a Cedar `.cedar` policy set from disk, rejecting unlinked policy templates.
pub fn load_policy_set(path: &Path) -> Result<PolicySet> {
    let content = fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_static_policy_set(&content)
}

/// Validate a `PolicySet` against a `Schema` in `ValidationMode::Strict`.
/// Returns any non-fatal validation warnings on success.
pub fn validate_strict(schema: &Schema, policies: &PolicySet) -> Result<Vec<String>> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(policies, ValidationMode::Strict);
    if !result.validation_passed() {
        let errors = result
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(Error::Validation { errors });
    }
    let warnings = result
        .validation_warnings()
        .map(ToString::to_string)
        .collect();
    Ok(warnings)
}

/// Load `AnalyzerConfig` from an optional JSON file, falling back to defaults.
pub fn load_config(path: Option<&Path>) -> Result<AnalyzerConfig> {
    match path {
        Some(p) => {
            let content = fs::read_to_string(p).map_err(|source| Error::Io {
                path: p.to_path_buf(),
                source,
            })?;
            serde_json::from_str(&content).map_err(|e| Error::ConfigParse(e.to_string()))
        }
        None => Ok(AnalyzerConfig::default()),
    }
}

/// Validate `config` values against `schema` (timeout bounds and declared `single_parent_types`).
pub fn validate_config_against_schema(config: &AnalyzerConfig, schema: &Schema) -> Result<()> {
    if config.solver_timeout_ms == 0 {
        return Err(Error::ConfigParse("solver_timeout_ms must be >= 1".into()));
    }
    if config.single_parent_types.is_empty() {
        return Ok(());
    }
    let known: BTreeSet<String> = schema.entity_types().map(ToString::to_string).collect();
    for ty in &config.single_parent_types {
        if !known.contains(ty) {
            let suffix = format!("::{ty}");
            let qualified: Vec<&str> = known
                .iter()
                .filter(|k| k.ends_with(&suffix))
                .map(String::as_str)
                .collect();
            if !qualified.is_empty() {
                return Err(Error::ConfigParse(format!(
                    "single_parent_types entry `{ty}` does not match any schema entity type; use a fully qualified name such as {}",
                    qualified.join(", ")
                )));
            }
            return Err(Error::ConfigParse(format!(
                "single_parent_types entry `{ty}` does not exist in schema"
            )));
        }
    }
    Ok(())
}

/// Serializable authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionKind {
    Allow,
    Deny,
}

impl From<Decision> for DecisionKind {
    fn from(value: Decision) -> Self {
        match value {
            Decision::Allow => Self::Allow,
            Decision::Deny => Self::Deny,
        }
    }
}

impl fmt::Display for DecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("Allow"),
            Self::Deny => f.write_str("Deny"),
        }
    }
}

/// Serializable summary of a Cedar `RequestEnv` triple `(principal_type, action, resource_type)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RequestEnvSummary {
    pub principal: String,
    pub action: String,
    pub resource: String,
}

impl From<&RequestEnv> for RequestEnvSummary {
    fn from(env: &RequestEnv) -> Self {
        Self {
            principal: env.principal().to_string(),
            action: env.action().to_string(),
            resource: env.resource().to_string(),
        }
    }
}

impl fmt::Display for RequestEnvSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "({}, {}, {})",
            self.principal, self.action, self.resource
        )
    }
}

/// Compact entity representation in a concrete counterexample witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessEntity {
    pub uid: String,
    pub attrs: serde_json::Value,
    pub parents: Vec<String>,
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub tags: serde_json::Map<String, serde_json::Value>,
}

/// Recorded `Authorizer` replay verdict for a policy set in a witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessDecision {
    pub label: String,
    pub decision: DecisionKind,
}

/// Concrete, Authorizer-verified counterexample extracted from a `cedar_policy_symcc::Env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub context: serde_json::Value,
    pub entities: Vec<WitnessEntity>,
    pub decisions: Vec<WitnessDecision>,
}

impl fmt::Display for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "  request: principal={}, action={}, resource={}",
            self.principal, self.action, self.resource
        )?;
        writeln!(f, "  context: {}", self.context)?;
        if !self.entities.is_empty() {
            writeln!(f, "  entities:")?;
            for entity in &self.entities {
                if entity.tags.is_empty() {
                    writeln!(
                        f,
                        "    - {} attrs={} parents={:?}",
                        entity.uid, entity.attrs, entity.parents
                    )?;
                } else {
                    writeln!(
                        f,
                        "    - {} attrs={} parents={:?} tags={}",
                        entity.uid,
                        entity.attrs,
                        entity.parents,
                        serde_json::Value::Object(entity.tags.clone())
                    )?;
                }
            }
        }
        if !self.decisions.is_empty() {
            let summary: Vec<String> = self
                .decisions
                .iter()
                .map(|d| format!("{}={}", d.label, d.decision))
                .collect();
            writeln!(f, "  replay: {}", summary.join(", "))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Module A: Stratified Abstraction (SA) reports
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub predicates: BTreeMap<String, String>,
    pub approximate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self
            .predicates
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        write!(f, "[{}]", parts.join(", "))?;
        if self.approximate {
            write!(f, " (approx)")?;
        }
        if let Some(note) = &self.note {
            write!(f, " -- {note}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSummary {
    pub env: RequestEnvSummary,
    pub dimensions: Vec<String>,
    pub findings: Vec<Finding>,
    pub queries_used: usize,
    pub truncated: bool,
}

impl fmt::Display for EnvSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Env {} (dims={}, findings={}, queries={}{})",
            self.env,
            self.dimensions.len(),
            self.findings.len(),
            self.queries_used,
            if self.truncated { ", truncated" } else { "" }
        )?;
        for (idx, finding) in self.findings.iter().enumerate() {
            writeln!(f, "  F{}: {}", idx + 1, finding)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryReport {
    pub envs: Vec<EnvSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_ceiling: Option<String>,
}

impl fmt::Display for SummaryReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for env in &self.envs {
            write!(f, "{env}")?;
        }
        if let Some(ceiling) = &self.exported_ceiling {
            writeln!(f, "Exported ceiling:\n{ceiling}")?;
        }
        Ok(())
    }
}

/// Serializable node in a single SA predicate lattice dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatticeNodeTrace {
    pub id: usize,
    pub label: String,
    pub reduce_expr: String,
    #[serde(default)]
    pub parent_id: Option<usize>,
    pub children_ids: Vec<usize>,
}

/// Serializable predicate lattice for one SA dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DimensionTrace {
    pub key: String,
    pub kind: String,
    pub priority: String,
    pub nodes: Vec<LatticeNodeTrace>,
}

/// Single recorded step during SA BFS exploration for one `RequestEnv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BfsStepTrace {
    pub step: usize,
    pub kind: String,
    pub state: BTreeMap<String, String>,
    #[serde(default)]
    pub reduce_expr: Option<String>,
    pub outcome: String,
    pub enqueued_children: Vec<BTreeMap<String, String>>,
    pub pruned_children: Vec<BTreeMap<String, String>>,
}

/// Complete SA execution trace for one `RequestEnv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvTrace {
    pub env: RequestEnvSummary,
    pub dimensions: Vec<DimensionTrace>,
    pub single_parent_axioms: Vec<String>,
    pub total_state_space: u128,
    pub steps: Vec<BfsStepTrace>,
    pub findings: Vec<Finding>,
    pub queries_used: usize,
    pub truncated: bool,
}

/// Complete SA execution trace across all schema request environments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaTraceReport {
    pub envs: Vec<EnvTrace>,
}

// ---------------------------------------------------------------------------
// CheckNoNewAccess reports (policy diff & ceiling guardrail)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyRelationship {
    Equivalent,
    LessPermissive,
    MorePermissive,
    Incomparable,
}

impl PolicyRelationship {
    /// Derive relationship from `(existing => new, new => existing)`.
    pub fn from_implications(existing_implies_new: bool, new_implies_existing: bool) -> Self {
        match (existing_implies_new, new_implies_existing) {
            (true, true) => Self::Equivalent,
            (false, true) => Self::LessPermissive,
            (true, false) => Self::MorePermissive,
            (false, false) => Self::Incomparable,
        }
    }

    /// Returns `true` iff `new` permits at least one request denied by `existing`.
    pub fn has_new_access(self) -> bool {
        matches!(self, Self::MorePermissive | Self::Incomparable)
    }
}

impl fmt::Display for PolicyRelationship {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Equivalent => f.write_str("Equivalent"),
            Self::LessPermissive => f.write_str("LessPermissive"),
            Self::MorePermissive => f.write_str("MorePermissive"),
            Self::Incomparable => f.write_str("Incomparable"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvNoNewAccess {
    pub env: RequestEnvSummary,
    pub relationship: PolicyRelationship,
    pub existing_implies_new: bool,
    pub new_implies_existing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_access_witness: Option<Witness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_access_witness: Option<Witness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoNewAccessReport {
    pub has_new_access: bool,
    pub relationship: PolicyRelationship,
    pub envs: Vec<EnvNoNewAccess>,
}

impl fmt::Display for NoNewAccessReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "CheckNoNewAccess: {} ({})",
            if self.has_new_access { "FAIL" } else { "PASS" },
            self.relationship
        )?;
        for env in &self.envs {
            writeln!(f, "- {}: {}", env.env, env.relationship)?;
            if let Some(w) = &env.new_access_witness {
                writeln!(f, "  new access witness:")?;
                write!(f, "{w}")?;
            }
            if let Some(w) = &env.removed_access_witness {
                writeln!(f, "  removed access witness:")?;
                write!(f, "{w}")?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CheckAccessNotGranted reports (disjointness against policy file or --when)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedAccessViolation {
    pub env: RequestEnvSummary,
    pub witness: Witness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessNotGrantedReport {
    pub not_granted: bool,
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_envs: Vec<RequestEnvSummary>,
    pub violations: Vec<GrantedAccessViolation>,
}

impl fmt::Display for AccessNotGrantedReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "CheckAccessNotGranted [{}]: {}",
            self.target,
            if self.not_granted { "PASS" } else { "FAIL" }
        )?;
        if !self.checked_envs.is_empty() {
            let envs: Vec<String> = self.checked_envs.iter().map(ToString::to_string).collect();
            writeln!(f, "  checked_envs ({}): {}", envs.len(), envs.join(", "))?;
        }
        for v in &self.violations {
            writeln!(f, "- {}:", v.env)?;
            write!(f, "{}", v.witness)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ValidatePolicy reports (strict validation + SMT semantic defect checks)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidateFindingKind {
    ValidationError,
    RuntimeError,
    AlwaysDenies,
    AlwaysAllows,
    ImpossibleCondition,
    ShadowedPermit,
    ForbidOverride,
}

impl fmt::Display for ValidateFindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::ValidationError => "ValidationError",
            Self::RuntimeError => "RuntimeError",
            Self::AlwaysDenies => "AlwaysDenies",
            Self::AlwaysAllows => "AlwaysAllows",
            Self::ImpossibleCondition => "ImpossibleCondition",
            Self::ShadowedPermit => "ShadowedPermit",
            Self::ForbidOverride => "ForbidOverride",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateFinding {
    pub kind: ValidateFindingKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<RequestEnvSummary>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
}

impl fmt::Display for ValidateFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.kind)?;
        if let Some(pid) = &self.policy_id {
            write!(f, " policy={pid}")?;
        }
        if let Some(ann) = &self.annotation_id {
            write!(f, " (@id=\"{ann}\")")?;
        }
        if let Some(env) = &self.env {
            write!(f, " env={env}")?;
        }
        writeln!(f, ": {}", self.message)?;
        if let Some(w) = &self.witness {
            write!(f, "{w}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidateReport {
    pub clean: bool,
    pub findings: Vec<ValidateFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl fmt::Display for ValidateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.clean {
            writeln!(f, "ValidatePolicy: PASS (0 findings)")?;
        } else {
            writeln!(
                f,
                "ValidatePolicy: FAIL ({} finding(s))",
                self.findings.len()
            )?;
            for finding in &self.findings {
                write!(f, "- {finding}")?;
            }
        }
        for warning in &self.warnings {
            writeln!(f, "warning: {warning}")?;
        }
        Ok(())
    }
}
