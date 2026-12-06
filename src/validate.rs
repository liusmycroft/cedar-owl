use std::collections::BTreeSet;

use cedar_policy::{
    Authorizer, Decision, Effect, Policy, PolicyId, PolicySet, Schema, ValidationMode, Validator,
};
use cedar_policy_symcc::{CompiledPolicy, CompiledPolicySet};

use crate::model::{
    AnalyzerConfig, DecisionKind, Error, RequestEnvSummary, Result, ValidateFinding,
    ValidateFindingKind, ValidateReport, WitnessDecision, validate_config_against_schema,
};
use crate::sa;
use crate::solver::{
    SymEngine, extract_witness_with_decisions, verify_and_extract_witness_labeled,
};

fn single_policy_set(policy: &Policy) -> Result<PolicySet> {
    let mut pset = PolicySet::new();
    pset.add(policy.clone())
        .map_err(|e| Error::PolicyParse(e.to_string()))?;
    Ok(pset)
}

fn policy_set_without_ids(
    policies: &PolicySet,
    omitted: &BTreeSet<PolicyId>,
    extra_omit: &PolicyId,
) -> Result<PolicySet> {
    let mut pset = PolicySet::new();
    for policy in policies.policies() {
        let id = policy.id();
        if id != extra_omit && !omitted.contains(id) {
            pset.add(policy.clone())
                .map_err(|e| Error::PolicyParse(e.to_string()))?;
        }
    }
    Ok(pset)
}

/// Run `ValidationMode::Strict` once, returning non-fatal warnings on success or a
/// short-circuited `ValidateReport` containing all validation errors and warnings on failure.
pub(crate) fn check_strict_validation_with_warnings(
    schema: &Schema,
    policies: &PolicySet,
) -> std::result::Result<Vec<String>, ValidateReport> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(policies, ValidationMode::Strict);
    let warnings: Vec<String> = result
        .validation_warnings()
        .map(ToString::to_string)
        .collect();
    if result.validation_passed() {
        Ok(warnings)
    } else {
        let findings = result
            .validation_errors()
            .map(|err| ValidateFinding {
                kind: ValidateFindingKind::ValidationError,
                policy_id: None,
                annotation_id: None,
                env: None,
                message: err.to_string(),
                witness: None,
            })
            .collect();
        Err(ValidateReport {
            clean: false,
            findings,
            warnings,
        })
    }
}

/// Run `ValidationMode::Strict` first and return a short-circuited `ValidateReport` if any
/// schema validation errors occur. Returns `None` when strict validation succeeds.
pub fn check_strict_validation(schema: &Schema, policies: &PolicySet) -> Option<ValidateReport> {
    check_strict_validation_with_warnings(schema, policies).err()
}

/// Validate a single Cedar `PolicySet` against the schema and SMT semantic checks
/// (`ValidationError`, `RuntimeError`, `AlwaysDenies`, `AlwaysAllows`, `ImpossibleCondition`,
/// `ShadowedPermit`, `ForbidOverride`), honoring verified single-parent mutual exclusion axioms
/// from `config`.
pub async fn validate_policy(
    engine: &mut SymEngine,
    policies: &PolicySet,
    config: &AnalyzerConfig,
) -> Result<ValidateReport> {
    validate_config_against_schema(config, engine.schema())?;
    // Step 1: strict type validation short-circuit (never compile ill-typed policies).
    let warnings = match check_strict_validation_with_warnings(engine.schema(), policies) {
        Ok(w) => w,
        Err(report) => return Ok(report),
    };
    validate_policy_prevalidated(engine, policies, config, warnings).await
}

pub(crate) async fn validate_policy_prevalidated(
    engine: &mut SymEngine,
    policies: &PolicySet,
    config: &AnalyzerConfig,
    warnings: Vec<String>,
) -> Result<ValidateReport> {
    validate_config_against_schema(config, engine.schema())?;
    let mut envs = engine.request_envs();
    envs.sort_by_key(|e| RequestEnvSummary::from(e));
    if envs.is_empty() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }

    let mut policy_list: Vec<&Policy> = policies.policies().collect();
    policy_list.sort_by_key(|p| {
        let s = p.id().to_string();
        let num = s
            .strip_prefix("policy")
            .and_then(|n| n.parse::<usize>().ok());
        (num, s)
    });

    // Precompile per-env single-parent axioms, effective full policy set, and individual policies.
    let validator = Validator::new(engine.schema().clone());
    let mut axioms_per_env: Vec<Vec<String>> = Vec::with_capacity(envs.len());
    let mut effective_fulls: Vec<PolicySet> = Vec::with_capacity(envs.len());
    let mut cpset_full: Vec<CompiledPolicySet> = Vec::with_capacity(envs.len());
    let mut env_axioms_compiled: Vec<Option<(CompiledPolicySet, CompiledPolicy)>> =
        Vec::with_capacity(envs.len());

    for env in &envs {
        let axioms = sa::single_parent_axioms_for_env_with_validator(
            engine.schema(),
            &validator,
            env,
            &[policies],
            config,
        );
        let effective_full = sa::attach_axioms_to_mask(policies, env, &axioms)?;
        cpset_full.push(engine.compile_pset(&effective_full, env)?);
        let compiled_axiom = if axioms.is_empty() {
            None
        } else {
            let axiom_pset = sa::build_mask_policy_set(env, &axioms)?;
            let axiom_policy = axiom_pset
                .policies()
                .next()
                .expect("synthesized axiom mask has exactly one permit policy");
            let c_ax_pset = engine.compile_pset(&axiom_pset, env)?;
            let c_ax_pol = engine.compile_policy(axiom_policy, env)?;
            Some((c_ax_pset, c_ax_pol))
        };
        axioms_per_env.push(axioms);
        effective_fulls.push(effective_full);
        env_axioms_compiled.push(compiled_axiom);
    }

    let mut cp_policies: Vec<Vec<CompiledPolicy>> = Vec::with_capacity(policy_list.len());
    let mut only_psets: Vec<PolicySet> = Vec::with_capacity(policy_list.len());
    for policy in &policy_list {
        only_psets.push(single_policy_set(policy)?);
        let mut compiled_per_env = Vec::with_capacity(envs.len());
        for env in &envs {
            compiled_per_env.push(engine.compile_policy(policy, env)?);
        }
        cp_policies.push(compiled_per_env);
    }

    let authorizer = Authorizer::new();
    let mut findings = Vec::new();

    // 1. RuntimeError: per policy, per RequestEnv (unconstrained single policy).
    for (p_idx, policy) in policy_list.iter().enumerate() {
        let pid = policy.id().to_string();
        for (env_idx, env) in envs.iter().enumerate() {
            if let Some(sym_env) = engine
                .check_never_errors_with_counterexample_opt(&cp_policies[p_idx][env_idx])
                .await?
            {
                let single_resp = authorizer.is_authorized(
                    &sym_env.request,
                    &only_psets[p_idx],
                    &sym_env.entities,
                );
                let first_err = single_resp
                    .diagnostics()
                    .errors()
                    .next()
                    .map(ToString::to_string)
                    .ok_or_else(|| Error::RuntimeErrorVerification {
                        policy_id: pid.clone(),
                    })?;
                let full_decision = authorizer
                    .is_authorized(&sym_env.request, policies, &sym_env.entities)
                    .decision();
                let witness = extract_witness_with_decisions(
                    &sym_env,
                    vec![
                        WitnessDecision {
                            label: pid.clone(),
                            decision: single_resp.decision().into(),
                        },
                        WitnessDecision {
                            label: "policies".to_string(),
                            decision: full_decision.into(),
                        },
                    ],
                )?;
                findings.push(ValidateFinding {
                    kind: ValidateFindingKind::RuntimeError,
                    policy_id: Some(pid.clone()),
                    annotation_id: policy.annotation("id").map(str::to_string),
                    env: Some(env.into()),
                    message: format!("policy `{pid}` can trigger a runtime error: {first_err}"),
                    witness: Some(witness),
                });
            }
        }
    }

    // 2. AlwaysDenies (across all envs) & 3. AlwaysAllows (per env, under single-parent axioms).
    let mut all_envs_deny = true;
    let mut env_denies_flags: Vec<bool> = Vec::with_capacity(envs.len());
    for (env_idx, env) in envs.iter().enumerate() {
        let env_denies = engine.check_always_denies_opt(&cpset_full[env_idx]).await?;
        env_denies_flags.push(env_denies);
        if !env_denies {
            all_envs_deny = false;
            let env_allows = match &env_axioms_compiled[env_idx] {
                None => engine.check_always_allows_opt(&cpset_full[env_idx]).await?,
                Some((c_ax_pset, _)) => {
                    engine
                        .check_implies_opt(c_ax_pset, &cpset_full[env_idx])
                        .await?
                }
            };
            if env_allows
                && let Some(sym_env) = engine
                    .check_always_denies_with_counterexample_opt(&cpset_full[env_idx])
                    .await?
            {
                let env_summary = RequestEnvSummary::from(env);
                let witness = verify_and_extract_witness_labeled(
                    &sym_env,
                    &[("policies", &effective_fulls[env_idx], Decision::Allow)],
                )?;
                findings.push(ValidateFinding {
                    kind: ValidateFindingKind::AlwaysAllows,
                    policy_id: None,
                    annotation_id: None,
                    env: Some(env_summary.clone()),
                    message: format!(
                        "policy set allows every request in environment {env_summary}"
                    ),
                    witness: Some(witness),
                });
            }
        }
    }
    if all_envs_deny {
        findings.push(ValidateFinding {
            kind: ValidateFindingKind::AlwaysDenies,
            policy_id: None,
            annotation_id: None,
            env: None,
            message: "policy set denies every request across all schema environments".to_string(),
            witness: None,
        });
    }

    // 4. ImpossibleCondition: find matching envs per policy (respecting single-parent axioms).
    let mut matching_envs_by_policy: Vec<Vec<usize>> = Vec::with_capacity(policy_list.len());
    let mut env_has_matching_forbid = vec![false; envs.len()];
    for (p_idx, policy) in policy_list.iter().enumerate() {
        let pid = policy.id().to_string();
        let mut matching_envs = Vec::new();
        for (env_idx, cp) in cp_policies[p_idx].iter().enumerate() {
            let never_matches = match &env_axioms_compiled[env_idx] {
                None => engine.check_never_matches_opt(cp).await?,
                Some((_, c_ax_pol)) => engine.check_matches_disjoint_opt(cp, c_ax_pol).await?,
            };
            if !never_matches {
                matching_envs.push(env_idx);
                if policy.effect() == Effect::Forbid {
                    env_has_matching_forbid[env_idx] = true;
                }
            }
        }
        if matching_envs.is_empty() {
            findings.push(ValidateFinding {
                kind: ValidateFindingKind::ImpossibleCondition,
                policy_id: Some(pid.clone()),
                annotation_id: policy.annotation("id").map(str::to_string),
                env: None,
                message: format!("policy `{pid}` can never match any request"),
                witness: None,
            });
        }
        matching_envs_by_policy.push(matching_envs);
    }

    // 5. ShadowedPermit: scan candidate permits in reverse ID order, maintaining `removed_shadowed`
    // so identical duplicate permits keep the earliest representative and flag only redundant copies.
    let mut removed_shadowed: BTreeSet<PolicyId> = BTreeSet::new();
    let mut shadowed_findings: Vec<ValidateFinding> = Vec::new();

    for p_idx in (0..policy_list.len()).rev() {
        let policy = policy_list[p_idx];
        if policy.effect() != Effect::Permit || matching_envs_by_policy[p_idx].is_empty() {
            continue;
        }
        let pid = policy.id().to_string();
        let pset_without = policy_set_without_ids(policies, &removed_shadowed, policy.id())?;
        let mut shadowed = true;
        for &env_idx in &matching_envs_by_policy[p_idx] {
            if env_denies_flags[env_idx] {
                continue;
            }
            let effective_without =
                sa::attach_axioms_to_mask(&pset_without, &envs[env_idx], &axioms_per_env[env_idx])?;
            let c_without = engine.compile_pset(&effective_without, &envs[env_idx])?;
            if !engine
                .check_equivalent_opt(&cpset_full[env_idx], &c_without)
                .await?
            {
                shadowed = false;
                break;
            }
        }

        if shadowed {
            removed_shadowed.insert(policy.id().clone());
            let witness_env_idx = matching_envs_by_policy[p_idx][0];
            let sym_env_opt = match &env_axioms_compiled[witness_env_idx] {
                None => {
                    engine
                        .check_never_matches_with_counterexample_opt(
                            &cp_policies[p_idx][witness_env_idx],
                        )
                        .await?
                }
                Some((_, c_ax_pol)) => {
                    engine
                        .check_matches_disjoint_with_counterexample_opt(
                            &cp_policies[p_idx][witness_env_idx],
                            c_ax_pol,
                        )
                        .await?
                }
            };
            let witness = if let Some(sym_env) = sym_env_opt {
                let single_dec = authorizer
                    .is_authorized(&sym_env.request, &only_psets[p_idx], &sym_env.entities)
                    .decision();
                if single_dec != Decision::Allow {
                    return Err(Error::WitnessVerification {
                        index: 0,
                        label: pid.clone(),
                        expected: DecisionKind::Allow,
                        actual: single_dec.into(),
                    });
                }
                let full_dec = authorizer
                    .is_authorized(
                        &sym_env.request,
                        &effective_fulls[witness_env_idx],
                        &sym_env.entities,
                    )
                    .decision();
                Some(extract_witness_with_decisions(
                    &sym_env,
                    vec![
                        WitnessDecision {
                            label: pid.clone(),
                            decision: single_dec.into(),
                        },
                        WitnessDecision {
                            label: "policies".to_string(),
                            decision: full_dec.into(),
                        },
                    ],
                )?)
            } else {
                None
            };

            shadowed_findings.push(ValidateFinding {
                kind: ValidateFindingKind::ShadowedPermit,
                policy_id: Some(pid.clone()),
                annotation_id: policy.annotation("id").map(str::to_string),
                env: Some((&envs[witness_env_idx]).into()),
                message: format!(
                    "permit policy `{pid}` has zero effect on the policy set (shadowed or subsumed)"
                ),
                witness,
            });
        }
    }
    shadowed_findings.reverse();
    findings.extend(shadowed_findings);

    // 6. ForbidOverride: live non-shadowed permits partially blocked by at least one forbid.
    if env_has_matching_forbid.iter().any(|&has| has) {
        for (p_idx, policy) in policy_list.iter().enumerate() {
            if policy.effect() != Effect::Permit
                || matching_envs_by_policy[p_idx].is_empty()
                || removed_shadowed.contains(policy.id())
            {
                continue;
            }
            let pid = policy.id().to_string();
            for &env_idx in &matching_envs_by_policy[p_idx] {
                if !env_has_matching_forbid[env_idx] {
                    continue;
                }
                let (effective_only, c_only) = if axioms_per_env[env_idx].is_empty() {
                    (
                        only_psets[p_idx].clone(),
                        cp_policies[p_idx][env_idx]
                            .clone()
                            .into_compiled_policyset(),
                    )
                } else {
                    let eff = sa::attach_axioms_to_mask(
                        &only_psets[p_idx],
                        &envs[env_idx],
                        &axioms_per_env[env_idx],
                    )?;
                    let compiled = engine.compile_pset(&eff, &envs[env_idx])?;
                    (eff, compiled)
                };
                if let Some(sym_env) = engine
                    .check_implies_with_counterexample_opt(&c_only, &cpset_full[env_idx])
                    .await?
                {
                    let env_summary = RequestEnvSummary::from(&envs[env_idx]);
                    let witness = verify_and_extract_witness_labeled(
                        &sym_env,
                        &[
                            (pid.as_str(), &effective_only, Decision::Allow),
                            ("policies", &effective_fulls[env_idx], Decision::Deny),
                        ],
                    )?;
                    findings.push(ValidateFinding {
                        kind: ValidateFindingKind::ForbidOverride,
                        policy_id: Some(pid.clone()),
                        annotation_id: policy.annotation("id").map(str::to_string),
                        env: Some(env_summary.clone()),
                        message: format!(
                            "permit policy `{pid}` is partially overridden by a forbid policy in {env_summary}"
                        ),
                        witness: Some(witness),
                    });
                }
            }
        }
    }

    Ok(ValidateReport {
        clean: findings.is_empty(),
        findings,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::model::{load_policy_set, load_schema, load_schema_str};

    fn fixture_file(group: &str, file: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(group)
            .join(file)
    }

    #[tokio::test]
    async fn lint_defects_all_five_fixtures_detected() {
        let schema = load_schema(&fixture_file("lint_defects", "schema.cedarschema")).unwrap();
        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();

        let cases = [
            (
                "shadowed_permit.cedar",
                ValidateFindingKind::ShadowedPermit,
                true,
            ),
            (
                "impossible_condition.cedar",
                ValidateFindingKind::ImpossibleCondition,
                false,
            ),
            (
                "forbid_override.cedar",
                ValidateFindingKind::ForbidOverride,
                true,
            ),
            (
                "overly_permissive.cedar",
                ValidateFindingKind::AlwaysAllows,
                true,
            ),
            (
                "always_denies.cedar",
                ValidateFindingKind::AlwaysDenies,
                false,
            ),
        ];

        for (file, expected_kind, expect_witness) in cases {
            let pset = load_policy_set(&fixture_file("lint_defects", file)).unwrap();
            let report = validate_policy(&mut engine, &pset, &cfg).await.unwrap();
            assert!(!report.clean, "{file} must not be clean");
            let primary = report
                .findings
                .iter()
                .find(|f| f.kind == expected_kind)
                .unwrap_or_else(|| {
                    panic!(
                        "{file}: expected finding {expected_kind}, got {:?}",
                        report.findings
                    )
                });
            if expect_witness {
                assert!(
                    primary.witness.is_some(),
                    "{file}: expected witness for {expected_kind}"
                );
            }
        }

        // ForbidOverride must NOT falsely emit ShadowedPermit or AlwaysDenies.
        let fo_pset =
            load_policy_set(&fixture_file("lint_defects", "forbid_override.cedar")).unwrap();
        let fo_rep = validate_policy(&mut engine, &fo_pset, &cfg).await.unwrap();
        assert_eq!(fo_rep.findings.len(), 1);
        assert_eq!(fo_rep.findings[0].kind, ValidateFindingKind::ForbidOverride);

        // OverlyPermissive must emit AlwaysAllows for both `read` and `delete`, nothing else.
        let op_pset =
            load_policy_set(&fixture_file("lint_defects", "overly_permissive.cedar")).unwrap();
        let op_rep = validate_policy(&mut engine, &op_pset, &cfg).await.unwrap();
        assert_eq!(op_rep.findings.len(), 2);
        assert!(
            op_rep
                .findings
                .iter()
                .all(|f| f.kind == ValidateFindingKind::AlwaysAllows && f.witness.is_some())
        );

        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn validate_policy_handles_validation_error_runtime_error_subsumed_duplicates_and_clean()
    {
        let schema = load_schema_str(
            r#"
            entity User = {
              org_id: String,
              score: Long,
            };
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();

        // 1. ValidationError short-circuit (ill-typed attribute must never hit SymCC compiler).
        let ill_typed: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { principal.nonexistent == "x" };
        "#
        .parse()
        .unwrap();
        let val_rep = validate_policy(&mut engine, &ill_typed, &cfg)
            .await
            .unwrap();
        assert!(!val_rep.clean);
        assert!(!val_rep.findings.is_empty());
        assert!(
            val_rep
                .findings
                .iter()
                .all(|f| f.kind == ValidateFindingKind::ValidationError)
        );

        // 2. RuntimeError (Long overflow on `principal.score + 1`), for both permit and forbid.
        let overflow: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { principal.score + 1 > 0 };
            forbid(principal, action == Action::"read", resource)
            when { principal.score - 1 < 0 };
        "#
        .parse()
        .unwrap();
        let rt_rep = validate_policy(&mut engine, &overflow, &cfg).await.unwrap();
        assert!(!rt_rep.clean);
        let rt_findings: Vec<_> = rt_rep
            .findings
            .iter()
            .filter(|f| f.kind == ValidateFindingKind::RuntimeError)
            .collect();
        assert_eq!(
            rt_findings.len(),
            2,
            "expected RuntimeError findings for both permit and forbid overflow, got {:?}",
            rt_rep.findings
        );
        assert!(
            rt_findings
                .iter()
                .all(|f| f.policy_id.is_some() && f.witness.is_some())
        );

        // 3. ShadowedPermit subsumed by a broader permit (replay: single=Allow, policies=Allow).
        let subsumed: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { principal.org_id == "o-1" && principal.score > 10 };
            permit(principal, action == Action::"read", resource)
            when { principal.org_id == "o-1" };
        "#
        .parse()
        .unwrap();
        let sub_rep = validate_policy(&mut engine, &subsumed, &cfg).await.unwrap();
        assert!(!sub_rep.clean);
        let sp = sub_rep
            .findings
            .iter()
            .find(|f| f.kind == ValidateFindingKind::ShadowedPermit)
            .expect("expected ShadowedPermit for subsumed permit");
        let w = sp.witness.as_ref().unwrap();
        assert_eq!(w.decisions[0].decision, DecisionKind::Allow);
        assert_eq!(w.decisions[1].decision, DecisionKind::Allow);

        // 4. Duplicate equivalent permits: keep earliest representative (`policy0`), flag only `policy1`.
        let duplicates: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { principal.org_id == "o-1" };
            permit(principal, action == Action::"read", resource)
            when { principal.org_id == "o-1" };
        "#
        .parse()
        .unwrap();
        let dup_rep = validate_policy(&mut engine, &duplicates, &cfg)
            .await
            .unwrap();
        assert!(!dup_rep.clean);
        let dup_shadowed: Vec<_> = dup_rep
            .findings
            .iter()
            .filter(|f| f.kind == ValidateFindingKind::ShadowedPermit)
            .collect();
        assert_eq!(
            dup_shadowed.len(),
            1,
            "duplicate permits must preserve one representative and report exactly 1 ShadowedPermit, got: {:?}",
            dup_rep.findings
        );
        assert_eq!(dup_shadowed[0].policy_id.as_deref(), Some("policy1"));

        // 5. Clean policy set.
        let clean: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { principal.org_id == "o-1" };
        "#
        .parse()
        .unwrap();
        let clean_rep = validate_policy(&mut engine, &clean, &cfg).await.unwrap();
        assert!(clean_rep.clean, "expected clean report, got {clean_rep}");
        assert!(clean_rep.findings.is_empty());

        engine.close().await.unwrap();
    }
}
