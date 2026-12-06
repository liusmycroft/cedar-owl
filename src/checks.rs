use cedar_policy::{Decision, Effect, EntityUid, PolicySet, RequestEnv, Validator};
use cedar_policy_core::validator::ValidatorSchema;

use crate::model::{
    AccessNotGrantedReport, AnalyzerConfig, EnvNoNewAccess, Error, GrantedAccessViolation,
    NoNewAccessReport, PolicyRelationship, RequestEnvSummary, Result,
    validate_config_against_schema,
};
use crate::sa;
use crate::solver::{SymEngine, verify_and_extract_witness_labeled};

/// Check whether `new` grants any access not already granted by `existing`
/// across all schema request environments (`CheckNoNewAccess`), honoring verified
/// single-parent mutual exclusion axioms from `config`.
pub async fn check_no_new_access(
    engine: &mut SymEngine,
    existing: &PolicySet,
    new: &PolicySet,
    config: &AnalyzerConfig,
) -> Result<NoNewAccessReport> {
    validate_config_against_schema(config, engine.schema())?;
    let mut envs = engine.request_envs();
    envs.sort_by_key(|e| RequestEnvSummary::from(e));
    if envs.is_empty() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }

    let validator = Validator::new(engine.schema().clone());
    let mut env_results = Vec::with_capacity(envs.len());

    for env in &envs {
        let vschema: &ValidatorSchema = engine.schema().as_ref();
        if !sa::pset_has_matching_permit(vschema, env, existing)
            && !sa::pset_has_matching_permit(vschema, env, new)
        {
            env_results.push(EnvNoNewAccess {
                env: env.into(),
                relationship: PolicyRelationship::Equivalent,
                existing_implies_new: true,
                new_implies_existing: true,
                new_access_witness: None,
                removed_access_witness: None,
            });
            continue;
        }

        let axioms = sa::single_parent_axioms_for_env_with_validator(
            engine.schema(),
            &validator,
            env,
            &[existing, new],
            config,
        );
        let effective_existing = sa::attach_axioms_to_mask(existing, env, &axioms)?;
        let effective_new = sa::attach_axioms_to_mask(new, env, &axioms)?;

        let c_existing = engine.compile_pset(&effective_existing, env)?;
        let c_new = engine.compile_pset(&effective_new, env)?;

        let (existing_implies_new, removed_access_witness) = match engine
            .check_implies_with_counterexample_opt(&c_existing, &c_new)
            .await?
        {
            None => (true, None),
            Some(sym_env) => (
                false,
                Some(verify_and_extract_witness_labeled(
                    &sym_env,
                    &[
                        ("existing", &effective_existing, Decision::Allow),
                        ("new", &effective_new, Decision::Deny),
                    ],
                )?),
            ),
        };

        let (new_implies_existing, new_access_witness) = match engine
            .check_implies_with_counterexample_opt(&c_new, &c_existing)
            .await?
        {
            None => (true, None),
            Some(sym_env) => (
                false,
                Some(verify_and_extract_witness_labeled(
                    &sym_env,
                    &[
                        ("new", &effective_new, Decision::Allow),
                        ("existing", &effective_existing, Decision::Deny),
                    ],
                )?),
            ),
        };

        let relationship =
            PolicyRelationship::from_implications(existing_implies_new, new_implies_existing);

        env_results.push(EnvNoNewAccess {
            env: env.into(),
            relationship,
            existing_implies_new,
            new_implies_existing,
            new_access_witness,
            removed_access_witness,
        });
    }

    let all_existing_implies_new = env_results.iter().all(|e| e.existing_implies_new);
    let all_new_implies_existing = env_results.iter().all(|e| e.new_implies_existing);
    let relationship =
        PolicyRelationship::from_implications(all_existing_implies_new, all_new_implies_existing);

    Ok(NoNewAccessReport {
        has_new_access: relationship.has_new_access(),
        relationship,
        envs: env_results,
    })
}

/// Check that `policies` grants none of the access specified by `access` across all applicable
/// request environments (`CheckAccessNotGranted` with `--access <FILE>`), honoring verified
/// single-parent mutual exclusion axioms from `config`.
pub async fn check_access_not_granted_pset(
    engine: &mut SymEngine,
    policies: &PolicySet,
    access: &PolicySet,
    target_label: &str,
    config: &AnalyzerConfig,
) -> Result<AccessNotGrantedReport> {
    validate_config_against_schema(config, engine.schema())?;
    if !access.policies().any(|p| p.effect() == Effect::Permit) {
        return Err(Error::InvalidArgs(
            "--access policy set must contain at least one permit rule specifying target access"
                .into(),
        ));
    }

    let mut envs = engine.request_envs();
    envs.sort_by_key(|e| RequestEnvSummary::from(e));
    if envs.is_empty() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }

    let validator = Validator::new(engine.schema().clone());
    let mut checked_envs = Vec::new();
    let mut violations = Vec::new();

    for env in &envs {
        let vschema: &ValidatorSchema = engine.schema().as_ref();
        if !sa::pset_has_matching_permit(vschema, env, access) {
            continue;
        }
        let policies_has_permit = sa::pset_has_matching_permit(vschema, env, policies);

        let axioms = sa::single_parent_axioms_for_env_with_validator(
            engine.schema(),
            &validator,
            env,
            &[policies, access],
            config,
        );
        let effective_access = sa::attach_axioms_to_mask(access, env, &axioms)?;
        let ca = engine.compile_pset(&effective_access, env)?;
        if engine.check_always_denies_opt(&ca).await? {
            continue;
        }

        let env_summary = RequestEnvSummary::from(env);
        checked_envs.push(env_summary.clone());

        if !policies_has_permit {
            continue;
        }

        let cp = engine.compile_pset(policies, env)?;
        if let Some(sym_env) = engine
            .check_disjoint_with_counterexample_opt(&cp, &ca)
            .await?
        {
            let witness = verify_and_extract_witness_labeled(
                &sym_env,
                &[
                    ("policy", policies, Decision::Allow),
                    ("access", access, Decision::Allow),
                ],
            )?;
            violations.push(GrantedAccessViolation {
                env: env_summary,
                witness,
            });
        }
    }

    if checked_envs.is_empty() {
        return Err(Error::InvalidArgs(
            "--access policy set permits no satisfiable requests under the schema and constraints"
                .into(),
        ));
    }

    Ok(AccessNotGrantedReport {
        not_granted: violations.is_empty(),
        target: target_label.to_string(),
        checked_envs,
        violations,
    })
}

/// Check that `policies` grants no request matching `when_expr` across pre-validated
/// `(RequestEnv, base_mask)` pairs.
pub(crate) async fn check_access_not_granted_when_prepared(
    engine: &mut SymEngine,
    policies: &PolicySet,
    when_expr: &str,
    valid_envs: &[(RequestEnv, PolicySet)],
    config: &AnalyzerConfig,
) -> Result<AccessNotGrantedReport> {
    validate_config_against_schema(config, engine.schema())?;
    let validator = Validator::new(engine.schema().clone());
    let mut checked_envs = Vec::with_capacity(valid_envs.len());
    let mut violations = Vec::new();

    for (env, base_mask) in valid_envs {
        let env_summary = RequestEnvSummary::from(env);
        checked_envs.push(env_summary.clone());

        let vschema: &ValidatorSchema = engine.schema().as_ref();
        if !sa::pset_has_matching_permit(vschema, env, policies) {
            continue;
        }

        let axioms = sa::single_parent_axioms_for_env_with_validator(
            engine.schema(),
            &validator,
            env,
            &[policies, base_mask],
            config,
        );
        let effective_mask = if axioms.is_empty() {
            base_mask.clone()
        } else {
            let mut conjuncts = Vec::with_capacity(axioms.len() + 1);
            conjuncts.push(when_expr.to_string());
            conjuncts.extend(axioms);
            sa::build_mask_policy_set(env, &conjuncts)?
        };

        let cm = engine.compile_pset(&effective_mask, env)?;
        if engine.check_always_denies_opt(&cm).await? {
            continue;
        }

        let cp = engine.compile_pset(policies, env)?;
        if let Some(sym_env) = engine
            .check_disjoint_with_counterexample_opt(&cp, &cm)
            .await?
        {
            let witness = verify_and_extract_witness_labeled(
                &sym_env,
                &[
                    ("policy", policies, Decision::Allow),
                    ("access", base_mask, Decision::Allow),
                ],
            )?;
            violations.push(GrantedAccessViolation {
                env: env_summary,
                witness,
            });
        }
    }

    Ok(AccessNotGrantedReport {
        not_granted: violations.is_empty(),
        target: when_expr.to_string(),
        checked_envs,
        violations,
    })
}

/// Check that `policies` grants no request matching `when_expr` across all schema request
/// environments where `when_expr` passes `ValidationMode::Strict` (`CheckAccessNotGranted` with
/// `--when <EXPR>` and optional `--action`), honoring verified single-parent mutual exclusion axioms.
pub async fn check_access_not_granted_when(
    engine: &mut SymEngine,
    policies: &PolicySet,
    when_expr: &str,
    action_filter: Option<&EntityUid>,
    config: &AnalyzerConfig,
) -> Result<AccessNotGrantedReport> {
    validate_config_against_schema(config, engine.schema())?;
    let valid_envs = sa::validate_when_envs(engine.schema(), when_expr, action_filter)?;
    check_access_not_granted_when_prepared(engine, policies, when_expr, &valid_envs, config).await
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::model::{
        DecisionKind, load_policy_set, load_schema, load_schema_str, validate_strict,
    };

    fn fixture_file(group: &str, file: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(group)
            .join(file)
    }

    #[tokio::test]
    async fn zelkova_s3_exam_no_new_access_all_four_relationships() {
        let schema = load_schema(&fixture_file("zelkova_s3_exam", "schema.cedarschema")).unwrap();
        let policy_x = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_x.cedar")).unwrap();
        let policy_y = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_y.cedar")).unwrap();
        let ceiling =
            load_policy_set(&fixture_file("zelkova_s3_exam", "ceiling_vpc.cedar")).unwrap();

        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();

        // X -> Y: MorePermissive (has_new_access = true)
        let x_to_y = check_no_new_access(&mut engine, &policy_x, &policy_y, &cfg)
            .await
            .unwrap();
        assert!(x_to_y.has_new_access);
        assert_eq!(x_to_y.relationship, PolicyRelationship::MorePermissive);
        assert_eq!(x_to_y.envs.len(), 3);
        let get_env = x_to_y
            .envs
            .iter()
            .find(|e| e.env.action == r#"Action::"getObject""#)
            .unwrap();
        assert_eq!(get_env.relationship, PolicyRelationship::MorePermissive);
        assert!(get_env.existing_implies_new);
        assert!(!get_env.new_implies_existing);
        let new_w = get_env.new_access_witness.as_ref().unwrap();
        assert_eq!(new_w.decisions[0].decision, DecisionKind::Allow);
        assert_eq!(new_w.decisions[1].decision, DecisionKind::Deny);
        assert!(get_env.removed_access_witness.is_none());

        // Y -> X: LessPermissive (has_new_access = false)
        let y_to_x = check_no_new_access(&mut engine, &policy_y, &policy_x, &cfg)
            .await
            .unwrap();
        assert!(!y_to_x.has_new_access);
        assert_eq!(y_to_x.relationship, PolicyRelationship::LessPermissive);
        let get_env_rev = y_to_x
            .envs
            .iter()
            .find(|e| e.env.action == r#"Action::"getObject""#)
            .unwrap();
        assert!(get_env_rev.removed_access_witness.is_some());
        assert!(get_env_rev.new_access_witness.is_none());

        // X -> X: Equivalent (has_new_access = false)
        let x_to_x = check_no_new_access(&mut engine, &policy_x, &policy_x, &cfg)
            .await
            .unwrap();
        assert!(!x_to_x.has_new_access);
        assert_eq!(x_to_x.relationship, PolicyRelationship::Equivalent);

        // ceiling_vpc -> Y: Incomparable (Y allows getObject outside vpc-111bbb222, while ceiling allows putObject/listBucket)
        let ceiling_vs_y = check_no_new_access(&mut engine, &ceiling, &policy_y, &cfg)
            .await
            .unwrap();
        assert!(ceiling_vs_y.has_new_access);
        assert_eq!(ceiling_vs_y.relationship, PolicyRelationship::Incomparable);
        let get_ceil = ceiling_vs_y
            .envs
            .iter()
            .find(|e| e.env.action == r#"Action::"getObject""#)
            .unwrap();
        assert!(get_ceil.new_access_witness.is_some());

        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn access_not_granted_collects_all_violating_envs_and_rejects_empty_target() {
        let schema = load_schema_str(
            r#"
            entity User;
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            action "delete" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let policy: PolicySet = r#"
            permit(principal, action == Action::"read", resource);
            permit(principal, action == Action::"delete", resource);
        "#
        .parse()
        .unwrap();
        let forbidden: PolicySet = "permit(principal, action, resource);".parse().unwrap();
        validate_strict(&schema, &policy).unwrap();
        validate_strict(&schema, &forbidden).unwrap();

        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();

        let rep_pset = check_access_not_granted_pset(&mut engine, &policy, &forbidden, "all", &cfg)
            .await
            .unwrap();
        assert!(!rep_pset.not_granted);
        assert_eq!(rep_pset.checked_envs.len(), 2);
        assert_eq!(rep_pset.violations.len(), 2);

        // Empty or forbid-only --access target must be rejected with InvalidArgs.
        let empty_access = PolicySet::new();
        assert!(matches!(
            check_access_not_granted_pset(&mut engine, &policy, &empty_access, "empty", &cfg).await,
            Err(Error::InvalidArgs(_))
        ));
        let forbid_only: PolicySet = "forbid(principal, action, resource);".parse().unwrap();
        assert!(matches!(
            check_access_not_granted_pset(&mut engine, &policy, &forbid_only, "forbid", &cfg).await,
            Err(Error::InvalidArgs(_))
        ));

        let rep_when = check_access_not_granted_when(&mut engine, &policy, "true", None, &cfg)
            .await
            .unwrap();
        assert!(!rep_when.not_granted);
        assert_eq!(rep_when.checked_envs.len(), 2);
        assert_eq!(rep_when.violations.len(), 2);

        let action_delete: EntityUid = r#"Action::"delete""#.parse().unwrap();
        let rep_action =
            check_access_not_granted_when(&mut engine, &policy, "true", Some(&action_delete), &cfg)
                .await
                .unwrap();
        assert!(!rep_action.not_granted);
        assert_eq!(rep_action.checked_envs.len(), 1);
        assert_eq!(rep_action.violations.len(), 1);
        assert_eq!(rep_action.violations[0].env.action, r#"Action::"delete""#);

        engine.close().await.unwrap();
    }
}
