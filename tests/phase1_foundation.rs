use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant};

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityUid, PolicySet, Request,
};
use cedar_policy_symcc::{
    disjoint_asserts, never_matches_asserts, term_factory as factory, type_abbrevs::Attr,
};
use clap::Parser;

use cedar_owl::cli::{Cli, Command, OutputFormat, build_mask_from_when};
use cedar_owl::{
    AnalyzerConfig, DecisionKind, Error, PolicyRelationship, SymEngine, load_policy_set,
    load_schema, load_schema_str, resolve_cvc5_path, resolve_cvc5_path_with, validate_strict,
    verify_and_extract_witness, verify_and_extract_witness_labeled,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn fixture_file(group: &str, file: &str) -> PathBuf {
    fixtures_root().join(group).join(file)
}

#[test]
fn load_and_strict_validate_all_five_fixture_groups() {
    let groups: &[(&str, &[&str])] = &[
        ("cav2020_fig1", &["policies.cedar"]),
        (
            "zelkova_s3_exam",
            &["policy_x.cedar", "policy_y.cedar", "ceiling_vpc.cedar"],
        ),
        ("dag_multi_group", &["policies.cedar"]),
        ("cidr_hierarchy", &["policies.cedar"]),
        (
            "lint_defects",
            &[
                "shadowed_permit.cedar",
                "impossible_condition.cedar",
                "forbid_override.cedar",
                "overly_permissive.cedar",
                "always_denies.cedar",
            ],
        ),
    ];

    for (group, policy_files) in groups {
        let schema_path = fixture_file(group, "schema.cedarschema");
        let schema = load_schema(&schema_path)
            .unwrap_or_else(|e| panic!("failed to load schema for {group}: {e}"));
        let envs: Vec<_> = schema.request_envs().collect();
        assert!(
            !envs.is_empty(),
            "fixture {group} schema should produce at least one RequestEnv"
        );

        for policy_file in *policy_files {
            let policy_path = fixture_file(group, policy_file);
            let pset = load_policy_set(&policy_path)
                .unwrap_or_else(|e| panic!("failed to parse {group}/{policy_file}: {e}"));
            let warnings = validate_strict(&schema, &pset).unwrap_or_else(|e| {
                panic!("strict validation failed for {group}/{policy_file}: {e}")
            });
            assert!(
                warnings.is_empty(),
                "expected zero strict validation warnings for {group}/{policy_file}, got: {warnings:?}"
            );
        }
    }
}

#[test]
fn json_schema_config_and_cli_contract() {
    let json_schema = r#"{
      "": {
        "entityTypes": { "User": {}, "Doc": {} },
        "actions": {
          "view": {
            "appliesTo": { "principalTypes": ["User"], "resourceTypes": ["Doc"] }
          }
        }
      }
    }"#;
    let schema = load_schema_str(json_schema, None).expect("auto-detect JSON schema");
    assert_eq!(schema.request_envs().count(), 1);

    let cfg: AnalyzerConfig =
        serde_json::from_str(r#"{"max_dims": 4, "solver_timeout_ms": 15000}"#)
            .expect("partial JSON config uses defaults");
    assert_eq!(cfg.max_dims, 4);
    assert_eq!(cfg.max_queries, 512);
    assert_eq!(cfg.solver_timeout_ms, 15_000);
    assert!(cfg.focus_dims.is_none());
    assert!(cfg.single_parent_types.is_empty());

    // Unknown config key must be rejected by deny_unknown_fields.
    let bad_cfg: std::result::Result<AnalyzerConfig, _> =
        serde_json::from_str(r#"{"single_parent_type": ["Org"]}"#);
    assert!(bad_cfg.is_err(), "unknown config keys must fail parsing");

    // Unlinked policy template (?principal / ?resource) must be rejected.
    let tmpl = cedar_owl::parse_static_policy_set(
        r#"permit(principal == ?principal, action == Action::"view", resource);"#,
    );
    assert!(
        matches!(tmpl, Err(Error::PolicyParse(_))),
        "unlinked policy templates must be rejected"
    );

    assert_eq!(
        PolicyRelationship::from_implications(true, true),
        PolicyRelationship::Equivalent
    );
    assert!(!PolicyRelationship::Equivalent.has_new_access());
    assert_eq!(
        PolicyRelationship::from_implications(true, false),
        PolicyRelationship::MorePermissive
    );
    assert!(PolicyRelationship::MorePermissive.has_new_access());
    assert_eq!(
        PolicyRelationship::from_implications(false, true),
        PolicyRelationship::LessPermissive
    );
    assert!(!PolicyRelationship::LessPermissive.has_new_access());
    assert_eq!(
        PolicyRelationship::from_implications(false, false),
        PolicyRelationship::Incomparable
    );
    assert!(PolicyRelationship::Incomparable.has_new_access());

    let cli = Cli::try_parse_from([
        "cedar-owl",
        "findings",
        "--schema",
        "schema.cedarschema",
        "--policy",
        "policies.cedar",
        "--export-ceiling",
        "ceiling.cedar",
        "--format",
        "json",
    ])
    .expect("parse findings CLI");
    assert_eq!(cli.format, OutputFormat::Json);
    assert!(matches!(cli.command, Command::Findings(_)));

    let cli_global_before = Cli::try_parse_from([
        "cedar-owl",
        "--schema",
        "schema.cedarschema",
        "check-no-new-access",
        "--existing",
        "old.cedar",
        "--new",
        "new.cedar",
    ])
    .expect("parse check-no-new-access with leading global --schema");
    assert!(matches!(
        cli_global_before.command,
        Command::CheckNoNewAccess(_)
    ));

    let cli_validate = Cli::try_parse_from([
        "cedar-owl",
        "--schema",
        "schema.cedarschema",
        "validate-policy",
        "--policy",
        "p.cedar",
    ])
    .expect("parse validate-policy CLI");
    assert!(matches!(cli_validate.command, Command::ValidatePolicy(_)));

    // CheckAccessNotGranted CLI mutual exclusion & required group checks.
    assert!(
        Cli::try_parse_from([
            "cedar-owl",
            "--schema",
            "s",
            "check-access-not-granted",
            "--policy",
            "p",
        ])
        .is_err(),
        "check-access-not-granted without --access or --when must fail"
    );
    assert!(
        Cli::try_parse_from([
            "cedar-owl",
            "--schema",
            "s",
            "check-access-not-granted",
            "--policy",
            "p",
            "--access",
            "a.cedar",
            "--when",
            "true",
        ])
        .is_err(),
        "check-access-not-granted with both --access and --when must fail"
    );
    assert!(
        Cli::try_parse_from([
            "cedar-owl",
            "--schema",
            "s",
            "check-access-not-granted",
            "--policy",
            "p",
            "--access",
            "a.cedar",
            "--action",
            r#"Action::"read""#,
        ])
        .is_err(),
        "check-access-not-granted --action must conflict with --access"
    );
    assert!(
        Cli::try_parse_from([
            "cedar-owl",
            "--schema",
            "s",
            "check-access-not-granted",
            "--policy",
            "p",
            "--when",
            r#"context.src_vpc == "vpc-a""#,
            "--action",
            r#"Action::"read""#,
        ])
        .is_ok(),
        "check-access-not-granted with --when and --action must succeed"
    );

    // Mask synthesis single-permit enforcement and injection rejection.
    let valid_mask =
        build_mask_from_when(r#"context.src_vpc == "vpc-a""#, Some(r#"Action::"read""#))
            .expect("valid single-permit mask");
    let mask_policies: Vec<_> = valid_mask.policies().collect();
    assert_eq!(mask_policies.len(), 1);
    assert_eq!(mask_policies[0].effect(), Effect::Permit);

    assert!(
        build_mask_from_when(
            "true }; forbid(principal, action, resource) when { true",
            None
        )
        .is_err(),
        "multi-policy injection via --when must be rejected"
    );
    assert!(
        build_mask_from_when(
            "true }; permit(principal, action, resource) when { true",
            None
        )
        .is_err(),
        "duplicate permit injection via --when must be rejected"
    );
    assert!(
        build_mask_from_when(
            "true",
            Some(r#"Action::"read", resource); forbid(principal, action, resource"#)
        )
        .is_err(),
        "injection via --action must be rejected"
    );

    // Error::is_solver_unknown helper.
    let unknown_err: Error = cedar_policy_symcc::err::Error::SolverUnknown.into();
    assert!(unknown_err.is_solver_unknown());
    assert!(!Error::InvalidArgs("bad".into()).is_solver_unknown());

    let cvc5 = resolve_cvc5_path(None).expect("cvc5 should be resolvable on this host");
    assert!(cvc5.is_file());
    let missing = resolve_cvc5_path(Some(Path::new("/nonexistent/cvc5-binary")));
    assert!(matches!(missing, Err(Error::SolverNotFound(_))));
}

#[test]
fn resolve_cvc5_path_priority_and_empty_env_fallback() {
    let real_cvc5 = resolve_cvc5_path(None).expect("host cvc5 must exist");
    let real_dir = real_cvc5.parent().expect("cvc5 parent directory");
    let bogus_fallback = Path::new("/nonexistent/fallback/cvc5");

    // 1. Explicit configured path wins over everything else.
    let resolved = resolve_cvc5_path_with(
        Some(&real_cvc5),
        Some(OsStr::new("/nonexistent/env/cvc5")),
        None,
        bogus_fallback,
    )
    .unwrap();
    assert_eq!(resolved, real_cvc5);

    // 2. Empty `CVC5=""` is ignored and falls back to `PATH`.
    let resolved_path = resolve_cvc5_path_with(
        None,
        Some(OsStr::new("")),
        Some(real_dir.as_os_str()),
        bogus_fallback,
    )
    .unwrap();
    assert_eq!(resolved_path, real_cvc5);

    // 3. Empty `CVC5=""` with empty `PATH` falls back to the fallback path.
    let resolved_fallback =
        resolve_cvc5_path_with(None, Some(OsStr::new("")), Some(OsStr::new("")), &real_cvc5)
            .unwrap();
    assert_eq!(resolved_fallback, real_cvc5);

    // 4. All sources missing returns SolverNotFound.
    let err = resolve_cvc5_path_with(
        None,
        Some(OsStr::new("")),
        Some(OsStr::new("/nonexistent/bin")),
        bogus_fallback,
    );
    assert!(matches!(err, Err(Error::SolverNotFound(_))));
}

#[tokio::test]
async fn zelkova_s3_exam_implies_diff_and_ceiling_violation() {
    let schema = load_schema(&fixture_file("zelkova_s3_exam", "schema.cedarschema")).unwrap();
    let policy_x = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_x.cedar")).unwrap();
    let policy_y = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_y.cedar")).unwrap();
    let ceiling = load_policy_set(&fixture_file("zelkova_s3_exam", "ceiling_vpc.cedar")).unwrap();

    let mut engine = SymEngine::new(&schema, &AnalyzerConfig::default()).unwrap();
    let envs = engine.request_envs();
    assert_eq!(envs.len(), 3);

    let mut y_implies_x_all = true;
    let mut diff_witness = None;
    let mut ceiling_witness = None;

    for env in &envs {
        let cx = engine.compile_pset(&policy_x, env).unwrap();
        let cy = engine.compile_pset(&policy_y, env).unwrap();
        let cc = engine.compile_pset(&ceiling, env).unwrap();

        assert!(
            engine.check_implies_opt(&cx, &cy).await.unwrap(),
            "policy_x must imply policy_y in env ({}, {}, {})",
            env.principal(),
            env.action(),
            env.resource()
        );

        if let Some(cex) = engine
            .check_implies_with_counterexample_opt(&cy, &cx)
            .await
            .unwrap()
        {
            y_implies_x_all = false;
            let witness = verify_and_extract_witness(
                &cex,
                &[(&policy_y, Decision::Allow), (&policy_x, Decision::Deny)],
            )
            .expect("counterexample must replay as Allow on Y and Deny on X");
            assert_eq!(witness.decisions[0].decision, DecisionKind::Allow);
            assert_eq!(witness.decisions[1].decision, DecisionKind::Deny);

            // Negative test: mismatched expectation must be rejected by witness verifier.
            let bad = verify_and_extract_witness(&cex, &[(&policy_y, Decision::Deny)]);
            assert!(matches!(bad, Err(Error::WitnessVerification { .. })));

            diff_witness = Some(witness);
        }

        if let Some(cex) = engine
            .check_implies_with_counterexample_opt(&cy, &cc)
            .await
            .unwrap()
        {
            let witness = verify_and_extract_witness_labeled(
                &cex,
                &[
                    ("policy_y", &policy_y, Decision::Allow),
                    ("ceiling_vpc", &ceiling, Decision::Deny),
                ],
            )
            .expect("ceiling counterexample must replay as Allow on Y and Deny on ceiling");
            ceiling_witness = Some(witness);
        }
    }

    assert!(
        !y_implies_x_all,
        "policy_y must NOT imply policy_x (strictly more permissive)"
    );
    let diff_w = diff_witness.expect("expected concrete witness for Y \\ X");
    let ceiling_w = ceiling_witness.expect("expected concrete witness for Y violating ceiling_vpc");

    // Ensure witnesses serialize cleanly to JSON.
    let diff_json = serde_json::to_string(&diff_w).unwrap();
    let ceiling_json = serde_json::to_string(&ceiling_w).unwrap();
    assert!(diff_json.contains("getObject"));
    assert!(ceiling_json.contains("getObject"));

    // Verify all concrete semantic probes from expected.json remain preserved after fixture normalization.
    let entities = Entities::from_json_str(
        r#"[
          { "uid": { "type": "User", "id": "students" }, "attrs": {}, "parents": [] },
          { "uid": { "type": "User", "id": "tas" }, "attrs": {}, "parents": [] },
          { "uid": { "type": "User", "id": "outsider" }, "attrs": {}, "parents": [] },
          { "uid": { "type": "Object", "id": "cs240/Exam.pdf" }, "attrs": { "key": "cs240/Exam.pdf" }, "parents": [] },
          { "uid": { "type": "Object", "id": "cs240/Answer.pdf" }, "attrs": { "key": "cs240/Answer.pdf" }, "parents": [] },
          { "uid": { "type": "Object", "id": "cs240/Class-Roster.pdf" }, "attrs": { "key": "cs240/Class-Roster.pdf" }, "parents": [] }
        ]"#,
        Some(&schema),
    )
    .unwrap();
    let auth = Authorizer::new();
    let probes = [
        (
            &policy_y,
            r#"User::"students""#,
            r#"Action::"getObject""#,
            r#"Object::"cs240/Answer.pdf""#,
            "vpc-111bbb222",
            Decision::Deny,
        ),
        (
            &policy_y,
            r#"User::"tas""#,
            r#"Action::"getObject""#,
            r#"Object::"cs240/Answer.pdf""#,
            "vpc-111bbb222",
            Decision::Allow,
        ),
        (
            &policy_x,
            r#"User::"students""#,
            r#"Action::"getObject""#,
            r#"Object::"cs240/Answer.pdf""#,
            "vpc-111bbb222",
            Decision::Deny,
        ),
        (
            &ceiling,
            r#"User::"outsider""#,
            r#"Action::"putObject""#,
            r#"Object::"cs240/Exam.pdf""#,
            "vpc-untrusted",
            Decision::Allow,
        ),
    ];
    for (pset, p, a, r, vpc, expected) in probes {
        let p_uid: EntityUid = p.parse().unwrap();
        let a_uid: EntityUid = a.parse().unwrap();
        let r_uid: EntityUid = r.parse().unwrap();
        let ctx = Context::from_json_value(
            serde_json::json!({ "src_vpc": vpc }),
            Some((&schema, &a_uid)),
        )
        .unwrap();
        let req = Request::new(p_uid, a_uid, r_uid, ctx, Some(&schema)).unwrap();
        assert_eq!(
            auth.is_authorized(&req, pset, &entities).decision(),
            expected
        );
    }

    engine.close().await.unwrap();
}

#[test]
fn cli_binary_help_and_error_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_cedar-owl");

    let help = ProcessCommand::new(bin).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&help.stdout);
    for sub in [
        "findings",
        "check-no-new-access",
        "check-access-not-granted",
        "validate-policy",
    ] {
        assert!(stdout.contains(sub), "CLI help missing subcommand `{sub}`");
    }

    let missing_args = ProcessCommand::new(bin)
        .arg("validate-policy")
        .output()
        .unwrap();
    assert_eq!(missing_args.status.code(), Some(2));

    // End-to-end check: `CVC5=""` must fall back cleanly, run validate-policy,
    // detect AlwaysDenies, and exit with code 1.
    let empty_cvc5 = ProcessCommand::new(bin)
        .env("CVC5", "")
        .args([
            "validate-policy",
            "--schema",
            fixture_file("lint_defects", "schema.cedarschema")
                .to_str()
                .unwrap(),
            "--policy",
            fixture_file("lint_defects", "always_denies.cedar")
                .to_str()
                .unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(empty_cvc5.status.code(), Some(1));
    let val_stdout = String::from_utf8_lossy(&empty_cvc5.stdout);
    assert!(
        val_stdout.contains("AlwaysDenies"),
        "expected AlwaysDenies JSON output under CVC5=\"\", got stdout: {val_stdout}"
    );

    // End-to-end CLI exit codes for check-no-new-access (zelkova_s3_exam).
    let zelkova_schema = fixture_file("zelkova_s3_exam", "schema.cedarschema");
    let policy_x = fixture_file("zelkova_s3_exam", "policy_x.cedar");
    let policy_y = fixture_file("zelkova_s3_exam", "policy_y.cedar");
    let ceiling = fixture_file("zelkova_s3_exam", "ceiling_vpc.cedar");

    // X -> Y expands access => exit 1.
    let expand = ProcessCommand::new(bin)
        .args([
            "check-no-new-access",
            "--schema",
            zelkova_schema.to_str().unwrap(),
            "--existing",
            policy_x.to_str().unwrap(),
            "--new",
            policy_y.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(expand.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&expand.stdout).contains("MorePermissive"));

    // Y -> X restricts access => exit 0.
    let tighten = ProcessCommand::new(bin)
        .args([
            "check-no-new-access",
            "--schema",
            zelkova_schema.to_str().unwrap(),
            "--existing",
            policy_y.to_str().unwrap(),
            "--new",
            policy_x.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(tighten.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&tighten.stdout).contains("LessPermissive"));

    // ceiling_vpc -> Y violates ceiling => exit 1.
    let ceil_fail = ProcessCommand::new(bin)
        .args([
            "check-no-new-access",
            "--schema",
            zelkova_schema.to_str().unwrap(),
            "--existing",
            ceiling.to_str().unwrap(),
            "--new",
            policy_y.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ceil_fail.status.code(), Some(1));

    // End-to-end CLI exit codes for check-access-not-granted (--when and --access).
    let cav_schema = fixture_file("cav2020_fig1", "schema.cedarschema");
    let cav_policy = fixture_file("cav2020_fig1", "policies.cedar");
    let not_granted_pass = ProcessCommand::new(bin)
        .args([
            "check-access-not-granted",
            "--schema",
            cav_schema.to_str().unwrap(),
            "--policy",
            cav_policy.to_str().unwrap(),
            "--when",
            r#"context.src_vpc == "vpc-b" && principal.org_id == "o-2""#,
        ])
        .output()
        .unwrap();
    assert_eq!(not_granted_pass.status.code(), Some(0));

    let not_granted_fail = ProcessCommand::new(bin)
        .args([
            "check-access-not-granted",
            "--schema",
            cav_schema.to_str().unwrap(),
            "--policy",
            cav_policy.to_str().unwrap(),
            "--when",
            r#"context.src_vpc == "vpc-b" && principal.org_id == "o-1""#,
        ])
        .output()
        .unwrap();
    assert_eq!(not_granted_fail.status.code(), Some(1));

    // Invalid --when expression across all RequestEnvs exits with code 2.
    let not_granted_invalid = ProcessCommand::new(bin)
        .args([
            "check-access-not-granted",
            "--schema",
            cav_schema.to_str().unwrap(),
            "--policy",
            cav_policy.to_str().unwrap(),
            "--when",
            r#"context.nonexistent == "x""#,
        ])
        .output()
        .unwrap();
    assert_eq!(not_granted_invalid.status.code(), Some(2));

    // End-to-end CLI check-access-not-granted with --access <FILE>.
    // policy_x grants getObject to students/tas, while policy_y also grants it => overlap (exit 1).
    let access_file_fail = ProcessCommand::new(bin)
        .args([
            "check-access-not-granted",
            "--schema",
            zelkova_schema.to_str().unwrap(),
            "--policy",
            policy_y.to_str().unwrap(),
            "--access",
            policy_x.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(access_file_fail.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&access_file_fail.stdout).contains("\"not_granted\": false"));

    // End-to-end CLI validate-policy short-circuits ValidationError BEFORE spawning cvc5.
    // Using cav2020_fig1/policies.cedar against zelkova_s3_exam/schema.cedarschema causes strict validation failure.
    let val_short_circuit = ProcessCommand::new(bin)
        .env("CVC5", "/nonexistent/cvc5-binary")
        .args([
            "validate-policy",
            "--schema",
            zelkova_schema.to_str().unwrap(),
            "--policy",
            cav_policy.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        val_short_circuit.status.code(),
        Some(1),
        "validate-policy must exit 1 on ValidationError without spawning cvc5, stderr: {}",
        String::from_utf8_lossy(&val_short_circuit.stderr)
    );
    assert!(String::from_utf8_lossy(&val_short_circuit.stdout).contains("ValidationError"));

    // End-to-end CLI exit code for findings => exit 0.
    let findings_ok = ProcessCommand::new(bin)
        .args([
            "findings",
            "--schema",
            cav_schema.to_str().unwrap(),
            "--policy",
            cav_policy.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(findings_ok.status.code(), Some(0));
}

#[tokio::test]
async fn solver_tlimit_per_survives_cumulative_queries() {
    let schema = load_schema(&fixture_file("zelkova_s3_exam", "schema.cedarschema")).unwrap();
    let policy_x = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_x.cedar")).unwrap();
    let policy_y = load_policy_set(&fixture_file("zelkova_s3_exam", "policy_y.cedar")).unwrap();

    // Configure a short per-query limit (250 ms) and execute repeated queries whose
    // cumulative wall-clock time exceeds 250 ms. With `--tlimit-per`, the solver session
    // must remain alive rather than aborting with SIGABRT.
    let cfg = AnalyzerConfig {
        solver_timeout_ms: 250,
        ..AnalyzerConfig::default()
    };
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();
    let get_env = engine
        .request_envs()
        .into_iter()
        .find(|e| e.action().to_string().contains("getObject"))
        .expect("getObject env");
    let cx = engine.compile_pset(&policy_x, &get_env).unwrap();
    let cy = engine.compile_pset(&policy_y, &get_env).unwrap();

    let start = Instant::now();
    let mut completed = 0usize;
    while completed < 10 || start.elapsed() < Duration::from_millis(350) {
        assert!(
            engine.check_implies_opt(&cx, &cy).await.unwrap(),
            "query #{completed} failed under --tlimit-per=250"
        );
        assert!(
            !engine.check_implies_opt(&cy, &cx).await.unwrap(),
            "reverse query #{completed} failed under --tlimit-per=250"
        );
        completed += 1;
        assert!(
            completed <= 200,
            "safety bound reached before exceeding cumulative 350ms"
        );
    }

    // Confirm the session is still alive after cumulative time > solver_timeout_ms.
    let cex = engine
        .check_implies_with_counterexample_opt(&cy, &cx)
        .await
        .unwrap()
        .expect("solver must remain alive and return counterexample");
    let witness = verify_and_extract_witness_labeled(
        &cex,
        &[
            (String::from("policy_y"), &policy_y, Decision::Allow),
            (String::from("policy_x"), &policy_x, Decision::Deny),
        ],
    )
    .unwrap();
    assert_eq!(witness.decisions.len(), 2);

    engine.close().await.unwrap();
}

#[tokio::test]
async fn cav2020_fig1_mask_disjoint_and_extra_term_asserts() {
    let schema = load_schema(&fixture_file("cav2020_fig1", "schema.cedarschema")).unwrap();
    let policies = load_policy_set(&fixture_file("cav2020_fig1", "policies.cedar")).unwrap();

    let mut engine = SymEngine::new(&schema, &AnalyzerConfig::default()).unwrap();
    let envs = engine.request_envs();
    assert_eq!(envs.len(), 1);
    let req_env = &envs[0];

    // Compile the main policy set once and reuse across probes.
    let compiled_main = engine.compile_pset(&policies, req_env).unwrap();

    // (1) Over-approximation point {src_vpc == "vpc-b" && org_id == "o-2"} is actually blocked by forbid.
    let mask_denied: PolicySet = r#"
        permit(principal, action == Action::"read", resource)
        when { context.src_vpc == "vpc-b" && principal.org_id == "o-2" };
    "#
    .parse()
    .unwrap();
    validate_strict(&schema, &mask_denied).unwrap();
    let compiled_mask_denied = engine.compile_pset(&mask_denied, req_env).unwrap();
    assert!(
        engine
            .check_disjoint_opt(&compiled_main, &compiled_mask_denied)
            .await
            .unwrap(),
        "over-approximation point {{vpc-b, o-2}} must be disjoint with main policies"
    );

    // (2) Point {src_vpc == "vpc-b" && org_id == "o-1"} is allowed; verify concrete witness.
    let mask_allowed: PolicySet = r#"
        permit(principal, action == Action::"read", resource)
        when { context.src_vpc == "vpc-b" && principal.org_id == "o-1" };
    "#
    .parse()
    .unwrap();
    validate_strict(&schema, &mask_allowed).unwrap();
    let compiled_mask_allowed = engine.compile_pset(&mask_allowed, req_env).unwrap();
    assert!(
        !engine
            .check_disjoint_opt(&compiled_main, &compiled_mask_allowed)
            .await
            .unwrap(),
        "{{vpc-b, o-1}} must overlap with main policies"
    );
    let cex = engine
        .check_disjoint_with_counterexample_opt(&compiled_main, &compiled_mask_allowed)
        .await
        .unwrap()
        .expect("expected concrete witness for {vpc-b, o-1}");
    let witness = verify_and_extract_witness(
        &cex,
        &[
            (&policies, Decision::Allow),
            (&mask_allowed, Decision::Allow),
        ],
    )
    .expect("witness must replay as Allow on both main policy and mask");
    assert_eq!(witness.context["src_vpc"], "vpc-b");

    // (3) Exercise `check_unsat_with_extra_asserts` without recompiling main policies:
    // base disjointness with `org_id == "o-2"` is SAT (e.g., vpc-a), but adding `context.src_vpc == "vpc-b"` makes it UNSAT.
    let mask_o2: PolicySet = r#"
        permit(principal, action == Action::"read", resource)
        when { principal.org_id == "o-2" };
    "#
    .parse()
    .unwrap();
    let compiled_mask_o2 = engine.compile_pset(&mask_o2, req_env).unwrap();
    let wf = disjoint_asserts(&compiled_main, &compiled_mask_o2);
    assert!(
        !engine
            .check_unsat_with_extra_asserts(&wf, &[])
            .await
            .unwrap(),
        "o-2 should be accessible in general (e.g. from vpc-a)"
    );
    let src_vpc_attr: Attr = "src_vpc".into();
    let src_vpc_eq_b = factory::eq(
        factory::record_get(wf.symenv().request.context.clone(), &src_vpc_attr),
        cedar_policy_symcc::term::Term::Prim(cedar_policy_symcc::term::TermPrim::String(
            "vpc-b".into(),
        )),
    );
    assert!(
        engine
            .check_unsat_with_extra_asserts(&wf, &[src_vpc_eq_b])
            .await
            .unwrap(),
        "adding context.src_vpc == \"vpc-b\" must make o-2 access UNSAT"
    );

    engine.close().await.unwrap();
}

#[tokio::test]
async fn lint_defects_always_denies_always_allows_and_impossible_condition() {
    let schema = load_schema(&fixture_file("lint_defects", "schema.cedarschema")).unwrap();
    let always_denies =
        load_policy_set(&fixture_file("lint_defects", "always_denies.cedar")).unwrap();
    let overly_permissive =
        load_policy_set(&fixture_file("lint_defects", "overly_permissive.cedar")).unwrap();
    let impossible =
        load_policy_set(&fixture_file("lint_defects", "impossible_condition.cedar")).unwrap();

    let mut engine = SymEngine::new(&schema, &AnalyzerConfig::default()).unwrap();
    let envs = engine.request_envs();
    assert_eq!(envs.len(), 2);

    for env in &envs {
        let c_denies = engine.compile_pset(&always_denies, env).unwrap();
        assert!(
            engine.check_always_denies_opt(&c_denies).await.unwrap(),
            "always_denies.cedar must always deny in env {}",
            env.action()
        );

        let c_allows = engine.compile_pset(&overly_permissive, env).unwrap();
        assert!(
            engine.check_always_allows_opt(&c_allows).await.unwrap(),
            "overly_permissive.cedar must always allow in env {}",
            env.action()
        );

        for policy in impossible.policies() {
            let c_policy = engine.compile_policy(policy, env).unwrap();
            assert!(
                engine.check_never_matches_opt(&c_policy).await.unwrap(),
                "impossible_condition.cedar must never match in env {}",
                env.action()
            );
            assert!(
                engine
                    .check_never_matches_with_counterexample_opt(&c_policy)
                    .await
                    .unwrap()
                    .is_none()
            );
            let wf = never_matches_asserts(&c_policy);
            assert!(engine.check_unsat(&wf).await.unwrap());
            assert!(engine.compiler_mut().check_unsat(&wf).await.unwrap());
        }
    }

    engine.close().await.unwrap();
}
