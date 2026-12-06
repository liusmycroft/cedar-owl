//! Phase 3 acceptance suite: end-to-end CLI workflows over the real `cedar-owl`
//! binary, covering the four IAM Access Analyzer capabilities in both `text`
//! and `json` output formats, exit-code contracts, and README command smoke checks.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;

use cedar_owl::{
    AccessNotGrantedReport, DecisionKind, NoNewAccessReport, PolicyRelationship, SummaryReport,
    ValidateReport,
};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(group: &str, file: &str) -> String {
    manifest_dir()
        .join("tests/fixtures")
        .join(group)
        .join(file)
        .display()
        .to_string()
}

/// Unique per-invocation scratch directory, removed on drop so no test
/// artifacts survive the run.
struct TempDir(PathBuf);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "cedar-owl-p3t3-{tag}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("create temp dir {path:?}: {e}"));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }

    fn write(&self, name: &str, content: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap_or_else(|e| panic!("write {path:?}: {e}"));
        path.display().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn assert_code(&self, expected: i32) -> &Self {
        assert_eq!(
            self.code, expected,
            "unexpected exit code\nstdout:\n{}\nstderr:\n{}",
            self.stdout, self.stderr
        );
        self
    }

    fn json<T: DeserializeOwned>(&self) -> T {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not valid JSON for the expected report type: {e}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }

    fn assert_stdout_contains(&self, needle: &str) -> &Self {
        assert!(
            self.stdout.contains(needle),
            "stdout missing `{needle}`\nstdout:\n{}\nstderr:\n{}",
            self.stdout,
            self.stderr
        );
        self
    }
}

fn run_cli(args: &[&str]) -> Run {
    run_cli_in(None, args)
}

fn run_cli_in(cwd: Option<&Path>, args: &[&str]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cedar-owl"));
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn cedar-owl {args:?}: {e}"));
    Run {
        code: out
            .status
            .code()
            .unwrap_or_else(|| panic!("cedar-owl {args:?} terminated by signal")),
        stdout: String::from_utf8(out.stdout).expect("cedar-owl stdout is not UTF-8"),
        stderr: String::from_utf8(out.stderr).expect("cedar-owl stderr is not UTF-8"),
    }
}

// ---------------------------------------------------------------------------
// 1. Core closed loop: findings -> exported ceiling -> guardrail check -> probe
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_iam_workflow_findings_to_guardrails() {
    let tmp = TempDir::new("workflow");
    let schema = fixture("cav2020_fig1", "schema.cedarschema");
    let policies = fixture("cav2020_fig1", "policies.cedar");
    let ceiling_path = tmp.file("ceiling.cedar");

    // Step 1: SA findings + ceiling export (JSON), exactly 3 findings.
    let run = run_cli(&[
        "findings",
        "--schema",
        &schema,
        "--policy",
        &policies,
        "--export-ceiling",
        &ceiling_path,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let report: SummaryReport = run.json();
    assert_eq!(report.envs.len(), 1, "cav2020_fig1 has one RequestEnv");
    let total_findings: usize = report.envs.iter().map(|e| e.findings.len()).sum();
    assert_eq!(total_findings, 3, "expected exactly 3 findings: {report}");
    assert!(
        report.exported_ceiling.is_some(),
        "JSON report must embed the exported ceiling"
    );
    let ceiling_text = fs::read_to_string(&ceiling_path).expect("exported ceiling file must exist");
    assert!(
        !ceiling_text.trim().is_empty(),
        "exported ceiling file must be non-empty"
    );
    ceiling_text
        .parse::<cedar_policy::PolicySet>()
        .unwrap_or_else(|e| panic!("exported ceiling is not legal Cedar: {e}\n{ceiling_text}"));

    // Text format of the same command (without export) must render the findings.
    let text = run_cli(&[
        "findings", "--schema", &schema, "--policy", &policies, "--format", "text",
    ]);
    text.assert_code(0)
        .assert_stdout_contains("findings=3")
        .assert_stdout_contains("F1:");
    assert!(
        !text.stdout.contains("Exported ceiling:"),
        "no ceiling expected without --export-ceiling"
    );

    // Step 2: original policies must not exceed the exported ceiling.
    let run = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &ceiling_path,
        "--new",
        &policies,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let diff: NoNewAccessReport = run.json();
    assert!(
        !diff.has_new_access,
        "original policies must stay within the exported ceiling: {diff}"
    );
    let text = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &ceiling_path,
        "--new",
        &policies,
    ]);
    text.assert_code(0)
        .assert_stdout_contains("CheckNoNewAccess: PASS");

    // Step 3: a relaxed candidate (o-999 may read from vpc-c) must break the ceiling
    // with a verified, non-empty new-access witness.
    let relaxed_src = format!(
        "{}\npermit(principal, action == Action::\"read\", resource)\nwhen {{ principal.org_id == \"o-999\" && context.src_vpc == \"vpc-c\" }};\n",
        fs::read_to_string(&policies).unwrap()
    );
    let relaxed = tmp.write("relaxed.cedar", &relaxed_src);
    let run = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &ceiling_path,
        "--new",
        &relaxed,
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let diff: NoNewAccessReport = run.json();
    assert!(diff.has_new_access, "relaxed candidate must add access");
    let witness_env = diff
        .envs
        .iter()
        .find(|e| e.new_access_witness.is_some())
        .unwrap_or_else(|| panic!("expected a non-empty new_access_witness: {diff}"));
    let w = witness_env.new_access_witness.as_ref().unwrap();
    assert_eq!(w.decisions[0].label, "new");
    assert_eq!(w.decisions[0].decision, DecisionKind::Allow);
    assert_eq!(w.decisions[1].label, "existing");
    assert_eq!(w.decisions[1].decision, DecisionKind::Deny);
    let text = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &ceiling_path,
        "--new",
        &relaxed,
    ]);
    text.assert_code(1)
        .assert_stdout_contains("CheckNoNewAccess: FAIL")
        .assert_stdout_contains("new access witness:");

    // Step 4a: the over-approximation point {vpc-b, o-2} is actually NOT granted.
    let run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &policies,
        "--when",
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-2""#,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let probe: AccessNotGrantedReport = run.json();
    assert!(probe.not_granted, "point {{vpc-b, o-2}} must be denied");
    assert!(probe.violations.is_empty());
    assert!(!probe.checked_envs.is_empty());
    let text = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &policies,
        "--when",
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-2""#,
    ]);
    text.assert_code(0).assert_stdout_contains(": PASS");

    // Step 4b: the genuine allow point {vpc-b, o-1} must fail with a real witness.
    let run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &policies,
        "--when",
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-1""#,
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let probe: AccessNotGrantedReport = run.json();
    assert!(
        !probe.not_granted,
        "point {{vpc-b, o-1}} must be accessible"
    );
    assert!(
        !probe.violations.is_empty(),
        "granted access must carry a violation witness"
    );
    let w = &probe.violations[0].witness;
    assert_eq!(w.decisions[0].label, "policy");
    assert_eq!(w.decisions[0].decision, DecisionKind::Allow);
    let text = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &policies,
        "--when",
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-1""#,
    ]);
    text.assert_code(1)
        .assert_stdout_contains(": FAIL")
        .assert_stdout_contains("request: principal=");
}

// ---------------------------------------------------------------------------
// 2. CheckNoNewAccess: all four relationship classifications via the CLI
// ---------------------------------------------------------------------------

#[test]
fn check_no_new_access_four_classifications_cli() {
    let schema = fixture("zelkova_s3_exam", "schema.cedarschema");
    let px = fixture("zelkova_s3_exam", "policy_x.cedar");
    let py = fixture("zelkova_s3_exam", "policy_y.cedar");
    let ceiling = fixture("zelkova_s3_exam", "ceiling_vpc.cedar");

    let classify = |existing: &str, new: &str| -> (Run, NoNewAccessReport) {
        let run = run_cli(&[
            "check-no-new-access",
            "--schema",
            &schema,
            "--existing",
            existing,
            "--new",
            new,
            "--format",
            "json",
        ]);
        let report: NoNewAccessReport = run.json();
        (run, report)
    };

    // X vs X: Equivalent, exit 0.
    let (run, report) = classify(&px, &px);
    run.assert_code(0);
    assert!(!report.has_new_access);
    assert_eq!(report.relationship, PolicyRelationship::Equivalent);

    // Y -> X: LessPermissive, exit 0, with a removed-access witness on getObject.
    let (run, report) = classify(&py, &px);
    run.assert_code(0);
    assert!(!report.has_new_access);
    assert_eq!(report.relationship, PolicyRelationship::LessPermissive);
    let get_env = report
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"getObject""#)
        .expect("getObject env must be present");
    let w = get_env
        .removed_access_witness
        .as_ref()
        .expect("LessPermissive must carry a removed_access_witness");
    assert_eq!(w.decisions[0].label, "existing");
    assert_eq!(w.decisions[0].decision, DecisionKind::Allow);
    assert_eq!(w.decisions[1].label, "new");
    assert_eq!(w.decisions[1].decision, DecisionKind::Deny);
    assert!(get_env.new_access_witness.is_none());

    // X -> Y: MorePermissive, exit 1, with a new-access witness on getObject.
    let (run, report) = classify(&px, &py);
    run.assert_code(1);
    assert!(report.has_new_access);
    assert_eq!(report.relationship, PolicyRelationship::MorePermissive);
    let get_env = report
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"getObject""#)
        .unwrap();
    let w = get_env
        .new_access_witness
        .as_ref()
        .expect("MorePermissive must carry a new_access_witness");
    assert_eq!(w.decisions[0].decision, DecisionKind::Allow);
    assert_eq!(w.decisions[1].decision, DecisionKind::Deny);
    assert!(get_env.removed_access_witness.is_none());

    // ceiling_vpc -> Y: Incomparable, exit 1, counterexamples in BOTH directions.
    let (run, report) = classify(&ceiling, &py);
    run.assert_code(1);
    assert!(report.has_new_access);
    assert_eq!(report.relationship, PolicyRelationship::Incomparable);
    assert!(
        report.envs.iter().any(|e| e.new_access_witness.is_some()),
        "Incomparable must include a new-access counterexample: {report}"
    );
    assert!(
        report
            .envs
            .iter()
            .any(|e| e.removed_access_witness.is_some()),
        "Incomparable must include a removed-access counterexample: {report}"
    );

    // Text format renders the classification and both witness kinds.
    let text = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &ceiling,
        "--new",
        &py,
    ]);
    text.assert_code(1)
        .assert_stdout_contains("CheckNoNewAccess: FAIL (Incomparable)")
        .assert_stdout_contains("new access witness:")
        .assert_stdout_contains("removed access witness:");
}

// ---------------------------------------------------------------------------
// 3. CheckAccessNotGranted: --access file mode, --when mode, and argument errors
// ---------------------------------------------------------------------------

#[test]
fn check_access_not_granted_policy_file_and_when_modes() {
    let tmp = TempDir::new("not-granted");
    let schema = fixture("lint_defects", "schema.cedarschema");

    // High-risk access: any `delete` grant is forbidden.
    let high_risk = tmp.write(
        "high_risk.cedar",
        "permit(principal, action == Action::\"delete\", resource);\n",
    );
    let safe = tmp.write(
        "safe.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == \"o-1\" };\n",
    );
    let unsafe_pset = tmp.write(
        "unsafe.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == \"o-1\" };\n\
         permit(principal, action == Action::\"delete\", resource)\nwhen { context.src_vpc == \"vpc-a\" };\n",
    );

    // Safe policy: delete is never granted -> exit 0.
    let run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &safe,
        "--access",
        &high_risk,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let report: AccessNotGrantedReport = run.json();
    assert!(report.not_granted);
    assert!(report.violations.is_empty());
    assert_eq!(
        report.checked_envs.len(),
        1,
        "only the delete env is applicable to the access mask: {report}"
    );
    assert_eq!(report.checked_envs[0].action, r#"Action::"delete""#);
    let text = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &safe,
        "--access",
        &high_risk,
    ]);
    text.assert_code(0)
        .assert_stdout_contains("CheckAccessNotGranted")
        .assert_stdout_contains(": PASS");

    // Unsafe policy: delete granted from vpc-a -> exit 1 + verified witness.
    let run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &unsafe_pset,
        "--access",
        &high_risk,
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let report: AccessNotGrantedReport = run.json();
    assert!(!report.not_granted);
    assert!(!report.violations.is_empty());
    let v = &report.violations[0];
    assert_eq!(v.env.action, r#"Action::"delete""#);
    assert_eq!(v.witness.decisions[0].label, "policy");
    assert_eq!(v.witness.decisions[0].decision, DecisionKind::Allow);
    assert_eq!(v.witness.decisions[1].label, "access");
    assert_eq!(v.witness.decisions[1].decision, DecisionKind::Allow);
    let text = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &unsafe_pset,
        "--access",
        &high_risk,
    ]);
    text.assert_code(1)
        .assert_stdout_contains(": FAIL")
        .assert_stdout_contains("request: principal=");

    // Argument errors must exit 2 (never 0 or 1).
    // (a) --access and --when are mutually exclusive.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &safe,
        "--access",
        &high_risk,
        "--when",
        "true",
    ])
    .assert_code(2);
    // (b) Neither --access nor --when.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &safe,
    ])
    .assert_code(2);
    // (c) Syntactically invalid --when expression.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &safe,
        "--when",
        "context.src_vpc ==",
    ])
    .assert_code(2);
}

// ---------------------------------------------------------------------------
// 4. ValidatePolicy: all five defect fixtures + ValidationError + clean set
// ---------------------------------------------------------------------------

#[test]
fn validate_policy_all_defect_categories_cli() {
    let tmp = TempDir::new("validate");
    let schema = fixture("lint_defects", "schema.cedarschema");

    let expected: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(fixture("lint_defects", "expected.json")).unwrap(),
    )
    .unwrap();
    let cases = expected["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5, "fixture manifest must list 5 defect cases");

    // Every .cedar file in the fixture directory must be covered by the manifest.
    let dir = manifest_dir().join("tests/fixtures/lint_defects");
    let mut on_disk: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("cedar"))
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
        .collect();
    on_disk.sort();
    let mut in_manifest: Vec<String> = cases
        .iter()
        .map(|c| c["file"].as_str().unwrap().to_string())
        .collect();
    in_manifest.sort();
    assert_eq!(on_disk, in_manifest, "all 5 defect files must be exercised");

    for case in cases {
        let file = case["file"].as_str().unwrap();
        let primary = case["primary_category"].as_str().unwrap();
        let policy = fixture("lint_defects", file);
        let run = run_cli(&[
            "validate-policy",
            "--schema",
            &schema,
            "--policy",
            &policy,
            "--format",
            "json",
        ]);
        run.assert_code(1);
        let report: ValidateReport = run.json();
        assert!(!report.clean, "{file} must not be clean");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind.to_string() == primary),
            "{file}: expected primary category `{primary}`, got {report}"
        );
    }

    // Text format renders the defect category label.
    let text = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &fixture("lint_defects", "forbid_override.cedar"),
    ]);
    text.assert_code(1)
        .assert_stdout_contains("ValidatePolicy: FAIL")
        .assert_stdout_contains("[ForbidOverride]");

    // Schema type error (String attribute compared to a Long) must be a
    // ValidationError FINDING (exit 1), not a CLI error (exit 2).
    let type_error = tmp.write(
        "type_error.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == 42 };\n",
    );
    let run = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &type_error,
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let report: ValidateReport = run.json();
    assert!(!report.clean);
    assert!(!report.findings.is_empty());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind.to_string() == "ValidationError"),
        "type error must yield only ValidationError findings: {report}"
    );
    let text = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &type_error,
    ]);
    text.assert_code(1)
        .assert_stdout_contains("[ValidationError]");

    // Clean policy set (cav2020_fig1 itself contains a ForbidOverride, so use a
    // single conflict-free permit): clean == true, exit 0.
    let clean = tmp.write(
        "clean.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == \"o-1\" };\n",
    );
    let run = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &clean,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let report: ValidateReport = run.json();
    assert!(report.clean, "expected clean report, got {report}");
    assert!(report.findings.is_empty());
    let text = run_cli(&["validate-policy", "--schema", &schema, "--policy", &clean]);
    text.assert_code(0)
        .assert_stdout_contains("ValidatePolicy: PASS (0 findings)");
}

// ---------------------------------------------------------------------------
// 5. README documented commands: smoke-run every example verbatim
// ---------------------------------------------------------------------------

#[test]
fn readme_documented_commands_smoke_check() {
    let tmp = TempDir::new("readme");
    let readme = fs::read_to_string(manifest_dir().join("README.md")).unwrap();
    for flag in [
        "findings",
        "--export-ceiling",
        "check-no-new-access",
        "--existing",
        "--new",
        "check-access-not-granted",
        "--access",
        "--when",
        "validate-policy",
        "--schema",
        "--policy",
        "--config",
        "--format",
    ] {
        assert!(readme.contains(flag), "README must document `{flag}`");
    }

    // README §CLI.1: findings with ceiling export (relative paths, run from repo root).
    let ceiling_path = tmp.file("ceiling.cedar");
    let run = run_cli_in(
        Some(manifest_dir()),
        &[
            "findings",
            "--schema",
            "tests/fixtures/cav2020_fig1/schema.cedarschema",
            "--policy",
            "tests/fixtures/cav2020_fig1/policies.cedar",
            "--export-ceiling",
            &ceiling_path,
        ],
    );
    run.assert_code(0).assert_stdout_contains("findings=3");
    assert!(
        fs::read_to_string(&ceiling_path)
            .unwrap()
            .contains("permit")
    );

    // README §CLI.2: check-no-new-access X -> Y detects widened access (exit 1).
    let run = run_cli_in(
        Some(manifest_dir()),
        &[
            "check-no-new-access",
            "--schema",
            "tests/fixtures/zelkova_s3_exam/schema.cedarschema",
            "--existing",
            "tests/fixtures/zelkova_s3_exam/policy_x.cedar",
            "--new",
            "tests/fixtures/zelkova_s3_exam/policy_y.cedar",
        ],
    );
    run.assert_code(1)
        .assert_stdout_contains("CheckNoNewAccess: FAIL (MorePermissive)");

    // README §CLI.3a: --access file mode with the documented placeholder file
    // names, materialized in a scratch working directory.
    fs::copy(
        fixture("lint_defects", "schema.cedarschema"),
        tmp.path().join("schema.cedarschema"),
    )
    .unwrap();
    tmp.write(
        "policies.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == \"o-1\" };\n",
    );
    tmp.write(
        "high_risk.cedar",
        "permit(principal, action == Action::\"delete\", resource);\n",
    );
    let run = run_cli_in(
        Some(tmp.path()),
        &[
            "check-access-not-granted",
            "--schema",
            "schema.cedarschema",
            "--policy",
            "policies.cedar",
            "--access",
            "high_risk.cedar",
        ],
    );
    run.assert_code(0).assert_stdout_contains(": PASS");

    // README §CLI.3b: --when expression mode, verbatim.
    let run = run_cli_in(
        Some(manifest_dir()),
        &[
            "check-access-not-granted",
            "--schema",
            "tests/fixtures/cav2020_fig1/schema.cedarschema",
            "--policy",
            "tests/fixtures/cav2020_fig1/policies.cedar",
            "--when",
            r#"context.src_vpc == "vpc-b" && principal.org_id == "o-2""#,
        ],
    );
    run.assert_code(0).assert_stdout_contains(": PASS");

    // README §CLI.4: validate-policy on the forbid_override fixture (exit 1).
    let run = run_cli_in(
        Some(manifest_dir()),
        &[
            "validate-policy",
            "--schema",
            "tests/fixtures/lint_defects/schema.cedarschema",
            "--policy",
            "tests/fixtures/lint_defects/forbid_override.cedar",
        ],
    );
    run.assert_code(1)
        .assert_stdout_contains("[ForbidOverride]");
}

// ---------------------------------------------------------------------------
// 6. Review regressions: B1 single-parent alignment (same- & cross-path),
//    B2 template rejection, M1 empty --access, M2 duplicate permits,
//    M3 zero-RequestEnv schema, N4 unknown config fields
// ---------------------------------------------------------------------------

#[test]
fn single_parent_closed_loop_findings_to_no_new_access_and_validate() {
    let tmp = TempDir::new("single-parent");
    let schema = tmp.write(
        "schema.cedarschema",
        r#"
entity Org;
entity User in [Org];
entity Doc = { owner: User };
action "read" appliesTo { principal: [User], resource: [Doc] };
"#,
    );
    let sp_cfg = tmp.write("sp.json", r#"{"single_parent_types": ["Org"]}"#);

    // 1. Same-path and cross-path single-parent policy:
    //    - policy0 grants Org::"o-1"
    //    - policy1 forbids Org::"o-2" (disjoint from o-1 under single-parent Org -> no ForbidOverride!)
    //    - policy2 requires principal == resource.owner && principal in o-1 && resource.owner in o-2 (impossible under single-parent Org!)
    let policy_closed = tmp.write(
        "p_closed.cedar",
        r#"
permit(principal in Org::"o-1", action == Action::"read", resource);
permit(principal in Org::"o-1", action == Action::"read", resource)
when { principal == resource.owner && resource.owner in Org::"o-2" };
"#,
    );
    let ceiling_path = tmp.file("ceiling.cedar");

    // Step A: findings --config sp.json --export-ceiling c.cedar -> exit 0.
    let run = run_cli(&[
        "findings",
        "--schema",
        &schema,
        "--config",
        &sp_cfg,
        "--policy",
        &policy_closed,
        "--export-ceiling",
        &ceiling_path,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let summary: SummaryReport = run.json();
    assert_eq!(summary.envs[0].findings.len(), 1);

    // Step B: check-no-new-access --config sp.json --existing c.cedar --new p_closed.cedar -> PASS (exit 0).
    let run = run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--config",
        &sp_cfg,
        "--existing",
        &ceiling_path,
        "--new",
        &policy_closed,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let diff: NoNewAccessReport = run.json();
    assert!(
        !diff.has_new_access,
        "findings ceiling must cover policy under the same single_parent_types config: {diff}"
    );

    // Step C: cross-path dual-Org policy produces empty ceiling and still passes check-no-new-access under sp.json.
    let cross_path_only = tmp.write(
        "p_cross.cedar",
        r#"
permit(principal in Org::"o-1", action == Action::"read", resource)
when { principal == resource.owner && resource.owner in Org::"o-2" };
"#,
    );
    let cross_ceiling = tmp.file("cross_ceiling.cedar");
    let run = run_cli(&[
        "findings",
        "--schema",
        &schema,
        "--config",
        &sp_cfg,
        "--policy",
        &cross_path_only,
        "--export-ceiling",
        &cross_ceiling,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let cross_summary: SummaryReport = run.json();
    assert!(cross_summary.envs[0].findings.is_empty());

    run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--config",
        &sp_cfg,
        "--existing",
        &cross_ceiling,
        "--new",
        &cross_path_only,
    ])
    .assert_code(0)
    .assert_stdout_contains("CheckNoNewAccess: PASS");

    // Step D: validate-policy --config sp.json must NOT falsely report ForbidOverride
    // when permit(in Org::"o-1") and forbid(in Org::"o-2") are disjoint under single-parent Org.
    let disjoint_sp = tmp.write(
        "disjoint_sp.cedar",
        r#"
permit(principal in Org::"o-1", action == Action::"read", resource);
forbid(principal in Org::"o-2", action == Action::"read", resource);
"#,
    );
    let run = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--config",
        &sp_cfg,
        "--policy",
        &disjoint_sp,
        "--format",
        "json",
    ]);
    run.assert_code(0);
    let val: ValidateReport = run.json();
    assert!(
        val.clean,
        "single-parent disjoint permit/forbid must be clean under sp.json: {val}"
    );
}

#[test]
fn cli_input_hardening_templates_empty_access_zero_env_and_unknown_config() {
    let tmp = TempDir::new("hardening");
    let schema = fixture("lint_defects", "schema.cedarschema");
    let valid_policy = tmp.write(
        "valid.cedar",
        "permit(principal, action == Action::\"read\", resource)\nwhen { principal.org_id == \"o-1\" };\n",
    );

    // B2: Unlinked policy template (?principal) must exit 2 across all four commands.
    let template_policy = tmp.write(
        "template.cedar",
        "permit(principal == ?principal, action == Action::\"read\", resource);\n",
    );
    run_cli(&[
        "findings",
        "--schema",
        &schema,
        "--policy",
        &template_policy,
    ])
    .assert_code(2);
    run_cli(&[
        "check-no-new-access",
        "--schema",
        &schema,
        "--existing",
        &valid_policy,
        "--new",
        &template_policy,
    ])
    .assert_code(2);
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &valid_policy,
        "--access",
        &template_policy,
    ])
    .assert_code(2);
    run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &template_policy,
    ])
    .assert_code(2);

    // M1: --access with empty file or forbid-only policy set must exit 2.
    let empty_access = tmp.write("empty.cedar", "// no rules\n");
    let forbid_only_access = tmp.write(
        "forbid_only.cedar",
        "forbid(principal, action, resource);\n",
    );
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &valid_policy,
        "--access",
        &empty_access,
    ])
    .assert_code(2);
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema,
        "--policy",
        &valid_policy,
        "--access",
        &forbid_only_access,
    ])
    .assert_code(2);

    // M2: Two identical permits -> validate-policy flags only the redundant duplicate (1 ShadowedPermit).
    let duplicate_permits = tmp.write(
        "duplicates.cedar",
        r#"
permit(principal, action == Action::"read", resource)
when { principal.org_id == "o-1" };
permit(principal, action == Action::"read", resource)
when { principal.org_id == "o-1" };
"#,
    );
    let run = run_cli(&[
        "validate-policy",
        "--schema",
        &schema,
        "--policy",
        &duplicate_permits,
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let dup_rep: ValidateReport = run.json();
    let shadowed: Vec<_> = dup_rep
        .findings
        .iter()
        .filter(|f| f.kind.to_string() == "ShadowedPermit")
        .collect();
    assert_eq!(
        shadowed.len(),
        1,
        "expected exactly 1 ShadowedPermit: {dup_rep}"
    );
    assert_eq!(shadowed[0].policy_id.as_deref(), Some("policy1"));

    // M3: Schema with zero actions (zero RequestEnvs) must exit 2 across all four commands.
    let zero_env_schema = tmp.write("zero_env.cedarschema", "entity User;\nentity Doc;\n");
    let any_policy = tmp.write("any.cedar", "permit(principal, action, resource);\n");
    run_cli(&[
        "findings",
        "--schema",
        &zero_env_schema,
        "--policy",
        &any_policy,
    ])
    .assert_code(2);
    run_cli(&[
        "check-no-new-access",
        "--schema",
        &zero_env_schema,
        "--existing",
        &any_policy,
        "--new",
        &any_policy,
    ])
    .assert_code(2);
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        &zero_env_schema,
        "--policy",
        &any_policy,
        "--when",
        "true",
    ])
    .assert_code(2);
    run_cli(&[
        "validate-policy",
        "--schema",
        &zero_env_schema,
        "--policy",
        &any_policy,
    ])
    .assert_code(2);

    // N4: Unknown key in JSON config must exit 2.
    let bad_cfg = tmp.write("bad_cfg.json", r#"{"single_parent_type": ["Org"]}"#);
    run_cli(&[
        "findings",
        "--schema",
        &schema,
        "--config",
        &bad_cfg,
        "--policy",
        &valid_policy,
    ])
    .assert_code(2);
}
