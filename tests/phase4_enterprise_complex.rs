//! Phase 4 comprehensive verification suite:
//! - Part 1: Full regression coverage for P4-A1 audit fixes (B1, B2, M1a-f, M2, M3, M4, N1-N5)
//!   and SA execution trace export (`--export-trace`).
//! - Part 2: Enterprise multi-namespace AI Agent Tool Gateway & Cloud Data Lake end-to-end
//!   security suite (14 interwoven policies, single-parent Tenant + multi-role DAG, Cedar v4
//!   tags, 3-level IPv4/IPv6 CIDR hierarchy with quarantine subnets, duration/decimal/nested
//!   optional context records, 500-sample randomized soundness verification, PR escalation
//!   interception with external Witness replay, and complex `validate-policy` diagnostics).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema,
};
use serde::de::DeserializeOwned;

use cedar_owl::checks;
use cedar_owl::sa;
use cedar_owl::validate;
use cedar_owl::{
    AccessNotGrantedReport, AnalyzerConfig, Error, NoNewAccessReport, SaTraceReport, SummaryReport,
    SymEngine, ValidateFindingKind, ValidateReport, Witness, load_config, load_policy_set,
    load_schema, load_schema_str, validate_config_against_schema, validate_strict,
};

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(group: &str, file: &str) -> PathBuf {
    manifest_dir().join("tests/fixtures").join(group).join(file)
}

struct TempDir(PathBuf);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "cedar-owl-p4-{tag}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("create temp dir {path:?}: {e}"));
        Self(path)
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
                "stdout is not valid JSON: {e}\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

fn run_cli(args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_cedar-owl"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn cedar-owl {args:?}: {e}"));
    Run {
        code: out
            .status
            .code()
            .unwrap_or_else(|| panic!("cedar-owl {args:?} terminated by signal")),
        stdout: String::from_utf8(out.stdout).expect("stdout UTF-8"),
        stderr: String::from_utf8(out.stderr).expect("stderr UTF-8"),
    }
}

fn is_action_uid(uid: &EntityUid) -> bool {
    let ty = uid.type_name().to_string();
    ty == "Action" || ty.ends_with("::Action")
}

fn euid_to_entity_json(uid: &EntityUid) -> serde_json::Value {
    uid.to_json_value()
        .unwrap_or_else(|e| panic!("serialize EntityUid `{uid}` to JSON: {e}"))
}

/// Externally replay a serialized JSON `Witness` from scratch using Cedar's public
/// `Entities::from_json_value` + `Context::from_json_value` + `Authorizer::is_authorized`.
fn replay_witness_externally(
    schema: &Schema,
    pset: &PolicySet,
    witness: &Witness,
    include_tags: bool,
) -> Decision {
    let principal: EntityUid = witness
        .principal
        .parse()
        .unwrap_or_else(|e| panic!("parse witness principal `{}`: {e}", witness.principal));
    let action: EntityUid = witness
        .action
        .parse()
        .unwrap_or_else(|e| panic!("parse witness action `{}`: {e}", witness.action));
    let resource: EntityUid = witness
        .resource
        .parse()
        .unwrap_or_else(|e| panic!("parse witness resource `{}`: {e}", witness.resource));

    let ctx = Context::from_json_value(witness.context.clone(), Some((schema, &action)))
        .unwrap_or_else(|e| {
            panic!(
                "parse witness context {} for action {action}: {e}",
                witness.context
            )
        });

    let mut entity_objs = Vec::new();
    for we in &witness.entities {
        let uid: EntityUid = we
            .uid
            .parse()
            .unwrap_or_else(|e| panic!("parse witness entity uid `{}`: {e}", we.uid));
        if is_action_uid(&uid) {
            continue;
        }
        let parents: Vec<serde_json::Value> = we
            .parents
            .iter()
            .map(|p| {
                let p_uid: EntityUid = p
                    .parse()
                    .unwrap_or_else(|e| panic!("parse witness parent `{p}`: {e}"));
                euid_to_entity_json(&p_uid)
            })
            .collect();
        let mut obj = serde_json::json!({
            "uid": euid_to_entity_json(&uid),
            "attrs": we.attrs,
            "parents": parents,
        });
        if include_tags && !we.tags.is_empty() {
            obj["tags"] = serde_json::Value::Object(we.tags.clone());
        }
        entity_objs.push(obj);
    }

    let entities = Entities::from_json_value(serde_json::Value::Array(entity_objs), Some(schema))
        .unwrap_or_else(|e| panic!("reconstruct witness entities: {e}\nwitness: {witness}"));
    let request = Request::new(principal, action, resource, ctx, Some(schema))
        .unwrap_or_else(|e| panic!("reconstruct witness request: {e}"));
    Authorizer::new()
        .is_authorized(&request, pset, &entities)
        .decision()
}

// ===========================================================================
// PART 1: Full P4-A1 Defect Regression Coverage (B1, B2, M1-M4, N1-N5, Trace)
// ===========================================================================

#[test]
fn b1_witness_entity_tags_serialized_and_externally_replayable() {
    let tmp = TempDir::new("b1-tags");
    let schema_src = r#"
entity User;
entity Doc tags String;
action "read" appliesTo { principal: [User], resource: [Doc] };
"#;
    let policy_src = r#"
permit(principal, action == Action::"read", resource)
when {
  resource.hasTag("classification") && resource.getTag("classification") == "secret"
};
"#;
    let schema_path = tmp.write("schema.cedarschema", schema_src);
    let policy_path = tmp.write("policy.cedar", policy_src);

    let run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &schema_path,
        "--policy",
        &policy_path,
        "--when",
        "true",
        "--format",
        "json",
    ]);
    run.assert_code(1);
    let report: AccessNotGrantedReport = run.json();
    assert!(!report.not_granted);
    assert_eq!(report.violations.len(), 1);

    let witness = &report.violations[0].witness;
    let tagged_doc = witness
        .entities
        .iter()
        .find(|e| e.uid == witness.resource)
        .expect("resource entity must exist in witness");
    assert_eq!(
        tagged_doc.tags.get("classification"),
        Some(&serde_json::json!("secret")),
        "WitnessEntity must preserve Cedar v4 tags: {tagged_doc:?}"
    );
    assert!(
        witness.to_string().contains("tags="),
        "Witness Display must render non-empty tags:\n{witness}"
    );

    let schema = load_schema_str(schema_src, Some(false)).unwrap();
    let pset: PolicySet = policy_src.parse().unwrap();

    // External replay WITH tags matches Allow; stripping tags flips decision to Deny.
    assert_eq!(
        replay_witness_externally(&schema, &pset, witness, true),
        Decision::Allow,
        "external replay of JSON witness with tags must match Allow"
    );
    assert_eq!(
        replay_witness_externally(&schema, &pset, witness, false),
        Decision::Deny,
        "stripping tags must flip decision to Deny (confirming tags are load-bearing)"
    );
}

#[tokio::test]
async fn b2_deep_subexpression_single_parent_collector_catches_nested_in() {
    let schema = load_schema_str(
        r#"
entity Org;
entity User in [Org];
entity Doc;
action "read" appliesTo {
  principal: [User],
  resource: [Doc],
  context: { flag: Bool },
};
"#,
        Some(false),
    )
    .unwrap();
    let cfg = AnalyzerConfig {
        single_parent_types: vec!["Org".into()],
        ..AnalyzerConfig::default()
    };
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    // (a) `in` nested inside boolean equality `(principal in Org::"o-1") == (principal in Org::"o-2")`.
    let eq_policy: PolicySet = r#"
permit(principal in Org::"o-1", action == Action::"read", resource)
when { (principal in Org::"o-1") == (principal in Org::"o-2") };
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &eq_policy).unwrap();

    let eq_sum = sa::summarize(&mut engine, &eq_policy, &cfg).await.unwrap();
    assert!(
        eq_sum.envs[0].findings.is_empty(),
        "nested boolean-eq dual-Org policy must yield 0 findings under single-parent Org: {eq_sum}"
    );
    let eq_val = validate::validate_policy(&mut engine, &eq_policy, &cfg)
        .await
        .unwrap();
    assert!(
        eq_val
            .findings
            .iter()
            .any(|f| f.kind == ValidateFindingKind::ImpossibleCondition),
        "validate-policy must detect ImpossibleCondition for boolean-eq nested single-parent: {eq_val}"
    );

    // (b) `in` with conditional target `if context.flag then Org::"o-2" else Org::"o-3"`.
    let if_policy: PolicySet = r#"
permit(principal in Org::"o-1", action == Action::"read", resource)
when { principal in (if context.flag then Org::"o-2" else Org::"o-3") };
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &if_policy).unwrap();

    let if_sum = sa::summarize(&mut engine, &if_policy, &cfg).await.unwrap();
    assert!(
        if_sum.envs[0].findings.is_empty(),
        "conditional-target dual-Org policy must yield 0 findings: {if_sum}"
    );
    let if_val = validate::validate_policy(&mut engine, &if_policy, &cfg)
        .await
        .unwrap();
    assert!(
        if_val
            .findings
            .iter()
            .any(|f| f.kind == ValidateFindingKind::ImpossibleCondition),
        "validate-policy must detect ImpossibleCondition for if-target single-parent: {if_val}"
    );

    // (c) `check-no-new-access` against empty baseline must report Equivalent (no illegal dual-Org witness).
    let empty = PolicySet::new();
    let diff = checks::check_no_new_access(&mut engine, &empty, &if_policy, &cfg)
        .await
        .unwrap();
    assert!(
        !diff.has_new_access,
        "single-parent impossible policy must not produce an illegal dual-Org witness: {diff}"
    );

    engine.close().await.unwrap();
}

#[tokio::test]
async fn m1_five_cedar_v4_expressions_and_empty_dim_soundness_guard() {
    let schema = load_schema_str(
        r#"
entity User;
entity Doc = { doc_owner: User };
entity Folder = { folder_owner: User };

action "read" appliesTo {
  principal: [User],
  resource: [Doc, Folder],
  context: {
    ttl: duration,
    meta: { env: String, tier: Long },
    src_ip: ipaddr,
    allow_write: Bool,
    elevated: Bool,
  },
};

action "write" appliesTo {
  principal: [User],
  resource: [Doc],
  context: {
    ttl: duration,
    meta: { env: String, tier: Long },
    src_ip: ipaddr,
    allow_write: Bool,
    elevated: Bool,
  },
};
"#,
        Some(false),
    )
    .unwrap();

    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    // M1(a): duration conversion methods (`toMinutes`, `toSeconds`, `toMilliseconds`, `toHours`, `toDays`).
    let dur_policy: PolicySet = r#"
permit(principal, action == Action::"write", resource)
when {
  context.ttl.toMinutes() <= 30
    && context.ttl.toSeconds() > 0
    && context.ttl.toHours() <= 1
    && context.ttl.toDays() == 0
    && context.ttl.toMilliseconds() >= 1000
};
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &dur_policy).unwrap();
    let dur_rep = sa::summarize(&mut engine, &dur_policy, &cfg).await.unwrap();
    let write_sum = dur_rep
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(
        write_sum.dimensions.len(),
        5,
        "all 5 duration conversion comparisons must be extracted as dimensions: {write_sum}"
    );
    assert_eq!(write_sum.findings.len(), 1);
    assert!(!write_sum.findings[0].approximate);
    let dur_ceil: PolicySet = sa::export_ceiling(&dur_rep).unwrap().parse().unwrap();
    validate_strict(&schema, &dur_ceil).unwrap();

    // M1(b): Record literal comparison `context.meta == { env: "prod", tier: 1 }`.
    let rec_policy: PolicySet = r#"
permit(principal, action == Action::"write", resource)
when { context.meta == { env: "prod", tier: 1 } };
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &rec_policy).unwrap();
    let rec_rep = sa::summarize(&mut engine, &rec_policy, &cfg).await.unwrap();
    let rec_write = rec_rep
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(
        rec_write.dimensions.len(),
        1,
        "record literal equality must be abstracted as a dimension: {rec_write}"
    );
    assert!(!rec_write.findings[0].approximate);
    let rec_ceil: PolicySet = sa::export_ceiling(&rec_rep).unwrap().parse().unwrap();
    validate_strict(&schema, &rec_ceil).unwrap();

    // M1(c): Dynamic `Var::Action` constraints (both `==` and `in` with dynamic RHS).
    let act_policy: PolicySet = r#"
permit(principal, action, resource is Doc)
when {
  action == (if context.allow_write then Action::"write" else Action::"read")
    && action in (if context.elevated then [Action::"read", Action::"write"] else [Action::"read"])
};
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &act_policy).unwrap();
    let act_rep = sa::summarize(&mut engine, &act_policy, &cfg).await.unwrap();
    let act_write = act_rep
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(
        act_write.dimensions.len(),
        2,
        "dynamic action == and action in constraints must both become dimensions: {act_write}"
    );
    assert_eq!(act_write.findings.len(), 1);
    assert!(!act_write.findings[0].approximate);
    assert!(
        act_write.findings[0]
            .predicates
            .values()
            .all(|v| v != "TOP"),
        "dynamic action conditions must be constrained rather than TOP: {}",
        act_write.findings[0]
    );

    // M1(d): Value-level heterogeneous `ExprKind::If` over `[Doc, Folder]`.
    let hetero_policy: PolicySet = r#"
permit(principal, action == Action::"read", resource)
when { (if resource is Doc then resource.doc_owner else resource.folder_owner) == principal };
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &hetero_policy).unwrap();
    let hetero_rep = sa::summarize(&mut engine, &hetero_policy, &cfg)
        .await
        .unwrap();
    for res_ty in ["Doc", "Folder"] {
        let es = hetero_rep
            .envs
            .iter()
            .find(|e| e.env.action == r#"Action::"read""# && e.env.resource == res_ty)
            .unwrap();
        assert_eq!(
            es.dimensions.len(),
            1,
            "value-level heterogeneous if must survive in {res_ty} env: {es}"
        );
        assert_eq!(es.findings.len(), 1);
        assert!(!es.findings[0].approximate);
    }
    let hetero_ceil: PolicySet = sa::export_ceiling(&hetero_rep).unwrap().parse().unwrap();
    validate_strict(&schema, &hetero_ceil).unwrap();
    for env in engine.request_envs() {
        let cp = engine.compile_pset(&hetero_policy, &env).unwrap();
        let cc = engine.compile_pset(&hetero_ceil, &env).unwrap();
        assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
    }

    // M1(e): IPv6 pure hex formatting (including IPv4-mapped `::ffff:a00:0/96` range).
    let v6_policy: PolicySet = r#"
permit(principal, action == Action::"write", resource)
when { context.src_ip.isInRange(ip("0:0:0:0:0:ffff:a00:0/96")) };
forbid(principal, action == Action::"write", resource)
when { context.src_ip.isInRange(ip("0:0:0:0:0:ffff:a00:1/128")) };
"#
    .parse()
    .unwrap();
    validate_strict(&schema, &v6_policy).unwrap();
    let (v6_rep, v6_trace) = sa::summarize_with_trace(&mut engine, &v6_policy, &cfg)
        .await
        .unwrap();
    let v6_write = v6_rep
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(v6_write.dimensions, vec!["context.src_ip"]);
    assert_eq!(v6_write.findings.len(), 1);
    let v6_pred = &v6_write.findings[0].predicates["context.src_ip"];
    assert!(
        !v6_pred.contains("10.0.0.0"),
        "IPv6 CIDR must never emit dotted IPv4-mapped form: {v6_pred}"
    );
    let v6_ceil: PolicySet = sa::export_ceiling(&v6_rep).unwrap().parse().unwrap();
    validate_strict(&schema, &v6_ceil).unwrap();
    let v6_env_trace = v6_trace
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(v6_env_trace.dimensions[0].kind, "cidr");
    assert_eq!(v6_env_trace.dimensions[0].nodes.len(), 3);

    // M1(f): Empty-dimension soundness safeguard (`max_dims: 0` & `focus_dims: []`).
    let zero_dim_cfg = AnalyzerConfig {
        max_dims: 0,
        ..AnalyzerConfig::default()
    };
    let approx_zero = sa::summarize(&mut engine, &rec_policy, &zero_dim_cfg)
        .await
        .unwrap();
    let approx_write = approx_zero
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(approx_write.findings.len(), 1);
    assert!(
        approx_write.findings[0].approximate,
        "conditional policy with max_dims=0 must mark empty finding approximate: {approx_write}"
    );
    assert!(approx_write.findings[0].note.is_some());

    let empty_focus_cfg = AnalyzerConfig {
        focus_dims: Some(Vec::new()),
        ..AnalyzerConfig::default()
    };
    let approx_focus = sa::summarize(&mut engine, &rec_policy, &empty_focus_cfg)
        .await
        .unwrap();
    let focus_write = approx_focus
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert!(focus_write.findings[0].approximate);
    assert!(focus_write.findings[0].note.is_some());

    // Genuine unconditional allow with `max_dims: 0` remains exact (`approximate: false`).
    let allow_all: PolicySet = r#"permit(principal, action == Action::"write", resource);"#
        .parse()
        .unwrap();
    let exact_all = sa::summarize(&mut engine, &allow_all, &zero_dim_cfg)
        .await
        .unwrap();
    let exact_write = exact_all
        .envs
        .iter()
        .find(|e| e.env.action == r#"Action::"write""#)
        .unwrap();
    assert_eq!(exact_write.findings.len(), 1);
    assert!(
        !exact_write.findings[0].approximate,
        "true always-allow policy with empty dims must remain exact: {exact_write}"
    );

    engine.close().await.unwrap();
}

#[tokio::test]
async fn m2_m3_m4_natural_policy_order_local_guard_dedup_and_single_quote_uid() {
    // M2: 12 policies where policy9 and policy10 are identical duplicates -> keep policy9, flag policy10.
    let m2_schema = load_schema_str(
        r#"
entity User = { org_id: String };
entity Doc;
action "read" appliesTo { principal: [User], resource: [Doc] };
"#,
        Some(false),
    )
    .unwrap();
    let mut m2_src = String::new();
    for i in 0..12 {
        let org = if i == 10 { 9 } else { i };
        m2_src.push_str(&format!(
            "permit(principal, action == Action::\"read\", resource) when {{ principal.org_id == \"o-{org}\" }};\n"
        ));
    }
    let m2_policies: PolicySet = m2_src.parse().unwrap();
    let cfg = AnalyzerConfig::default();
    let mut m2_engine = SymEngine::new(&m2_schema, &cfg).unwrap();
    let m2_rep = validate::validate_policy(&mut m2_engine, &m2_policies, &cfg)
        .await
        .unwrap();
    let shadowed: Vec<_> = m2_rep
        .findings
        .iter()
        .filter(|f| f.kind == ValidateFindingKind::ShadowedPermit)
        .collect();
    assert_eq!(
        shadowed.len(),
        1,
        "expected exactly 1 ShadowedPermit among 12 policies: {m2_rep}"
    );
    assert_eq!(
        shadowed[0].policy_id.as_deref(),
        Some("policy10"),
        "natural ordering must keep policy9 and flag policy10: {m2_rep}"
    );
    m2_engine.close().await.unwrap();

    // M3: Local `&&` guard deduplication keeps standalone `context has tag` in Rule 1
    // while removing redundant guard `context has score` in Rule 3.
    let m3_schema = load_schema_str(
        r#"
entity User = { is_staff: Bool };
entity Doc tags String;
action "read" appliesTo {
  principal: [User],
  resource: [Doc],
  context: { tag?: String, score?: Long },
};
"#,
        Some(false),
    )
    .unwrap();
    let m3_policies: PolicySet = r#"
permit(principal, action == Action::"read", resource)
when { principal.is_staff && context has tag };

permit(principal, action == Action::"read", resource)
when { context has tag && context.tag == "public" };

permit(principal, action == Action::"read", resource)
when { context has score && context.score > 10 };
"#
    .parse()
    .unwrap();
    validate_strict(&m3_schema, &m3_policies).unwrap();
    let mut m3_engine = SymEngine::new(&m3_schema, &cfg).unwrap();
    let m3_rep = sa::summarize(&mut m3_engine, &m3_policies, &cfg)
        .await
        .unwrap();
    let dims = &m3_rep.envs[0].dimensions;
    assert!(
        dims.contains(&"context has tag".to_string()),
        "standalone `context has tag` gate from Rule 1 must be preserved: {dims:?}"
    );
    assert!(
        !dims.contains(&"context has score".to_string()),
        "consumed guard `context has score` from Rule 3 must be deduplicated: {dims:?}"
    );
    let m3_ceil: PolicySet = sa::export_ceiling(&m3_rep).unwrap().parse().unwrap();
    validate_strict(&m3_schema, &m3_ceil).unwrap();
    // Ensure exported ceiling does NOT over-approximate `is_staff && !(context has tag)`.
    let no_tag_probe = checks::check_access_not_granted_when(
        &mut m3_engine,
        &m3_ceil,
        r#"principal.is_staff && !(context has tag) && !(context has score)"#,
        None,
        &cfg,
    )
    .await
    .unwrap();
    assert!(
        no_tag_probe.not_granted,
        "exported ceiling must keep `context has tag` gate on staff rule: {m3_rep}"
    );
    m3_engine.close().await.unwrap();

    // M4: Single-quoted Entity ID must match identically between `entities[*].uid` and `parents[*]`.
    let m4_schema = load_schema_str(
        r#"
entity Org;
entity User in [Org];
entity Doc;
action "read" appliesTo { principal: [User], resource: [Doc] };
"#,
        Some(false),
    )
    .unwrap();
    let m4_policy: PolicySet = r#"
permit(principal in Org::"o'reilly", action == Action::"read", resource);
"#
    .parse()
    .unwrap();
    let mut m4_engine = SymEngine::new(&m4_schema, &cfg).unwrap();
    let m4_probe =
        checks::check_access_not_granted_when(&mut m4_engine, &m4_policy, "true", None, &cfg)
            .await
            .unwrap();
    assert!(!m4_probe.not_granted);
    let witness = &m4_probe.violations[0].witness;
    let org_ent = witness
        .entities
        .iter()
        .find(|e| e.uid.starts_with("Org::"))
        .expect("Org entity present");
    let user_ent = witness
        .entities
        .iter()
        .find(|e| e.uid == witness.principal)
        .expect("principal entity present");
    assert!(
        user_ent.parents.contains(&org_ent.uid),
        "WitnessEntity.parents ({:?}) must match Entity.uid ({}) identically for single-quoted IDs",
        user_ent.parents,
        org_ent.uid
    );
    assert_eq!(
        replay_witness_externally(&m4_schema, &m4_policy, witness, true),
        Decision::Allow
    );
    m4_engine.close().await.unwrap();
}

#[tokio::test]
async fn n1_to_n5_and_export_trace_json_completeness() {
    let tmp = TempDir::new("n1-n5");

    // N1 + N5-timeout: solver_timeout_ms == 0, unknown single_parent_types, and unqualified namespace hint.
    let ns_schema_src = r#"
namespace Acme {
  entity Org;
  entity User in [Org];
  entity Doc tags String;
  action "read" appliesTo {
    principal: [User],
    resource: [Doc],
    context: { src_vpc: String },
  };
}
"#;
    let ns_schema = load_schema_str(ns_schema_src, Some(false)).unwrap();

    let zero_timeout = AnalyzerConfig {
        solver_timeout_ms: 0,
        ..AnalyzerConfig::default()
    };
    assert!(matches!(
        validate_config_against_schema(&zero_timeout, &ns_schema),
        Err(Error::ConfigParse(_))
    ));

    let missing_sp = AnalyzerConfig {
        single_parent_types: vec!["MissingType".into()],
        ..AnalyzerConfig::default()
    };
    assert!(matches!(
        validate_config_against_schema(&missing_sp, &ns_schema),
        Err(Error::ConfigParse(_))
    ));

    let unqualified_sp = AnalyzerConfig {
        single_parent_types: vec!["Org".into()],
        ..AnalyzerConfig::default()
    };
    match validate_config_against_schema(&unqualified_sp, &ns_schema) {
        Err(Error::ConfigParse(msg)) => {
            assert!(
                msg.contains("Acme::Org"),
                "unqualified single_parent_types error must suggest `Acme::Org`: {msg}"
            );
        }
        other => panic!("expected ConfigParse with Acme::Org hint, got {other:?}"),
    }

    let ns_schema_path = tmp.write("ns.cedarschema", ns_schema_src);
    let ns_policy_path = tmp.write(
        "ns.cedar",
        r#"
@id("ns-tagged-read")
permit(principal in Acme::Org::"o-1", action == Acme::Action::"read", resource)
when { resource.hasTag("env") && resource.getTag("env") == "prod" };
"#,
    );
    let bad_timeout_cfg = tmp.write("zero_timeout.json", r#"{"solver_timeout_ms": 0}"#);
    let bad_sp_cfg = tmp.write("unqual_sp.json", r#"{"single_parent_types": ["Org"]}"#);
    run_cli(&[
        "findings",
        "--schema",
        &ns_schema_path,
        "--config",
        &bad_timeout_cfg,
        "--policy",
        &ns_policy_path,
    ])
    .assert_code(2);
    let unqual_run = run_cli(&[
        "findings",
        "--schema",
        &ns_schema_path,
        "--config",
        &bad_sp_cfg,
        "--policy",
        &ns_policy_path,
    ]);
    unqual_run.assert_code(2);
    assert!(
        unqual_run.stderr.contains("Acme::Org"),
        "CLI stderr must suggest Acme::Org: {}",
        unqual_run.stderr
    );

    // N2: `resource.getTag("env") == "prod"` promoted to high-priority scalar dimension.
    let good_sp_cfg = tmp.write("good_sp.json", r#"{"single_parent_types": ["Acme::Org"]}"#);
    let trace_path = tmp.file("ns_trace.json");
    let ns_run = run_cli(&[
        "findings",
        "--schema",
        &ns_schema_path,
        "--config",
        &good_sp_cfg,
        "--policy",
        &ns_policy_path,
        "--export-trace",
        &trace_path,
        "--format",
        "json",
    ]);
    ns_run.assert_code(0);
    let ns_summary: SummaryReport = ns_run.json();
    let ns_trace: SaTraceReport =
        serde_json::from_str(&fs::read_to_string(&trace_path).unwrap()).unwrap();
    assert_eq!(ns_trace.envs.len(), 1);
    let tag_dim = ns_trace.envs[0]
        .dimensions
        .iter()
        .find(|d| d.key == r#"resource.getTag("env")"#)
        .unwrap_or_else(|| {
            panic!(
                "expected scalar getTag dim, got {:?}",
                ns_trace.envs[0].dimensions
            )
        });
    assert_eq!(tag_dim.kind, "scalar");
    assert_eq!(tag_dim.priority, "high");
    assert!(
        tag_dim.nodes[1].label.contains(r#"resource.hasTag("env")"#),
        "getTag scalar predicate must embed hasTag guard: {:?}",
        tag_dim.nodes
    );
    assert_eq!(ns_trace.envs[0].findings, ns_summary.envs[0].findings);

    // N3: Unsatisfiable `--access` mask in all envs exits with code 2.
    let unsat_access_path = tmp.write(
        "unsat_access.cedar",
        r#"
permit(principal, action == Acme::Action::"read", resource)
when { context.src_vpc == "vpc-1" && context.src_vpc == "vpc-2" };
"#,
    );
    let n3_run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &ns_schema_path,
        "--policy",
        &ns_policy_path,
        "--access",
        &unsat_access_path,
    ]);
    n3_run.assert_code(2);
    assert!(
        n3_run.stderr.contains("permits no satisfiable requests"),
        "expected N3 InvalidArgs message, got: {}",
        n3_run.stderr
    );

    // N4: `@id` annotation in ValidateFinding (JSON + text) & non-fatal ValidationWarning in ValidateReport.
    let n4_defect_path = tmp.write(
        "n4_defect.cedar",
        r#"
@id("impossible-rule-42")
permit(principal, action == Acme::Action::"read", resource)
when { context.src_vpc == "a" && context.src_vpc == "b" };
"#,
    );
    let n4_json_run = run_cli(&[
        "validate-policy",
        "--schema",
        &ns_schema_path,
        "--policy",
        &n4_defect_path,
        "--format",
        "json",
    ]);
    n4_json_run.assert_code(1);
    let n4_rep: ValidateReport = n4_json_run.json();
    let imp = n4_rep
        .findings
        .iter()
        .find(|f| f.kind == ValidateFindingKind::ImpossibleCondition)
        .expect("ImpossibleCondition finding");
    assert_eq!(imp.annotation_id.as_deref(), Some("impossible-rule-42"));

    let n4_text_run = run_cli(&[
        "validate-policy",
        "--schema",
        &ns_schema_path,
        "--policy",
        &n4_defect_path,
    ]);
    n4_text_run.assert_code(1);
    assert!(
        n4_text_run.stdout.contains(r#"(@id="impossible-rule-42")"#),
        "validate-policy text output must include (@id=\"...\"): {}",
        n4_text_run.stdout
    );

    // Mixed-script warning (`o-\u{0430}` has Latin + Cyrillic): clean == true, exit 0, warnings non-empty.
    let n4_warn_path = tmp.write(
        "n4_warn.cedar",
        "permit(principal, action == Acme::Action::\"read\", resource)\nwhen { context.src_vpc == \"vpc-\u{0430}\" };\n",
    );
    let n4_warn_run = run_cli(&[
        "validate-policy",
        "--schema",
        &ns_schema_path,
        "--policy",
        &n4_warn_path,
        "--format",
        "json",
    ]);
    n4_warn_run.assert_code(0);
    let warn_rep: ValidateReport = n4_warn_run.json();
    assert!(
        warn_rep.clean,
        "warnings must not flip clean=true: {warn_rep}"
    );
    assert!(
        !warn_rep.warnings.is_empty(),
        "mixed-script string must populate ValidateReport.warnings"
    );

    // N5: `--when` with trailing `// comment` + `--help` showing `[required]` on `--schema`.
    let comment_run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        &ns_schema_path,
        "--policy",
        &ns_policy_path,
        "--when",
        "context.src_vpc == \"vpc-a\" // trailing line comment",
    ]);
    comment_run.assert_code(1);

    let help_run = run_cli(&["--help"]);
    help_run.assert_code(0);
    assert!(
        help_run.stdout.contains("[required]"),
        "--help must document --schema as [required]:\n{}",
        help_run.stdout
    );

    // --export-trace structural completeness on cav2020_fig1.
    let cav_trace_path = tmp.file("cav_trace.json");
    let cav_run = run_cli(&[
        "findings",
        "--schema",
        fixture("cav2020_fig1", "schema.cedarschema")
            .to_str()
            .unwrap(),
        "--policy",
        fixture("cav2020_fig1", "policies.cedar").to_str().unwrap(),
        "--export-trace",
        &cav_trace_path,
        "--format",
        "json",
    ]);
    cav_run.assert_code(0);
    let cav_summary: SummaryReport = cav_run.json();
    let cav_trace: SaTraceReport =
        serde_json::from_str(&fs::read_to_string(&cav_trace_path).unwrap()).unwrap();
    assert_eq!(cav_trace.envs.len(), 1);
    let env_t = &cav_trace.envs[0];
    assert_eq!(env_t.dimensions.len(), 2);
    assert_eq!(env_t.total_state_space, 9); // (1+2) * (1+2)
    assert_eq!(env_t.findings.len(), 3);
    assert_eq!(env_t.queries_used, cav_summary.envs[0].queries_used);
    assert!(env_t.steps.iter().any(|s| s.kind == "fast_all_denies"));
    assert!(env_t.steps.iter().any(|s| s.kind == "bfs_query"
        && s.outcome == "disjoint_refined"
        && !s.enqueued_children.is_empty()));
    assert_eq!(
        env_t
            .steps
            .iter()
            .filter(|s| s.kind == "bfs_query" && s.outcome == "finding_accepted")
            .count(),
        3
    );
    assert!(
        env_t
            .steps
            .iter()
            .filter(|s| s.kind == "bfs_query")
            .all(|s| s.reduce_expr.is_some()),
        "every bfs_query step must record its Reduce(sigma) expression"
    );
}

// ===========================================================================
// PART 2: Enterprise AI Agent Tool Gateway & Cloud Data Lake Full Suite
// ===========================================================================

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
}

#[test]
fn enterprise_agent_gateway_end_to_end_findings_500_replay_guardrails_and_lint() {
    let tmp = TempDir::new("enterprise-gw");
    let schema_path = fixture("enterprise_agent_gateway", "schema.cedarschema");
    let policies_path = fixture("enterprise_agent_gateway", "policies.cedar");
    let config_path = fixture("enterprise_agent_gateway", "config.json");

    let schema = load_schema(&schema_path).unwrap();
    let policies = load_policy_set(&policies_path).unwrap();
    let config = load_config(Some(&config_path)).unwrap();
    validate_strict(&schema, &policies).expect("enterprise policies must strictly validate");
    validate_config_against_schema(&config, &schema).expect("enterprise config valid");

    // -----------------------------------------------------------------------
    // 1. `findings --export-ceiling --export-trace` across all 8 RequestEnvs
    // -----------------------------------------------------------------------
    let ceiling_path = tmp.file("enterprise_ceiling.cedar");
    let trace_path = tmp.file("enterprise_trace.json");

    let findings_run = run_cli(&[
        "findings",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--export-ceiling",
        &ceiling_path,
        "--export-trace",
        &trace_path,
        "--format",
        "json",
    ]);
    findings_run.assert_code(0);
    let summary: SummaryReport = findings_run.json();
    assert_eq!(summary.envs.len(), 8, "enterprise schema has 8 RequestEnvs");

    let trace: SaTraceReport =
        serde_json::from_str(&fs::read_to_string(&trace_path).unwrap()).unwrap();
    assert_eq!(trace.envs.len(), 8);

    // Verify all 8 enterprise environments complete without truncation and cover all 4 dimension kinds.
    assert!(
        summary.envs.iter().all(|e| !e.truncated),
        "all 8 enterprise environments should solve cleanly without truncation:\n{summary}"
    );
    let dim_kinds: BTreeSet<String> = trace
        .envs
        .iter()
        .flat_map(|e| e.dimensions.iter().map(|d| d.kind.clone()))
        .collect();
    for kind in ["scalar", "cidr", "single_parent", "boolean"] {
        assert!(
            dim_kinds.contains(kind),
            "enterprise trace must contain dimension kind `{kind}`, got {dim_kinds:?}"
        );
    }
    // Verify the 3-level IPv4 (/8 -> /16 -> /24) and IPv6 (/32 -> /48 -> /64) CIDR tree in Agent invokeTool.
    let agent_tool_trace = trace
        .envs
        .iter()
        .find(|e| {
            e.env.principal == "Corp::Id::Agent"
                && e.env.action == r#"Corp::Agent::Prod::Action::"invokeTool""#
        })
        .expect("Agent invokeTool trace present");
    let cidr_dim = agent_tool_trace
        .dimensions
        .iter()
        .find(|d| d.key == "context.src_ip")
        .expect("context.src_ip CIDR dim present");
    assert_eq!(cidr_dim.kind, "cidr");
    assert_eq!(
        cidr_dim.nodes.len(),
        7,
        "expected TOP + 3 IPv4 + 3 IPv6 CIDR nodes, got {:?}",
        cidr_dim.nodes
    );

    let ceiling_text = fs::read_to_string(&ceiling_path).unwrap();
    let ceiling_pset: PolicySet = ceiling_text.parse().unwrap_or_else(|e| {
        panic!("exported enterprise ceiling invalid Cedar: {e}\n{ceiling_text}")
    });
    validate_strict(&schema, &ceiling_pset)
        .expect("exported enterprise ceiling must pass strict validation");

    // -----------------------------------------------------------------------
    // 2. 500 randomized concrete requests + entity graphs soundness replay
    // -----------------------------------------------------------------------
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let auth = Authorizer::new();

    let tenants = ["t-alpha", "t-alpha", "t-beta", "t-gamma"];
    let roles = [
        "planner",
        "data_reader",
        "sec_auditor",
        "contractor",
        "nda_verified",
    ];
    let tags = [
        None,
        Some("public"),
        Some("public"),
        Some("internal"),
        Some("restricted"),
    ];
    let ips = [
        "10.0.1.5",
        "10.20.1.5",
        "10.20.99.42",
        "2001:db8:0:0:0:0:0:1",
        "2001:db8:42:0:0:0:0:7",
        "2001:db8:42:99:0:0:0:9",
        "192.168.1.10",
    ];
    let durations = ["10m", "20m", "25m", "45m", "150m"];
    let decimals = ["0.10", "0.15", "0.18", "0.30", "0.50"];
    let regions = ["us-east", "us-east", "eu-west"];
    let tool_tiers = ["standard", "standard", "privileged"];

    let mut allow_count = 0usize;
    let mut deny_count = 0usize;

    for i in 0..500usize {
        let guided = i < 160;
        let rule_bucket = i % 8;
        let is_agent = if guided {
            matches!(rule_bucket, 0 | 1 | 3 | 6)
        } else {
            i % 2 == 0
        };
        let tenant = if guided && rule_bucket == 1 {
            "t-beta"
        } else if guided {
            "t-alpha"
        } else {
            rng.pick(&tenants)
        };
        let suspended = if guided {
            rng.below(10) == 0
        } else {
            rng.below(6) == 0
        };

        // Single-parent Tenant + multi-membership Role DAG.
        let mut p_parents = vec![serde_json::json!({ "type": "Corp::Id::Tenant", "id": tenant })];
        for (ri, rname) in roles.iter().enumerate() {
            let include = if guided {
                ri < 3 || rng.below(5) == 0
            } else if ri < 3 {
                rng.below(3) != 0
            } else {
                rng.below(4) == 0
            };
            if include {
                p_parents.push(serde_json::json!({ "type": "Corp::Id::Role", "id": rname }));
            }
        }

        let op_id = format!("op{i}");
        let agent_id = format!("ag{i}");
        let principal_uid_str = if is_agent {
            format!(r#"Corp::Id::Agent::"{agent_id}""#)
        } else {
            format!(r#"Corp::Id::HumanOperator::"{op_id}""#)
        };

        // Pick an action compatible with principal type.
        let action_choice = if guided {
            match rule_bucket {
                0..=2 => 0,
                3 | 4 => 1,
                5 | 6 => 2,
                _ => 3,
            }
        } else if is_agent {
            rng.below(3) // invokeTool, queryDataset, readSecret
        } else {
            rng.below(4) // + adminPurge
        };
        let (action_str, res_kind) = match action_choice {
            0 => (r#"Corp::Agent::Prod::Action::"invokeTool""#, "McpTool"),
            1 => (r#"Corp::Agent::Prod::Action::"queryDataset""#, "Dataset"),
            2 => (r#"Corp::Agent::Prod::Action::"readSecret""#, "SecretVault"),
            _ => (
                r#"Corp::Agent::Prod::Action::"adminPurge""#,
                if rng.below(2) == 0 {
                    "Dataset"
                } else {
                    "SecretVault"
                },
            ),
        };

        let owner_id = if !is_agent && (guided || rng.below(2) == 0) {
            op_id.clone()
        } else {
            "op_other".to_string()
        };
        let res_id = format!("res{i}");
        let res_uid_str = format!(r#"Corp::Agent::Prod::{res_kind}::"{res_id}""#);
        let tag_opt = if guided && rule_bucket == 4 {
            Some("internal")
        } else if guided && matches!(rule_bucket, 1 | 6) {
            Some("public")
        } else {
            tags[rng.below(tags.len())]
        };

        let mut res_entity = match res_kind {
            "McpTool" => serde_json::json!({
                "uid": { "type": "Corp::Agent::Prod::McpTool", "id": res_id },
                "attrs": {
                    "tool_tier": rng.pick(&tool_tiers),
                    "owner_tenant": { "__entity": { "type": "Corp::Id::Tenant", "id": rng.pick(&tenants) } },
                },
                "parents": [],
            }),
            "Dataset" => serde_json::json!({
                "uid": { "type": "Corp::Agent::Prod::Dataset", "id": res_id },
                "attrs": {
                    "region": rng.pick(&regions),
                    "pii": if guided { rng.below(5) == 0 } else { rng.below(3) == 0 },
                    "dataset_owner": { "__entity": { "type": "Corp::Id::HumanOperator", "id": owner_id } },
                },
                "parents": [],
            }),
            _ => {
                let rotation_days = [15i64, 60, 120][rng.below(3)];
                serde_json::json!({
                    "uid": { "type": "Corp::Agent::Prod::SecretVault", "id": res_id },
                    "attrs": {
                        "rotation_days": rotation_days,
                        "vault_owner": { "__entity": { "type": "Corp::Id::HumanOperator", "id": owner_id } },
                    },
                    "parents": [],
                })
            }
        };
        if let Some(cls) = tag_opt {
            res_entity["tags"] = serde_json::json!({ "classification": cls });
        }

        let mut entities_arr = vec![
            serde_json::json!({ "uid": { "type": "Corp::Id::Tenant", "id": "t-alpha" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Tenant", "id": "t-beta" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Tenant", "id": "t-gamma" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Role", "id": "planner" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Role", "id": "data_reader" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Role", "id": "sec_auditor" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Role", "id": "contractor" }, "attrs": {}, "parents": [] }),
            serde_json::json!({ "uid": { "type": "Corp::Id::Role", "id": "nda_verified" }, "attrs": {}, "parents": [] }),
            serde_json::json!({
                "uid": { "type": "Corp::Id::HumanOperator", "id": "op_other" },
                "attrs": { "suspended": false, "clearance": 5 },
                "parents": [{ "type": "Corp::Id::Tenant", "id": "t-alpha" }],
            }),
            res_entity,
        ];
        if is_agent {
            entities_arr.push(serde_json::json!({
                "uid": { "type": "Corp::Id::Agent", "id": agent_id },
                "attrs": { "suspended": suspended, "model_tier": "frontier" },
                "parents": p_parents,
            }));
        } else {
            entities_arr.push(serde_json::json!({
                "uid": { "type": "Corp::Id::HumanOperator", "id": op_id },
                "attrs": { "suspended": suspended, "clearance": 5 },
                "parents": p_parents,
            }));
        }

        let entities =
            Entities::from_json_value(serde_json::Value::Array(entities_arr), Some(&schema))
                .unwrap_or_else(|e| panic!("sample {i} entities invalid: {e}"));

        let chosen_ip = if guided && rng.below(5) != 0 {
            if rng.below(2) == 0 {
                "10.20.1.5"
            } else {
                "2001:db8:42:0:0:0:0:7"
            }
        } else {
            rng.pick(&ips)
        };
        let chosen_dur = if guided && rng.below(5) != 0 {
            "20m"
        } else {
            rng.pick(&durations)
        };
        let chosen_dec = if guided && rng.below(5) != 0 {
            "0.15"
        } else {
            rng.pick(&decimals)
        };
        let mut ctx_obj = serde_json::json!({
            "src_ip": { "__extn": { "fn": "ip", "arg": chosen_ip } },
            "session_age": { "__extn": { "fn": "duration", "arg": chosen_dur } },
            "risk_score": { "__extn": { "fn": "decimal", "arg": chosen_dec } },
        });
        if guided || rng.below(5) != 0 {
            let mut audit = serde_json::Map::new();
            if guided || rng.below(4) != 0 {
                audit.insert("ticket".into(), serde_json::json!("SEC-101"));
            }
            if guided || rng.below(3) != 0 {
                audit.insert(
                    "approved_by".into(),
                    serde_json::json!(if guided || rng.below(3) != 0 {
                        "ciso"
                    } else {
                        "lead"
                    }),
                );
            }
            if guided || rng.below(3) != 0 {
                audit.insert(
                    "env_meta".into(),
                    serde_json::json!({
                        "env": if guided || rng.below(3) != 0 { "prod" } else { "staging" },
                        "tier": if guided || rng.below(3) != 0 { 1 } else { 2 },
                    }),
                );
            }
            ctx_obj["audit"] = serde_json::Value::Object(audit);
        }

        let a_uid: EntityUid = action_str.parse().unwrap();
        let ctx = Context::from_json_value(ctx_obj, Some((&schema, &a_uid)))
            .unwrap_or_else(|e| panic!("sample {i} context invalid: {e}"));
        let req = Request::new(
            principal_uid_str.parse().unwrap(),
            a_uid,
            res_uid_str.parse().unwrap(),
            ctx,
            Some(&schema),
        )
        .unwrap();

        let d_orig = auth.is_authorized(&req, &policies, &entities).decision();
        let d_ceil = auth
            .is_authorized(&req, &ceiling_pset, &entities)
            .decision();
        match d_orig {
            Decision::Allow => {
                allow_count += 1;
                assert_eq!(
                    d_ceil,
                    Decision::Allow,
                    "SOUNDNESS VIOLATION on enterprise sample {i}: orig Allow, ceiling Deny"
                );
            }
            Decision::Deny => deny_count += 1,
        }
    }
    assert!(
        allow_count >= 25,
        "500 samples must contain meaningful Allow traffic (got {allow_count})"
    );
    assert!(
        deny_count >= 100,
        "500 samples must contain substantial Deny traffic (got {deny_count})"
    );

    // -----------------------------------------------------------------------
    // 3. `check-no-new-access`: ceiling regression PASS + escalation PR FAIL
    // -----------------------------------------------------------------------
    let baseline_check = run_cli(&[
        "check-no-new-access",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--existing",
        &ceiling_path,
        "--new",
        policies_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    baseline_check.assert_code(0);
    let baseline_diff: NoNewAccessReport = baseline_check.json();
    assert!(
        !baseline_diff.has_new_access,
        "baseline policies must remain strictly inside exported ceiling: {baseline_diff}"
    );

    // Escalation PR: grants Tenant::"t-beta" Agent readSecret on "confidential" SecretVault.
    let escalated_src = format!(
        "{}\n@id(\"pr-escalate-beta-secret\")\npermit(\n  principal is Corp::Id::Agent in Corp::Id::Tenant::\"t-beta\",\n  action == Corp::Agent::Prod::Action::\"readSecret\",\n  resource is Corp::Agent::Prod::SecretVault\n)\nwhen {{\n  resource.hasTag(\"classification\") && resource.getTag(\"classification\") == \"confidential\"\n}};\n",
        fs::read_to_string(&policies_path).unwrap()
    );
    let escalated_path = tmp.write("pr_escalated.cedar", &escalated_src);
    let pr_check = run_cli(&[
        "check-no-new-access",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--existing",
        policies_path.to_str().unwrap(),
        "--new",
        &escalated_path,
        "--format",
        "json",
    ]);
    pr_check.assert_code(1);
    let pr_diff: NoNewAccessReport = pr_check.json();
    assert!(pr_diff.has_new_access);
    let esc_witness = pr_diff
        .envs
        .iter()
        .find_map(|e| e.new_access_witness.as_ref())
        .expect("escalation PR must yield a concrete new_access_witness");

    let escalated_pset: PolicySet = escalated_src.parse().unwrap();
    assert_eq!(
        replay_witness_externally(&schema, &escalated_pset, esc_witness, true),
        Decision::Allow,
        "external replay of escalation PR witness must Allow on new policy"
    );
    assert_eq!(
        replay_witness_externally(&schema, &policies, esc_witness, true),
        Decision::Deny,
        "external replay of escalation PR witness must Deny on baseline policy"
    );

    // -----------------------------------------------------------------------
    // 4. `check-access-not-granted`: --when & --access guardrails
    // -----------------------------------------------------------------------
    // Quarantined IPv4 /24 must be denied on invokeTool/queryDataset/readSecret.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--action",
        r#"Corp::Agent::Prod::Action::"ToolGroup""#,
        "--when",
        r#"context.src_ip.isInRange(ip("10.20.99.42/32"))"#,
    ])
    .assert_code(0);

    // Quarantined IPv6 /64 must be denied on ToolGroup and DataGroup.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--action",
        r#"Corp::Agent::Prod::Action::"DataGroup""#,
        "--when",
        r#"context.src_ip.isInRange(ip("2001:db8:42:99::7/128"))"#,
    ])
    .assert_code(0);

    // Human contractor without NDA must be denied on ToolGroup.
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--action",
        r#"Corp::Agent::Prod::Action::"ToolGroup""#,
        "--when",
        r#"principal is Corp::Id::HumanOperator && principal in Corp::Id::Role::"contractor" && !(principal in Corp::Id::Role::"nda_verified")"#,
    ])
    .assert_code(0);

    // --access mode: Agent accessing any `restricted`-tagged SecretVault is forbidden -> PASS (exit 0).
    let restricted_secret_access = tmp.write(
        "restricted_secret.cedar",
        r#"
permit(
  principal is Corp::Id::Agent,
  action == Corp::Agent::Prod::Action::"readSecret",
  resource is Corp::Agent::Prod::SecretVault
)
when {
  resource.hasTag("classification") && resource.getTag("classification") == "restricted"
};
"#,
    );
    run_cli(&[
        "check-access-not-granted",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--access",
        &restricted_secret_access,
    ])
    .assert_code(0);

    // --access mode: Agent breakglass on `public`-tagged SecretVault IS reachable -> FAIL (exit 1) + external replay.
    let public_secret_access = tmp.write(
        "public_secret.cedar",
        r#"
permit(
  principal is Corp::Id::Agent,
  action == Corp::Agent::Prod::Action::"readSecret",
  resource is Corp::Agent::Prod::SecretVault
)
when {
  resource.hasTag("classification") && resource.getTag("classification") == "public"
};
"#,
    );
    let breakglass_run = run_cli(&[
        "check-access-not-granted",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        policies_path.to_str().unwrap(),
        "--access",
        &public_secret_access,
        "--format",
        "json",
    ]);
    breakglass_run.assert_code(1);
    let breakglass_rep: AccessNotGrantedReport = breakglass_run.json();
    assert_eq!(breakglass_rep.violations.len(), 1);
    let bg_witness = &breakglass_rep.violations[0].witness;
    assert_eq!(
        replay_witness_externally(&schema, &policies, bg_witness, true),
        Decision::Allow,
        "external replay of breakglass witness with Cedar v4 tags must Allow"
    );

    // -----------------------------------------------------------------------
    // 5. `validate-policy` complex enterprise defect diagnostics
    // -----------------------------------------------------------------------
    let defective_enterprise = tmp.write(
        "enterprise_defects.cedar",
        &format!(
            "{}\n\
@id(\"defect-impossible-dual-tenant\")\n\
permit(\n\
  principal is Corp::Id::Agent in Corp::Id::Tenant::\"t-alpha\",\n\
  action == Corp::Agent::Prod::Action::\"invokeTool\",\n\
  resource is Corp::Agent::Prod::McpTool\n\
)\n\
when {{ (principal in Corp::Id::Tenant::\"t-alpha\") == (principal in Corp::Id::Tenant::\"t-beta\") }};\n\
\n\
@id(\"defect-shadowed-dup\")\n\
permit(\n\
  principal is Corp::Id::Agent in Corp::Id::Tenant::\"t-beta\",\n\
  action == Corp::Agent::Prod::Action::\"invokeTool\",\n\
  resource is Corp::Agent::Prod::McpTool\n\
)\n\
when {{\n\
  (context.src_ip.isInRange(ip(\"10.20.0.0/16\"))\n\
      || context.src_ip.isInRange(ip(\"2001:db8:42::/48\")))\n\
    && resource.hasTag(\"classification\")\n\
    && resource.getTag(\"classification\") == \"public\"\n\
}};\n\
\n\
@id(\"defect-runtime-overflow\")\n\
permit(\n\
  principal is Corp::Id::HumanOperator,\n\
  action == Corp::Agent::Prod::Action::\"readSecret\",\n\
  resource is Corp::Agent::Prod::SecretVault\n\
)\n\
when {{ resource.rotation_days + 1 > 0 }};\n",
            fs::read_to_string(&policies_path).unwrap()
        ),
    );

    let val_run = run_cli(&[
        "validate-policy",
        "--schema",
        schema_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
        "--policy",
        &defective_enterprise,
        "--format",
        "json",
    ]);
    val_run.assert_code(1);
    let val_rep: ValidateReport = val_run.json();
    assert!(!val_rep.clean);

    assert!(
        val_rep.findings.iter().any(|f| {
            f.kind == ValidateFindingKind::ImpossibleCondition
                && f.annotation_id.as_deref() == Some("defect-impossible-dual-tenant")
        }),
        "must detect single-parent ImpossibleCondition with @id: {val_rep}"
    );
    assert!(
        val_rep.findings.iter().any(|f| {
            f.kind == ValidateFindingKind::ShadowedPermit
                && f.annotation_id.as_deref() == Some("defect-shadowed-dup")
        }),
        "must detect ShadowedPermit duplicate with @id: {val_rep}"
    );
    assert!(
        val_rep.findings.iter().any(|f| {
            f.kind == ValidateFindingKind::RuntimeError
                && f.annotation_id.as_deref() == Some("defect-runtime-overflow")
        }),
        "must detect Long overflow RuntimeError with @id: {val_rep}"
    );
    assert!(
        val_rep
            .findings
            .iter()
            .any(|f| f.kind == ValidateFindingKind::ForbidOverride && f.annotation_id.is_some()),
        "must detect ForbidOverride with @id on enterprise rules: {val_rep}"
    );
}
