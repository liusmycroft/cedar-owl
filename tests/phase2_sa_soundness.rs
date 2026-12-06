//! Phase 2 acceptance suite: Stratified Abstraction soundness, precision probes,
//! ceiling export legality, budget degradation, and randomized coverage checks.

use std::path::{Path, PathBuf};

use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request};

use cedar_owl::checks;
use cedar_owl::sa;
use cedar_owl::{
    AccessNotGrantedReport, AnalyzerConfig, EnvSummary, Finding, SummaryReport, SymEngine,
    load_policy_set, load_schema, load_schema_str, validate_strict,
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn fixture_file(group: &str, file: &str) -> PathBuf {
    fixtures_root().join(group).join(file)
}

/// Whitespace-insensitive canonical form with fully-wrapping parentheses stripped,
/// so assertions tolerate formatting variance without weakening semantics.
fn canon(pred: &str) -> String {
    let mut s: String = pred.chars().filter(|c| !c.is_whitespace()).collect();
    loop {
        if !(s.starts_with('(') && s.ends_with(')')) {
            break;
        }
        let mut depth = 0i32;
        let mut wraps = true;
        for (i, c) in s.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && i != s.len() - 1 {
                        wraps = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps {
            s = s[1..s.len() - 1].to_string();
        } else {
            break;
        }
    }
    s
}

/// Non-TOP (constrained) dimensions of a finding as `(key, canonical predicate)` pairs.
fn constrained(finding: &Finding) -> Vec<(String, String)> {
    finding
        .predicates
        .iter()
        .filter(|(_, v)| v.as_str() != "TOP")
        .map(|(k, v)| (k.clone(), canon(v)))
        .collect()
}

fn dim(finding: &Finding, key: &str) -> String {
    canon(
        finding
            .predicates
            .get(key)
            .unwrap_or_else(|| panic!("finding {finding} missing dimension `{key}`")),
    )
}

async fn check_when_not_granted(
    engine: &mut SymEngine,
    policies: &PolicySet,
    when_expr: &str,
) -> AccessNotGrantedReport {
    let action: EntityUid = r#"Action::"read""#.parse().unwrap();
    checks::check_access_not_granted_when(
        engine,
        policies,
        when_expr,
        Some(&action),
        &AnalyzerConfig::default(),
    )
    .await
    .unwrap_or_else(|e| panic!("check_access_not_granted_when failed for `{when_expr}`: {e}"))
}

/// Coverage soundness: original policies must formally imply the exported ceiling
/// in every schema request environment.
async fn assert_ceiling_sound(engine: &mut SymEngine, policies: &PolicySet, ceiling: &PolicySet) {
    let envs = engine.request_envs();
    assert!(!envs.is_empty());
    for env in &envs {
        let cp_orig = engine.compile_pset(policies, env).unwrap();
        let cp_ceiling = engine.compile_pset(ceiling, env).unwrap();
        assert!(
            engine
                .check_implies_opt(&cp_orig, &cp_ceiling)
                .await
                .unwrap(),
            "coverage soundness violated: original policies do not imply exported ceiling in env ({}, {}, {})",
            env.principal(),
            env.action(),
            env.resource()
        );
    }
}

fn export_and_parse_ceiling(report: &SummaryReport) -> PolicySet {
    let src = sa::export_ceiling(report).expect("export_ceiling must succeed");
    src.parse::<PolicySet>()
        .unwrap_or_else(|e| panic!("exported ceiling is not a legal Cedar PolicySet: {e}\n{src}"))
}

// ---------------------------------------------------------------------------
// 1. CAV 2020 Fig. 1: exact three findings + formal ceiling soundness + probes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cav2020_fig1_exact_three_findings_and_ceiling_soundness() {
    let schema = load_schema(&fixture_file("cav2020_fig1", "schema.cedarschema")).unwrap();
    let policies = load_policy_set(&fixture_file("cav2020_fig1", "policies.cedar")).unwrap();
    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    let report = sa::summarize(&mut engine, &policies, &cfg).await.unwrap();
    assert_eq!(
        report.envs.len(),
        1,
        "cav2020_fig1 has exactly one RequestEnv"
    );
    let es = &report.envs[0];
    assert!(
        !es.truncated,
        "default budget must not truncate cav2020_fig1"
    );

    let mut dims = es.dimensions.clone();
    dims.sort();
    assert_eq!(dims, vec!["context.src_vpc", "principal.org_id"]);

    assert_eq!(
        es.findings.len(),
        3,
        "expected exactly 3 findings, got:\n{es}"
    );
    assert!(
        es.findings.iter().all(|f| !f.approximate),
        "all cav2020_fig1 findings must be exact under the default budget"
    );

    // (src_vpc, org_id) canonical predicate pairs; each must appear exactly once.
    let expected = [
        (r#"context.src_vpc=="vpc-a""#, "TOP"),
        ("TOP", r#"principal.org_id=="o-2""#),
        (r#"context.src_vpc=="vpc-b""#, r#"principal.org_id=="o-1""#),
    ];
    for (vpc_pred, org_pred) in expected {
        let matches = es
            .findings
            .iter()
            .filter(|f| {
                dim(f, "context.src_vpc") == vpc_pred && dim(f, "principal.org_id") == org_pred
            })
            .count();
        assert_eq!(
            matches, 1,
            "expected exactly one finding with (src_vpc={vpc_pred}, org_id={org_pred}), got {matches}:\n{es}"
        );
    }
    for f in &es.findings {
        assert_eq!(
            f.predicates.len(),
            2,
            "finding must cover both dimensions: {f}"
        );
    }

    // Exported ceiling must be legal, strictly valid, and formally implied by the original.
    let ceiling_pset = export_and_parse_ceiling(&report);
    validate_strict(&schema, &ceiling_pset).expect("exported ceiling must pass strict validation");
    assert_ceiling_sound(&mut engine, &policies, &ceiling_pset).await;

    // Over-approximation point {vpc-b, o-2}: covered by F2 but actually forbidden.
    let denied = check_when_not_granted(
        &mut engine,
        &policies,
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-2""#,
    )
    .await;
    assert!(denied.not_granted, "point {{vpc-b, o-2}} must be denied");
    assert!(
        denied.violations.is_empty(),
        "denied check must carry no violations"
    );

    // Genuine allow point {vpc-b, o-1}: forbid exempts o-1.
    let allowed = check_when_not_granted(
        &mut engine,
        &policies,
        r#"context.src_vpc == "vpc-b" && principal.org_id == "o-1""#,
    )
    .await;
    assert!(
        !allowed.not_granted,
        "point {{vpc-b, o-1}} must be accessible"
    );
    assert!(
        !allowed.violations.is_empty(),
        "granted access check must carry a violation witness"
    );

    engine.close().await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. Multi-group DAG: Option-A single-child lattices, no 2^3 leaf blowup, probes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dag_multi_group_option_a_and_probes() {
    let schema = load_schema(&fixture_file("dag_multi_group", "schema.cedarschema")).unwrap();
    let policies = load_policy_set(&fixture_file("dag_multi_group", "policies.cedar")).unwrap();
    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    let report = sa::summarize(&mut engine, &policies, &cfg).await.unwrap();
    assert_eq!(report.envs.len(), 1);
    let es = &report.envs[0];
    assert!(!es.truncated);
    assert_eq!(
        es.dimensions.len(),
        3,
        "one polarity-aware dimension per group"
    );
    assert_eq!(es.findings.len(), 2, "expected exactly 2 findings:\n{es}");
    assert!(
        es.queries_used < 8,
        "SA must not degenerate into 2^3 full-leaf search (queries_used={})",
        es.queries_used
    );
    assert!(es.findings.iter().all(|f| !f.approximate));

    let eng_pred = canon(r#"principal in Group::"eng""#);
    let partner_pred = canon(r#"principal in Group::"partner""#);
    let nda_pred = canon(r#"principal in Group::"nda_signed""#);

    // F1: only `in Group::"eng"` constrained, every other dimension TOP.
    let eng_findings: Vec<&Finding> = es
        .findings
        .iter()
        .filter(|f| {
            let c = constrained(f);
            c.len() == 1 && c[0].1 == eng_pred
        })
        .collect();
    assert_eq!(
        eng_findings.len(),
        1,
        "expected exactly one eng-only finding:\n{es}"
    );
    let k_eng = constrained(eng_findings[0])[0].0.clone();

    // F2: partner AND nda_signed constrained, eng dimension stays TOP.
    let partner_findings: Vec<&Finding> = es
        .findings
        .iter()
        .filter(|f| {
            let mut vals: Vec<String> = constrained(f).into_iter().map(|(_, v)| v).collect();
            vals.sort();
            let mut want = vec![partner_pred.clone(), nda_pred.clone()];
            want.sort();
            vals == want && dim(f, &k_eng) == "TOP"
        })
        .collect();
    assert_eq!(
        partner_findings.len(),
        1,
        "expected exactly one partner+nda_signed finding with eng=TOP:\n{es}"
    );

    // carol: in eng AND partner but NOT nda_signed -> forbid fires, eng permit cannot cancel it.
    let carol = check_when_not_granted(
        &mut engine,
        &policies,
        r#"principal in Group::"eng" && principal in Group::"partner" && !(principal in Group::"nda_signed")"#,
    )
    .await;
    assert!(
        carol.not_granted,
        "carol (eng+partner, no NDA) must be denied"
    );
    assert!(carol.violations.is_empty());

    // alice: eng only.
    let alice = check_when_not_granted(
        &mut engine,
        &policies,
        r#"principal in Group::"eng" && !(principal in Group::"partner") && !(principal in Group::"nda_signed")"#,
    )
    .await;
    assert!(!alice.not_granted, "alice (eng only) must be accessible");
    assert!(!alice.violations.is_empty());

    // dave: partner + nda_signed, not eng.
    let dave = check_when_not_granted(
        &mut engine,
        &policies,
        r#"principal in Group::"partner" && principal in Group::"nda_signed" && !(principal in Group::"eng")"#,
    )
    .await;
    assert!(
        !dave.not_granted,
        "dave (partner+nda_signed) must be accessible"
    );
    assert!(!dave.violations.is_empty());

    engine.close().await.unwrap();
}

// ---------------------------------------------------------------------------
// 3. CIDR hierarchy: prefix-tree lattice emits only the /8 node, probes at /32
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cidr_hierarchy_prefix_tree_and_probes() {
    let schema = load_schema(&fixture_file("cidr_hierarchy", "schema.cedarschema")).unwrap();
    let policies = load_policy_set(&fixture_file("cidr_hierarchy", "policies.cedar")).unwrap();
    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    let report = sa::summarize(&mut engine, &policies, &cfg).await.unwrap();
    assert_eq!(report.envs.len(), 1);
    let es = &report.envs[0];
    assert!(!es.truncated);
    assert_eq!(es.dimensions.len(), 1);
    assert_eq!(
        es.findings.len(),
        1,
        "expected a single finding at the /8 node (no redundant /16 emission):\n{es}"
    );
    let f = &es.findings[0];
    assert!(!f.approximate);
    let c = constrained(f);
    assert_eq!(
        c.len(),
        1,
        "finding must constrain exactly the src_ip dimension"
    );
    assert_eq!(
        c[0].1,
        canon(r#"context.src_ip.isInRange(ip("10.0.0.0/8"))"#),
        "finding must sit at 10.0.0.0/8, got: {f}"
    );
    assert!(
        !c[0].1.contains("10.1.0.0/16"),
        "the entirely-forbidden /16 child must not be emitted: {f}"
    );

    let ceiling_pset = export_and_parse_ceiling(&report);
    validate_strict(&schema, &ceiling_pset).unwrap();
    assert_ceiling_sound(&mut engine, &policies, &ceiling_pset).await;

    // Quarantined host inside 10.1.0.0/16: permit matches but forbid wins.
    let quarantined = check_when_not_granted(
        &mut engine,
        &policies,
        r#"context.src_ip.isInRange(ip("10.1.2.3/32"))"#,
    )
    .await;
    assert!(quarantined.not_granted, "10.1.2.3/32 must be denied");
    assert!(quarantined.violations.is_empty());

    // Inside /8, outside /16.
    let allowed = check_when_not_granted(
        &mut engine,
        &policies,
        r#"context.src_ip.isInRange(ip("10.2.3.4/32"))"#,
    )
    .await;
    assert!(!allowed.not_granted, "10.2.3.4/32 must be accessible");
    assert!(!allowed.violations.is_empty());

    engine.close().await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. Negative-polarity atom + optional attribute; budget degradation soundness
// ---------------------------------------------------------------------------

const POLARITY_SCHEMA: &str = r#"
entity User = {
  blocked: Bool,
};

entity Resource;

action "read" appliesTo {
  principal: [User],
  resource: [Resource],
  context: {
    tag?: String,
  },
};
"#;

const POLARITY_POLICIES: &str = r#"
permit(principal, action == Action::"read", resource)
when { !principal.blocked };

permit(principal, action == Action::"read", resource)
when { context has tag && context.tag == "v1" };
"#;

#[tokio::test]
async fn polarity_negative_atom_and_budget_guardrails() {
    let schema = load_schema_str(POLARITY_SCHEMA, Some(false)).unwrap();
    let policies: PolicySet = POLARITY_POLICIES.parse().unwrap();
    validate_strict(&schema, &policies).unwrap();
    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();

    // Full-budget run: the negative literal !(principal.blocked) must be selected.
    let report = sa::summarize(&mut engine, &policies, &cfg).await.unwrap();
    assert_eq!(report.envs.len(), 1);
    let es = &report.envs[0];
    assert!(!es.truncated);
    assert!(
        es.findings.iter().any(|f| {
            constrained(f).iter().any(|(_, v)| {
                v.contains("!principal.blocked") || v.contains("!(principal.blocked)")
            })
        }),
        "SA must surface the negative literal !(principal.blocked):\n{es}"
    );
    assert!(
        es.findings
            .iter()
            .any(|f| constrained(f).iter().any(|(_, v)| v.contains("tag"))),
        "SA must surface the optional-attribute tag dimension:\n{es}"
    );

    let ceiling_pset = export_and_parse_ceiling(&report);
    validate_strict(&schema, &ceiling_pset).unwrap();
    assert_ceiling_sound(&mut engine, &policies, &ceiling_pset).await;

    // Budget of 1 query: must degrade gracefully, flag approximation, and stay sound.
    let tiny_cfg = AnalyzerConfig {
        max_queries: 1,
        ..AnalyzerConfig::default()
    };
    let degraded = sa::summarize(&mut engine, &policies, &tiny_cfg)
        .await
        .unwrap();
    assert_eq!(degraded.envs.len(), 1);
    let ds = &degraded.envs[0];
    assert!(
        ds.truncated,
        "max_queries=1 must mark the summary truncated"
    );
    assert!(
        !ds.findings.is_empty(),
        "degraded summary must still emit findings"
    );
    assert!(
        ds.findings.iter().any(|f| f.approximate),
        "degraded summary must contain an approximate finding:\n{ds}"
    );

    let degraded_ceiling = export_and_parse_ceiling(&degraded);
    validate_strict(&schema, &degraded_ceiling).unwrap();
    assert_ceiling_sound(&mut engine, &policies, &degraded_ceiling).await;

    engine.close().await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. Property-based: >= 1,200 deterministic random concrete requests, zero misses
// ---------------------------------------------------------------------------

/// Deterministic xorshift64* PRNG (no third-party dependency).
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

const COMBINED_SCHEMA: &str = r#"
entity Group;

entity User in [Group] = {
  org_id: String,
  blocked: Bool,
};

entity Resource;
entity Doc;

action "read" appliesTo {
  principal: [User],
  resource: [Resource, Doc],
  context: {
    src_vpc: String,
    src_ip: ipaddr,
  },
};
"#;

const GROUPS: [&str; 3] = ["eng", "partner", "nda_signed"];
const ORGS: [&str; 5] = ["o-1", "o-2", "o-999", "o-7", "o-42"];
const VPCS: [&str; 4] = ["vpc-a", "vpc-b", "vpc-random", "vpc-x"];
const BOUNDARY_IPS: [&str; 9] = [
    "10.0.0.1",
    "10.1.2.3",
    "10.2.3.4",
    "10.255.255.255",
    "10.1.0.0",
    "10.1.255.255",
    "192.168.1.1",
    "11.0.0.1",
    "10.2.0.0",
];

/// Export a single finding as a standalone ceiling policy set (Irreducibility sampling).
fn single_finding_ceiling(es: &EnvSummary, finding: &Finding) -> PolicySet {
    let mini = SummaryReport {
        envs: vec![EnvSummary {
            env: es.env.clone(),
            dimensions: es.dimensions.clone(),
            findings: vec![finding.clone()],
            queries_used: 0,
            truncated: false,
        }],
        exported_ceiling: None,
    };
    export_and_parse_ceiling(&mini)
}

#[tokio::test]
async fn property_based_1000_random_requests_soundness() {
    let schema = load_schema_str(COMBINED_SCHEMA, Some(false)).unwrap();

    // Combined policy set: cav2020_fig1 (scalar dims + forbid), dag_multi_group
    // (multi-membership DAG), cidr_hierarchy (prefix tree), plus a boolean-flag forbid.
    let mut combined_src = String::new();
    for group in ["cav2020_fig1", "dag_multi_group", "cidr_hierarchy"] {
        combined_src.push_str(
            &std::fs::read_to_string(fixture_file(group, "policies.cedar"))
                .unwrap_or_else(|e| panic!("read {group}/policies.cedar: {e}")),
        );
        combined_src.push('\n');
    }
    combined_src.push_str(
        "forbid(principal, action == Action::\"read\", resource) when { principal.blocked };\n",
    );
    let policies: PolicySet = combined_src.parse().unwrap();
    validate_strict(&schema, &policies).expect("combined policy set must strictly validate");

    let cfg = AnalyzerConfig::default();
    let mut engine = SymEngine::new(&schema, &cfg).unwrap();
    let report = sa::summarize(&mut engine, &policies, &cfg).await.unwrap();
    engine.close().await.unwrap();
    assert!(!report.envs.is_empty());

    let ceiling_pset = export_and_parse_ceiling(&report);
    validate_strict(&schema, &ceiling_pset).unwrap();

    // --- Generate >= 1,200 deterministic random concrete requests + entity graphs ---
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let auth = Authorizer::new();
    let action_str = r#"Action::"read""#;
    let a_uid: EntityUid = action_str.parse().unwrap();

    let sample_count = 1200usize;
    let mut samples: Vec<(Request, Entities, Decision)> = Vec::with_capacity(sample_count);
    for i in 0..sample_count {
        // Group subset: first 8 samples force all 2^3 subsets, then random subsets.
        let mask = if i < 8 { i } else { rng.below(8) };
        let parents: Vec<serde_json::Value> = GROUPS
            .iter()
            .enumerate()
            .filter(|(gi, _)| mask & (1usize << gi) != 0)
            .map(|(_, g)| serde_json::json!({ "type": "Group", "id": g }))
            .collect();

        let org = if i % 5 == 0 {
            format!("o-{}", rng.below(1000))
        } else {
            rng.pick(&ORGS).to_string()
        };
        let blocked = rng.below(5) == 0;
        let vpc = rng.pick(&VPCS);
        let ip = if let Some(boundary) = BOUNDARY_IPS.get(i) {
            boundary.to_string()
        } else if rng.below(2) == 0 {
            rng.pick(&BOUNDARY_IPS).to_string()
        } else {
            let a = [10u32, 10, 11, 192, 203][rng.below(5)];
            format!(
                "{a}.{}.{}.{}",
                rng.below(256),
                rng.below(256),
                rng.below(256)
            )
        };
        let (res_type, res_id) = if i % 2 == 0 {
            ("Resource", format!("r{i}"))
        } else {
            ("Doc", format!("d{i}"))
        };
        let user_id = format!("u{i}");

        let entities_json = serde_json::json!([
            { "uid": { "type": "Group", "id": "eng" }, "attrs": {}, "parents": [] },
            { "uid": { "type": "Group", "id": "partner" }, "attrs": {}, "parents": [] },
            { "uid": { "type": "Group", "id": "nda_signed" }, "attrs": {}, "parents": [] },
            {
                "uid": { "type": "User", "id": user_id },
                "attrs": { "org_id": org, "blocked": blocked },
                "parents": parents,
            },
            { "uid": { "type": res_type, "id": res_id }, "attrs": {}, "parents": [] },
        ]);
        let entities = Entities::from_json_value(entities_json, Some(&schema))
            .unwrap_or_else(|e| panic!("sample {i} entities invalid: {e}"));

        let ctx = Context::from_json_value(
            serde_json::json!({ "src_vpc": vpc, "src_ip": ip }),
            Some((&schema, &a_uid)),
        )
        .unwrap_or_else(|e| panic!("sample {i} context invalid: {e}"));
        let req = Request::new(
            format!("User::\"{user_id}\"").parse().unwrap(),
            a_uid.clone(),
            format!("{res_type}::\"{res_id}\"").parse().unwrap(),
            ctx,
            Some(&schema),
        )
        .unwrap_or_else(|e| panic!("sample {i} request invalid: {e}"));

        let d_orig = auth.is_authorized(&req, &policies, &entities).decision();
        samples.push((req, entities, d_orig));
    }
    assert_eq!(samples.len(), 1200);

    // --- Coverage soundness on every sample: Allow(orig) ==> Allow(ceiling) ---
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    for (i, (req, entities, d_orig)) in samples.iter().enumerate() {
        let d_ceiling = auth.is_authorized(req, &ceiling_pset, entities).decision();
        match d_orig {
            Decision::Allow => {
                allow_count += 1;
                assert_eq!(
                    d_ceiling,
                    Decision::Allow,
                    "COVERAGE SOUNDNESS VIOLATION at sample {i}: original Allow but ceiling Deny\nrequest: {req:?}"
                );
            }
            Decision::Deny => deny_count += 1,
        }
    }
    assert!(
        allow_count >= 120,
        "sampling must contain a substantial number of Allow requests (got {allow_count}/1200); empty-run guard"
    );
    assert!(
        deny_count >= 120,
        "sampling must also contain Deny requests (got {deny_count}/1200)"
    );

    // --- Irreducibility sampling: every exact finding covers >= 1 real Allow request ---
    let mut exact_findings = 0usize;
    for es in &report.envs {
        for finding in es.findings.iter().filter(|f| !f.approximate) {
            exact_findings += 1;
            let single = single_finding_ceiling(es, finding);
            validate_strict(&schema, &single)
                .unwrap_or_else(|e| panic!("single-finding ceiling invalid for {finding}: {e}"));
            let covered = samples
                .iter()
                .filter(|(_, _, d)| *d == Decision::Allow)
                .filter(|(req, entities, _)| {
                    auth.is_authorized(req, &single, entities).decision() == Decision::Allow
                })
                .count();
            assert!(
                covered >= 1,
                "exact finding {finding} (env {}) covers no real Allow request among 1200 samples",
                es.env
            );
        }
    }
    assert!(
        exact_findings >= 1,
        "combined summary must contain exact findings"
    );
}
