#!/usr/bin/env bash
set -uo pipefail

export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [[ -n "${CEDAR_OWL_BIN:-}" ]]; then
  CMD=("$CEDAR_OWL_BIN")
elif [[ -x "$REPO_ROOT/target/debug/cedar-owl" ]]; then
  CMD=("$REPO_ROOT/target/debug/cedar-owl")
elif [[ -x "$REPO_ROOT/target/release/cedar-owl" ]]; then
  CMD=("$REPO_ROOT/target/release/cedar-owl")
elif command -v cedar-owl >/dev/null 2>&1; then
  CMD=("$(command -v cedar-owl)")
else
  CMD=(cargo run --quiet --)
fi

CLEANUP_OUT=0
if [[ -n "${CEDAR_OWL_OUT_DIR:-}" ]]; then
  OUT_DIR="$CEDAR_OWL_OUT_DIR"
  mkdir -p "$OUT_DIR"
else
  OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cedar-owl-examples.XXXXXX")"
  CLEANUP_OUT=1
fi
trap 'if [[ "$CLEANUP_OUT" -eq 1 ]]; then rm -rf "$OUT_DIR"; fi' EXIT

PASSED=0
TOTAL=0

run_step() {
  local title="$1"
  local expected_exit="$2"
  local expected_substr="$3"
  shift 3

  TOTAL=$((TOTAL + 1))
  echo ""
  echo "======================================================================"
  echo "[Step $TOTAL] $title (expect EXIT=$expected_exit)"
  echo "======================================================================"

  local output
  output=$("${CMD[@]}" "$@" 2>&1)
  local actual_exit=$?

  echo "$output"
  echo "--- actual EXIT=$actual_exit (expected $expected_exit) ---"

  if [[ "$actual_exit" -ne "$expected_exit" ]]; then
    echo "FAIL: [$title] expected exit code $expected_exit, got $actual_exit" >&2
    exit 1
  fi
  if [[ -n "$expected_substr" ]] && [[ "$output" != *"$expected_substr"* ]]; then
    echo "FAIL: [$title] output missing expected substring: $expected_substr" >&2
    exit 1
  fi

  PASSED=$((PASSED + 1))
}

assert_file_nonempty() {
  local path="$1"
  if [[ ! -s "$path" ]]; then
    echo "FAIL: expected non-empty artifact file at $path" >&2
    exit 1
  fi
}

echo "Using cedar-owl command: ${CMD[*]}"
echo "Artifact output dir:     $OUT_DIR"

# ---------------------------------------------------------------------------
# Showcase 1: Multi-Tenant AI Agent & MCP Tool Gateway Security Governance
# ---------------------------------------------------------------------------
S1="examples/01_ai_agent_mcp_gateway"
S1_CEILING="$OUT_DIR/01_gateway_ceiling.cedar"
S1_TRACE="$OUT_DIR/01_gateway_trace.json"

run_step \
  "Showcase 1.1: AI Agent MCP Gateway - findings + --export-ceiling + --export-trace" \
  0 "findings=4" \
  findings \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --policy "$S1/policies.cedar" \
    --export-ceiling "$S1_CEILING" \
    --export-trace "$S1_TRACE"
assert_file_nonempty "$S1_CEILING"
assert_file_nonempty "$S1_TRACE"

run_step \
  "Showcase 1.2: AI Agent MCP Gateway - check-no-new-access (equivalent refactor)" \
  0 "CheckNoNewAccess: PASS (Equivalent)" \
  check-no-new-access \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --existing "$S1/policies.cedar" \
    --new "$S1/candidate_safe_refactor.cedar"

run_step \
  "Showcase 1.3: AI Agent MCP Gateway - check-no-new-access (leaky PR caught with Cedar v4 tags witness)" \
  1 'tags={"sensitivity":' \
  check-no-new-access \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --existing "$S1/policies.cedar" \
    --new "$S1/candidate_leaky_pr.cedar"

run_step \
  "Showcase 1.4: AI Agent MCP Gateway - check-access-not-granted --access (baseline passes guardrails)" \
  0 "CheckAccessNotGranted" \
  check-access-not-granted \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --policy "$S1/policies.cedar" \
    --access "$S1/forbidden_guardrails.cedar"

run_step \
  "Showcase 1.5: AI Agent MCP Gateway - check-access-not-granted --access (leaky PR violates quarantine guardrail)" \
  1 "FAIL" \
  check-access-not-granted \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --policy "$S1/candidate_leaky_pr.cedar" \
    --access "$S1/forbidden_guardrails.cedar"

run_step \
  "Showcase 1.6: AI Agent MCP Gateway - check-access-not-granted --when (quarantine /24 denied inside /8 Finding)" \
  0 "PASS" \
  check-access-not-granted \
    --schema "$S1/schema.cedarschema" \
    --config "$S1/config.json" \
    --policy "$S1/policies.cedar" \
    --action 'AgentPlatform::Prod::Action::"invokeTool"' \
    --when 'context.egress_ip.isInRange(ip("10.40.99.42/32")) && principal in AgentPlatform::Identity::Tenant::"tenant-acme"'

# ---------------------------------------------------------------------------
# Showcase 2: Financial Cloud Data Lake Cross-Border Compliance & GitOps Loop
# ---------------------------------------------------------------------------
S2="examples/02_cloud_datalake_gitops"
S2_CEILING="$OUT_DIR/02_datalake_ceiling.cedar"
S2_TRACE="$OUT_DIR/02_datalake_trace.json"

run_step \
  "Showcase 2.1: Cloud Data Lake GitOps - findings + --export-ceiling + --export-trace" \
  0 "Exported ceiling:" \
  findings \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --policy "$S2/policies.cedar" \
    --export-ceiling "$S2_CEILING" \
    --export-trace "$S2_TRACE"
assert_file_nonempty "$S2_CEILING"
assert_file_nonempty "$S2_TRACE"

run_step \
  "Showcase 2.2a: Cloud Data Lake GitOps - --when spot-check quarantine IPv4 /24 inside F1 (denied)" \
  0 "PASS" \
  check-access-not-granted \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --policy "$S2/policies.cedar" \
    --action 'FinLake::Core::Action::"queryTable"' \
    --when 'context.src_ip.isInRange(ip("10.32.99.42/32")) && principal in FinLake::Core::Group::"quant_team"'

run_step \
  "Showcase 2.2b: Cloud Data Lake GitOps - --when spot-check multi-group overlap without signoff inside F1 (denied)" \
  0 "PASS" \
  check-access-not-granted \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --policy "$S2/policies.cedar" \
    --action 'FinLake::Core::Action::"queryTable"' \
    --when 'principal in FinLake::Core::Group::"quant_team" && principal in FinLake::Core::Group::"external_auditor" && !(principal in FinLake::Core::Group::"compliance_signed")'

run_step \
  "Showcase 2.2c: Cloud Data Lake GitOps - --when spot-check legitimate quant analytics slice inside F1 (reachable)" \
  1 "replay: policy=Allow" \
  check-access-not-granted \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --policy "$S2/policies.cedar" \
    --action 'FinLake::Core::Action::"queryTable"' \
    --when 'context.src_ip.isInRange(ip("10.1.2.3/32")) && principal in FinLake::Core::Group::"quant_team" && !(principal in FinLake::Core::Group::"external_auditor") && resource.path like "s3://fin-prod-*/analytics/*"'

run_step \
  "Showcase 2.3: Cloud Data Lake GitOps - check-no-new-access daily compliant PR vs exported ceiling" \
  0 "CheckNoNewAccess: PASS" \
  check-no-new-access \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --existing "$S2_CEILING" \
    --new "$S2/pr_safe_tightening.cedar"

run_step \
  "Showcase 2.4: Cloud Data Lake GitOps - check-no-new-access cross-border APAC leak PR vs exported ceiling" \
  1 'tags={"jurisdiction":"apac"}' \
  check-no-new-access \
    --schema "$S2/schema.cedarschema" \
    --config "$S2/config.json" \
    --existing "$S2_CEILING" \
    --new "$S2/pr_crossborder_leak.cedar"

# ---------------------------------------------------------------------------
# Showcase 3: Enterprise Policy Semantic Defect Clinic
# ---------------------------------------------------------------------------
S3="examples/03_policy_defect_clinic"

run_step \
  "Showcase 3.1: Policy Defect Clinic - validate-policy catches RuntimeError / ImpossibleCondition / ShadowedPermit / ForbidOverride" \
  1 "[ForbidOverride]" \
  validate-policy \
    --schema "$S3/schema.cedarschema" \
    --config "$S3/config.json" \
    --policy "$S3/defects_showcase.cedar"

# Verify all four semantic defect categories appear in JSON report for defects_showcase.cedar.
S3_JSON="$OUT_DIR/03_defects_report.json"
"${CMD[@]}" validate-policy \
  --schema "$S3/schema.cedarschema" \
  --config "$S3/config.json" \
  --policy "$S3/defects_showcase.cedar" \
  --format json > "$S3_JSON"
S3_JSON_EXIT=$?
if [[ "$S3_JSON_EXIT" -ne 1 ]]; then
  echo "FAIL: Showcase 3 JSON check expected exit 1, got $S3_JSON_EXIT" >&2
  exit 1
fi
for kind in RuntimeError ImpossibleCondition ShadowedPermit ForbidOverride; do
  if ! grep -q "\"kind\": \"$kind\"" "$S3_JSON"; then
    echo "FAIL: Showcase 3 JSON report missing defect kind $kind" >&2
    exit 1
  fi
done
if grep -q '"annotation_id": "billing-read-primary"' "$S3_JSON"; then
  echo "FAIL: Showcase 3 should preserve duplicate representative billing-read-primary without flagging it" >&2
  exit 1
fi

run_step \
  "Showcase 3.2: Policy Defect Clinic - validate-policy passes remediated clean policy set" \
  0 "ValidatePolicy: PASS (0 findings)" \
  validate-policy \
    --schema "$S3/schema.cedarschema" \
    --config "$S3/config.json" \
    --policy "$S3/clean_remediated.cedar"

echo ""
echo "======================================================================"
echo "ALL $PASSED/$TOTAL SHOWCASE CHECKS PASSED."
echo "Tip: set CEDAR_OWL_OUT_DIR=./out before running this script to keep"
echo "     exported ceilings and --export-trace JSON files for visualizer/index.html."
echo "======================================================================"
