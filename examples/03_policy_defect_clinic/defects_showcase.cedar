// Showcase 3: Enterprise Policy Semantic Defect Clinic (`defects_showcase.cedar`)
//
// Traditional `cedar validate` (ValidationMode::Strict) reports 100% VALID on this file!
// `cedar-owl validate-policy` uncovers ALL FOUR real-world semantic defect classes:
//   1. `RuntimeError`        -> Long integer arithmetic overflow on quota / timestamp addition
//   2. `ImpossibleCondition` -> Single-parent `Tenant` cross-path contradiction (dead rule)
//   3. `ShadowedPermit`      -> Refactoring leftover shadowed by broader rule + duplicate copy
//                               (first duplicate representative is preserved; only extras flagged)
//   4. `ForbidOverride`      -> Business permit partially carved out by global security forbid

// --- [Baseline Active Rule #1] First representative of a duplicate pair (KEPT, NOT flagged) ---
@id("billing-read-primary")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  context.src_vpc == "vpc-corp" && context.mfa_present && !resource.frozen
};

// --- [DEFECT 1: ShadowedPermit (duplicate copy)] ---
// Exact semantic duplicate accidentally left behind after merging two policy files.
// `cedar-owl` preserves the earlier representative `billing-read-primary` and flags ONLY this copy.
@id("billing-read-duplicate-leftover")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  !resource.frozen && context.mfa_present && context.src_vpc == "vpc-corp"
};

// --- [DEFECT 2: ShadowedPermit (subsumed narrower rule)] ---
// Stricter legacy rule completely subsumed by `billing-read-primary`; net contribution is zero.
@id("billing-read-legacy-subsumed")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  principal.on_call
    && context.src_vpc == "vpc-corp"
    && context.mfa_present
    && !resource.frozen
    && resource.region == "us-east-1"
};

// --- [DEFECT 3: ImpossibleCondition (single-parent Tenant contradiction)] ---
// Static typing allows this expression because `Tenant` membership is typed as a hierarchy check.
// Under `single_parent_types: ["CloudClinic::Tenant"]`, an Engineer belongs to at most one Tenant,
// so belonging to BOTH `tenant-prod` and `tenant-sandbox` is unsatisfiable (dead rule).
@id("cross-tenant-migration-dead-rule")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  (principal in CloudClinic::Tenant::"tenant-prod")
    == (principal in CloudClinic::Tenant::"tenant-sandbox")
};

// --- [DEFECT 4: RuntimeError (64-bit signed Long overflow in quota / timestamp math)] ---
// Strictly well-typed, yet `resource.monthly_quota + context.quota_delta` or
// `context.event_ts + 86400` overflows i64::MAX at runtime, causing Cedar evaluation errors
// that silently drop the permit!
@id("quota-adjustment-overflow-risk")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"adjustQuota",
  resource is CloudClinic::BillingWorkspace
)
when {
  principal.on_call
    && resource.monthly_quota + context.quota_delta > 0
    && context.event_ts + 86400 <= resource.expires_at
};

// --- [DEFECT 5: ForbidOverride (business permit partially blocked by security forbid)] ---
// Business team grants `finance-ops` engineers billing view from `vpc-partner`,
// but the global security forbid below overrides it whenever the workspace is frozen or MFA is absent.
@id("partner-vpc-finance-view")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Group::"finance-ops",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  context.src_vpc == "vpc-partner"
};

@id("global-forbid-frozen-workspace")
forbid(
  principal is CloudClinic::Engineer,
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  resource.frozen || !context.mfa_present
};
