// Showcase 3: Remediated Clean Policy Set (`clean_remediated.cedar`)
// Resolves every semantic defect found in `defects_showcase.cedar`:
//   - Removes duplicate and subsumed `ShadowedPermit` leftovers
//   - Replaces the contradictory single-parent `Tenant` check with explicit multi-tenant disjunction
//   - Eliminates `Long` overflow by comparing against bounded thresholds without unchecked addition
//   - Aligns `partner-vpc-finance-view` with the security invariant (`!resource.frozen && context.mfa_present`)
// `cedar-owl validate-policy` exits 0 (`ValidatePolicy: PASS (0 findings)`).

@id("billing-read-primary")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  context.src_vpc == "vpc-corp"
    && context.mfa_present
    && !resource.frozen
};

@id("billing-read-sandbox-support")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-sandbox",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  principal.on_call
    && context.src_vpc == "vpc-corp"
    && context.mfa_present
    && !resource.frozen
};

@id("quota-adjustment-safe-bounds")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Tenant::"tenant-prod",
  action == CloudClinic::Action::"adjustQuota",
  resource is CloudClinic::BillingWorkspace
)
when {
  principal.on_call
    && resource.monthly_quota >= 0
    && resource.monthly_quota <= 1000000
    && context.quota_delta >= 0
    && context.quota_delta <= 100000
    && context.event_ts >= 0
    && context.event_ts <= resource.expires_at
};

@id("partner-vpc-finance-view")
permit(
  principal is CloudClinic::Engineer in CloudClinic::Group::"finance-ops",
  action == CloudClinic::Action::"viewBilling",
  resource is CloudClinic::BillingWorkspace
)
when {
  context.src_vpc == "vpc-partner"
    && context.mfa_present
    && !resource.frozen
};
