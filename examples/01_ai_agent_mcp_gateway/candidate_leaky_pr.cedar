// Showcase 1: Leaky PR Candidate (Accidental Privilege Escalation)
// Simulates two realistic PR mistakes:
//   1. `p06-acme-approved-internal-vault`: drops `human_approved` + `approval_ticket`
//      gates and widens `sensitivity` to also permit `"confidential"` vaults.
//   2. `f01-block-quarantine-ipv4-subnet`: omits `invokeTool` from the `/24` quarantine list.
// `check-no-new-access` fails (EXIT=1) and yields Authorizer-verified witnesses carrying
// Cedar v4 entity `tags`.

@id("p01-acme-researcher-corp-tools")
permit(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Tenant::"tenant-acme",
  action == AgentPlatform::Prod::Action::"invokeTool",
  resource is AgentPlatform::Prod::McpTool
)
when {
  principal in AgentPlatform::Identity::Role::"researcher"
    && (context.egress_ip.isInRange(ip("10.0.0.0/8"))
        || context.egress_ip.isInRange(ip("2001:db8::/32")))
    && context.session_age.toMinutes() <= 30
};

@id("p02-beta-ops-prod-tools")
permit(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Tenant::"tenant-beta",
  action == AgentPlatform::Prod::Action::"invokeTool",
  resource is AgentPlatform::Prod::McpTool
)
when {
  principal in AgentPlatform::Identity::Role::"ops_responder"
    && (context.egress_ip.isInRange(ip("10.40.0.0/16"))
        || context.egress_ip.isInRange(ip("2001:db8:40::/48")))
    && resource.hasTag("sensitivity")
    && resource.getTag("sensitivity") == "public"
};

@id("p03-approved-breakglass-tools")
permit(
  principal is AgentPlatform::Identity::AgentSession,
  action == AgentPlatform::Prod::Action::"runPrivilegedTool",
  resource is AgentPlatform::Prod::McpTool
)
when {
  principal in AgentPlatform::Identity::Role::"human_approved"
    && context.egress_ip.isInRange(ip("10.40.0.0/16"))
    && context has approval_ticket
    && context.approval_ticket.approver == "sec-oncall"
    && context.session_age.toMinutes() <= 30
};

@id("p04-acme-researcher-eu-datasets")
permit(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Tenant::"tenant-acme",
  action == AgentPlatform::Prod::Action::"queryDataset",
  resource is AgentPlatform::Prod::CustomerDataset
)
when {
  principal in AgentPlatform::Identity::Role::"researcher"
    && context.egress_ip.isInRange(ip("10.40.0.0/16"))
    && resource.hasTag("region")
    && resource.getTag("region") == "eu-central"
};

@id("p05-beta-researcher-us-datasets")
permit(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Tenant::"tenant-beta",
  action == AgentPlatform::Prod::Action::"queryDataset",
  resource is AgentPlatform::Prod::CustomerDataset
)
when {
  principal in AgentPlatform::Identity::Role::"researcher"
    && context.egress_ip.isInRange(ip("10.40.0.0/16"))
    && resource.hasTag("region")
    && resource.getTag("region") == "us-east"
};

// BUG #1: Unapproved agent can now read `internal` and `confidential` SecretVaults.
@id("p06-acme-approved-internal-vault")
permit(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Tenant::"tenant-acme",
  action == AgentPlatform::Prod::Action::"readSecret",
  resource is AgentPlatform::Prod::SecretVault
)
when {
  context.egress_ip.isInRange(ip("10.40.0.0/16"))
    && resource.hasTag("sensitivity")
    && (resource.getTag("sensitivity") == "internal"
        || resource.getTag("sensitivity") == "confidential")
};

// BUG #2: Accidentally omits `invokeTool` from the IPv4 quarantine subnet blocklist.
@id("f01-block-quarantine-ipv4-subnet")
forbid(
  principal,
  action in [
    AgentPlatform::Prod::Action::"runPrivilegedTool",
    AgentPlatform::Prod::Action::"queryDataset",
    AgentPlatform::Prod::Action::"readSecret"
  ],
  resource
)
when {
  context.egress_ip.isInRange(ip("10.40.99.0/24"))
};

@id("f02-block-quarantine-ipv6-subnet")
forbid(
  principal,
  action == AgentPlatform::Prod::Action::"invokeTool",
  resource
)
when {
  context.egress_ip.isInRange(ip("2001:db8:40:99::/64"))
};

@id("f03-block-expired-sessions")
forbid(
  principal,
  action in [
    AgentPlatform::Prod::Action::"invokeTool",
    AgentPlatform::Prod::Action::"runPrivilegedTool",
    AgentPlatform::Prod::Action::"readSecret"
  ],
  resource
)
unless {
  context.session_age.toMinutes() <= 30
};

@id("f04-quarantined-agent-requires-human-approval")
forbid(
  principal is AgentPlatform::Identity::AgentSession in AgentPlatform::Identity::Role::"sandbox_quarantined",
  action in [
    AgentPlatform::Prod::Action::"queryDataset",
    AgentPlatform::Prod::Action::"runPrivilegedTool"
  ],
  resource
)
unless {
  principal in AgentPlatform::Identity::Role::"human_approved"
};

@id("f05-block-high-risk-sessions")
forbid(
  principal,
  action in [
    AgentPlatform::Prod::Action::"runPrivilegedTool",
    AgentPlatform::Prod::Action::"queryDataset",
    AgentPlatform::Prod::Action::"readSecret"
  ],
  resource
)
when {
  context.risk_score.greaterThanOrEqual(decimal("0.75"))
};

@id("f06-block-restricted-vaults")
forbid(
  principal is AgentPlatform::Identity::AgentSession,
  action == AgentPlatform::Prod::Action::"readSecret",
  resource is AgentPlatform::Prod::SecretVault
)
when {
  resource.hasTag("sensitivity")
    && resource.getTag("sensitivity") == "restricted"
};
