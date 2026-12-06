// Showcase 1: Non-Negotiable Security Guardrails (`check-access-not-granted --access`)
// Each `permit` rule specifies a HIGH-RISK ACCESS PATTERN that MUST NEVER be granted
// by production policies. A compliant policy set is disjoint from all rules below (EXIT=0).

@id("guard-no-high-risk-sensitive-actions")
permit(
  principal is AgentPlatform::Identity::AgentSession,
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

@id("guard-no-expired-session-sensitive-actions")
permit(
  principal is AgentPlatform::Identity::AgentSession,
  action in [
    AgentPlatform::Prod::Action::"invokeTool",
    AgentPlatform::Prod::Action::"runPrivilegedTool",
    AgentPlatform::Prod::Action::"readSecret"
  ],
  resource
)
when {
  context.session_age.toMinutes() > 30
};

@id("guard-no-restricted-secret-read")
permit(
  principal is AgentPlatform::Identity::AgentSession,
  action == AgentPlatform::Prod::Action::"readSecret",
  resource is AgentPlatform::Prod::SecretVault
)
when {
  resource.hasTag("sensitivity")
    && resource.getTag("sensitivity") == "restricted"
};

@id("guard-no-quarantine-subnet-egress")
permit(
  principal is AgentPlatform::Identity::AgentSession,
  action in [
    AgentPlatform::Prod::Action::"invokeTool",
    AgentPlatform::Prod::Action::"runPrivilegedTool",
    AgentPlatform::Prod::Action::"queryDataset",
    AgentPlatform::Prod::Action::"readSecret"
  ],
  resource
)
when {
  context.egress_ip.isInRange(ip("10.40.99.0/24"))
};
