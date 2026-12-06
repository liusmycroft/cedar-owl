// Enterprise AI Agent Tool Gateway & Cloud Data Lake policy set (15 interwoven rules).

@id("p1-agent-alpha-tools")
permit(
  principal is Corp::Id::Agent in Corp::Id::Tenant::"t-alpha",
  action in Corp::Agent::Prod::Action::"ToolGroup",
  resource is Corp::Agent::Prod::McpTool
)
when {
  principal in Corp::Id::Role::"planner"
    && (context.src_ip.isInRange(ip("10.0.0.0/8"))
        || context.src_ip.isInRange(ip("2001:db8::/32")))
    && context.session_age.toMinutes() <= 60
};

@id("p2-agent-beta-subnet-tools")
permit(
  principal is Corp::Id::Agent in Corp::Id::Tenant::"t-beta",
  action == Corp::Agent::Prod::Action::"invokeTool",
  resource is Corp::Agent::Prod::McpTool
)
when {
  (context.src_ip.isInRange(ip("10.20.0.0/16"))
      || context.src_ip.isInRange(ip("2001:db8:42::/48")))
    && resource.hasTag("classification")
    && resource.getTag("classification") == "public"
};

@id("p3-human-auditor-tools")
permit(
  principal is Corp::Id::HumanOperator,
  action in Corp::Agent::Prod::Action::"ToolGroup",
  resource is Corp::Agent::Prod::McpTool
)
when {
  principal in Corp::Id::Role::"sec_auditor"
    && context has audit
    && context.audit has ticket
};

@id("p4-agent-dataset-query")
permit(
  principal is Corp::Id::Agent,
  action in Corp::Agent::Prod::Action::"DataGroup",
  resource is Corp::Agent::Prod::Dataset
)
when {
  principal in Corp::Id::Role::"data_reader"
    && (context.src_ip.isInRange(ip("10.20.0.0/16"))
        || context.src_ip.isInRange(ip("2001:db8:42::/48")))
    && context.risk_score.lessThan(decimal("0.35"))
};

@id("p5-human-dataset-prod-meta")
permit(
  principal is Corp::Id::HumanOperator in Corp::Id::Tenant::"t-alpha",
  action == Corp::Agent::Prod::Action::"queryDataset",
  resource is Corp::Agent::Prod::Dataset
)
when {
  principal in Corp::Id::Role::"data_reader"
    && context has audit
    && context.audit has env_meta
    && context.audit.env_meta == { env: "prod", tier: 1 }
    && resource.hasTag("classification")
    && resource.getTag("classification") == "internal"
};

@id("p6-human-secret-vault")
permit(
  principal is Corp::Id::HumanOperator in Corp::Id::Tenant::"t-alpha",
  action == Corp::Agent::Prod::Action::"readSecret",
  resource is Corp::Agent::Prod::SecretVault
)
when {
  principal in Corp::Id::Role::"sec_auditor"
    && context.src_ip.isInRange(ip("10.20.0.0/16"))
    && context.risk_score.lessThan(decimal("0.20"))
};

@id("p7-agent-secret-breakglass")
permit(
  principal is Corp::Id::Agent in Corp::Id::Tenant::"t-alpha",
  action == Corp::Agent::Prod::Action::"readSecret",
  resource is Corp::Agent::Prod::SecretVault
)
when {
  principal in Corp::Id::Role::"sec_auditor"
    && resource.hasTag("classification")
    && resource.getTag("classification") == "public"
    && context has audit
    && context.audit has approved_by
    && context.audit.approved_by == "ciso"
};

@id("p8-human-admin-purge-owner")
permit(
  principal is Corp::Id::HumanOperator in Corp::Id::Tenant::"t-alpha",
  action == Corp::Agent::Prod::Action::"adminPurge",
  resource
)
when {
  principal in Corp::Id::Role::"sec_auditor"
    && (if resource is Corp::Agent::Prod::Dataset
        then resource.dataset_owner
        else resource.vault_owner) == principal
};

@id("f1-quarantine-v4-subnet")
forbid(
  principal,
  action in [
    Corp::Agent::Prod::Action::"ToolGroup",
    Corp::Agent::Prod::Action::"DataGroup",
    Corp::Agent::Prod::Action::"readSecret"
  ],
  resource
)
when {
  context.src_ip.isInRange(ip("10.20.99.0/24"))
};

@id("f2-quarantine-v6-subnet")
forbid(
  principal,
  action in [
    Corp::Agent::Prod::Action::"ToolGroup",
    Corp::Agent::Prod::Action::"DataGroup"
  ],
  resource
)
when {
  context.src_ip.isInRange(ip("2001:db8:42:99::/64"))
};

@id("f3-contractor-requires-nda")
forbid(
  principal is Corp::Id::HumanOperator in Corp::Id::Role::"contractor",
  action in Corp::Agent::Prod::Action::"ToolGroup",
  resource
)
unless {
  principal in Corp::Id::Role::"nda_verified"
};

@id("f4-agent-no-restricted-tag")
forbid(principal is Corp::Id::Agent, action, resource)
when {
  resource.hasTag("classification")
    && resource.getTag("classification") == "restricted"
};

@id("f5-agent-no-pii-dataset")
forbid(
  principal is Corp::Id::Agent,
  action in Corp::Agent::Prod::Action::"DataGroup",
  resource is Corp::Agent::Prod::Dataset
)
when {
  resource.pii
};

@id("f6-stale-session-data")
forbid(
  principal,
  action in Corp::Agent::Prod::Action::"DataGroup",
  resource
)
when {
  context.session_age.toMinutes() > 120
};

@id("f7-suspended-privileged")
forbid(
  principal,
  action in [
    Corp::Agent::Prod::Action::"readSecret",
    Corp::Agent::Prod::Action::"adminPurge"
  ],
  resource
)
when {
  principal.suspended
};
