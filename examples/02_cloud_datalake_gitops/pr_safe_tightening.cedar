// Showcase 2: Daily Compliant PR (Stays Strictly Within Exported Ceiling)
// Tightens `fl-p1-quant-corp-analytics` to require `principal.active && context.tls_verified`
// and restricts `fl-p3-quant-us-export` to encrypted tables.
// `check-no-new-access --existing <exported-ceiling> --new pr_safe_tightening.cedar` -> EXIT=0 (PASS).

@id("fl-p1-quant-corp-analytics")
permit(
  principal is FinLake::Core::Analyst in FinLake::Core::Group::"quant_team",
  action == FinLake::Core::Action::"queryTable",
  resource is FinLake::Core::LakeTable
)
when {
  principal.active
    && context.tls_verified
    && (context.src_ip.isInRange(ip("10.0.0.0/8"))
        || context.src_ip.isInRange(ip("2001:db8::/32")))
    && resource.path like "s3://fin-prod-*/analytics/*"
};

@id("fl-p2-auditor-prod-pii")
permit(
  principal is FinLake::Core::Analyst in FinLake::Core::Group::"external_auditor",
  action == FinLake::Core::Action::"queryTable",
  resource is FinLake::Core::LakeTable
)
when {
  (context.src_ip.isInRange(ip("10.32.0.0/12"))
      || context.src_ip.isInRange(ip("2001:db8:32::/48")))
    && resource.path like "s3://fin-prod-*/pii/*"
};

@id("fl-p3-quant-us-export")
permit(
  principal is FinLake::Core::Analyst in FinLake::Core::Group::"quant_team",
  action == FinLake::Core::Action::"exportSnapshot",
  resource is FinLake::Core::LakeTable
)
when {
  resource.encrypted
    && context.src_ip.isInRange(ip("10.32.0.0/12"))
    && resource.hasTag("jurisdiction")
    && resource.getTag("jurisdiction") == "us"
};

@id("fl-p4-signed-eu-pii-export")
permit(
  principal is FinLake::Core::Analyst in FinLake::Core::Group::"compliance_signed",
  action == FinLake::Core::Action::"exportSnapshot",
  resource is FinLake::Core::LakeTable
)
when {
  context.src_ip.isInRange(ip("10.32.0.0/12"))
    && resource.hasTag("jurisdiction")
    && resource.getTag("jurisdiction") == "eu"
    && resource.path like "s3://fin-prod-*/pii/*"
};

@id("fl-f1-block-dmz-quarantine-v4")
forbid(
  principal,
  action in [
    FinLake::Core::Action::"queryTable",
    FinLake::Core::Action::"exportSnapshot"
  ],
  resource
)
when {
  context.src_ip.isInRange(ip("10.32.99.0/24"))
};

@id("fl-f2-block-dmz-quarantine-v6")
forbid(
  principal,
  action == FinLake::Core::Action::"queryTable",
  resource
)
when {
  context.src_ip.isInRange(ip("2001:db8:32:99::/64"))
};

@id("fl-f3-external-auditor-needs-compliance-signoff")
forbid(
  principal is FinLake::Core::Analyst in FinLake::Core::Group::"external_auditor",
  action in [
    FinLake::Core::Action::"queryTable",
    FinLake::Core::Action::"exportSnapshot"
  ],
  resource
)
unless {
  principal in FinLake::Core::Group::"compliance_signed"
};

@id("fl-f4-eu-residency-tls-guard")
forbid(
  principal is FinLake::Core::Analyst,
  action == FinLake::Core::Action::"exportSnapshot",
  resource is FinLake::Core::LakeTable
)
when {
  resource.hasTag("jurisdiction")
    && resource.getTag("jurisdiction") == "eu"
}
unless {
  context.tls_verified
};
