// DEFECT: forbid_override.
// The permit syntactically grants vpc-a and vpc-b, but the forbid silently
// carves out most of the vpc-b branch: effective access is narrower than the
// permit suggests. Neither policy is dead; the defect is the hidden
// interaction that a per-policy review would miss.
permit(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-a" || context.src_vpc == "vpc-b" };

forbid(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-b" && principal.org_id != "o-1" };
