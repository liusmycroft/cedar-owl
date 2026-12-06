// DEFECT: shadowed_permit.
// The unconditional forbid below covers every request the permit could match,
// so policy0 is dead code: it never contributes an Allow.
permit(principal, action == Action::"read", resource)
when { principal.org_id == "o-1" };

forbid(principal, action == Action::"read", resource);
