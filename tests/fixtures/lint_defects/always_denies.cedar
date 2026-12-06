// DEFECT: always_denies.
// The set contains only an unconditional forbid and no permit, so the
// effective decision is Deny for every possible request.
forbid(principal, action, resource);
