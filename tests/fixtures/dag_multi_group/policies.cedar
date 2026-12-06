// Members of eng or partner may read.
permit(principal in Group::"eng", action == Action::"read", resource);

permit(principal in Group::"partner", action == Action::"read", resource);

// Partners that have NOT signed the NDA are forbidden.
// This forbid also fires for a User who is in BOTH eng and partner:
// no other permit can cancel a matching forbid.
forbid(principal in Group::"partner", action == Action::"read", resource)
unless { principal in Group::"nda_signed" };
