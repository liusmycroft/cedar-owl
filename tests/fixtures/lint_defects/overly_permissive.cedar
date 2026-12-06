// DEFECT: overly_permissive (AlwaysAllows / public access).
// Unrestricted principal, action and resource: every request in every
// request environment is allowed.
permit(principal, action, resource);
