// DEFECT: impossible_condition.
// src_vpc cannot equal two different constants at once; the condition is
// unsatisfiable, so this policy can never match any request.
permit(principal, action == Action::"read", resource)
when {
  context.src_vpc == "vpc-a" && context.src_vpc == "vpc-b"
};
