// Ceiling (Zelkova Fig. 9): getObject is only allowed from vpc-111bbb222;
// all other actions are unconstrained so the comparison isolates getObject.
// An input policy P satisfies the guardrail iff check_implies(P, ceiling) = true.
permit(principal, action == Action::"getObject", resource)
when { context.src_vpc == "vpc-111bbb222" };

permit(principal, action in [Action::"putObject", Action::"listBucket"], resource);
