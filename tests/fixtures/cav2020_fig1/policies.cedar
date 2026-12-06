// Rule 1: allow requests originating from vpc-a or vpc-b.
permit(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-a" || context.src_vpc == "vpc-b" };

// Rule 2: allow requests from organization o-2.
permit(principal, action == Action::"read", resource)
when { principal.org_id == "o-2" };

// Rule 3: deny requests from vpc-b unless the organization is o-1.
forbid(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-b" && principal.org_id != "o-1" };
