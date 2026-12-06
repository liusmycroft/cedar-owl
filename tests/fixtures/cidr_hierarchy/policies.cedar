// Allow the whole 10.0.0.0/8 network...
permit(principal, action == Action::"read", resource)
when { context.src_ip.isInRange(ip("10.0.0.0/8")) };

// ...except the quarantined subnet 10.1.0.0/16.
// forbid wins over permit even though the permit also matches 10.1.x.x.
forbid(principal, action == Action::"read", resource)
when { context.src_ip.isInRange(ip("10.1.0.0/16")) };
