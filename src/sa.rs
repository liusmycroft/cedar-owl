use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};

use cedar_policy::{
    EntityUid, Policy, PolicyId, PolicySet, RequestEnv, Schema, ValidationMode, Validator,
};
use cedar_policy_core::ast::{
    ActionConstraint, BinaryOp, Effect as CoreEffect, EntityReference, EntityType, EntityUID, Expr,
    ExprKind, Literal, Policy as CorePolicy, PrincipalOrResourceConstraint, UnaryOp, Var,
};
use cedar_policy_core::validator::ValidatorSchema;
use cedar_policy_core::validator::types::{AttributeType, EntityKind, EntityLUB, OpenTag, Type};

use crate::cli::build_mask_from_when;
use crate::model::{
    AnalyzerConfig, BfsStepTrace, DimensionTrace, EnvSummary, EnvTrace, Error, Finding,
    LatticeNodeTrace, RequestEnvSummary, Result, SaTraceReport, SummaryReport,
    validate_config_against_schema,
};
use crate::solver::SymEngine;

const TOP_LABEL: &str = "TOP";

// ---------------------------------------------------------------------------
// CIDR normalization & prefix containment
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Cidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

fn mask_v4(bits: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - prefix))
    }
}

fn mask_v6(bits: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - prefix))
    }
}

impl Cidr {
    fn parse(raw: &str) -> Option<Self> {
        let (addr_part, prefix_part) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        if let Ok(ip) = addr_part.parse::<Ipv4Addr>() {
            let prefix = match prefix_part {
                Some(p) => p.parse::<u8>().ok().filter(|&n| n <= 32)?,
                None => 32,
            };
            return Some(Self::V4 {
                network: mask_v4(u32::from(ip), prefix),
                prefix,
            });
        }
        if let Ok(ip) = addr_part.parse::<Ipv6Addr>() {
            let prefix = match prefix_part {
                Some(p) => p.parse::<u8>().ok().filter(|&n| n <= 128)?,
                None => 128,
            };
            return Some(Self::V6 {
                network: mask_v6(u128::from(ip), prefix),
                prefix,
            });
        }
        None
    }

    fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }

    /// Returns `true` iff `other` is a strict sub-range of `self` (`other ⊂ self`).
    fn strictly_contains(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: n1,
                    prefix: p1,
                },
                Self::V4 {
                    network: n2,
                    prefix: p2,
                },
            ) => p1 < p2 && mask_v4(n2, p1) == n1,
            (
                Self::V6 {
                    network: n1,
                    prefix: p1,
                },
                Self::V6 {
                    network: n2,
                    prefix: p2,
                },
            ) => p1 < p2 && mask_v6(n2, p1) == n1,
            _ => false,
        }
    }

    fn to_cedar_arg(self) -> String {
        match self {
            Self::V4 { network, prefix } => {
                let ip = Ipv4Addr::from(network);
                if prefix == 32 {
                    ip.to_string()
                } else {
                    format!("{ip}/{prefix}")
                }
            }
            Self::V6 { network, prefix } => {
                let [s0, s1, s2, s3, s4, s5, s6, s7] = Ipv6Addr::from(network).segments();
                if prefix == 128 {
                    format!("{s0:x}:{s1:x}:{s2:x}:{s3:x}:{s4:x}:{s5:x}:{s6:x}:{s7:x}")
                } else {
                    format!("{s0:x}:{s1:x}:{s2:x}:{s3:x}:{s4:x}:{s5:x}:{s6:x}:{s7:x}/{prefix}")
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified tree-shaped predicate lattice
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DimPriority {
    /// Scalar equality, CIDR prefix tree, or verified single-parent hierarchy.
    High = 0,
    /// Polarity-aware single-child boolean atom (Option A).
    Normal = 1,
}

impl DimPriority {
    fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DimKind {
    Scalar,
    Cidr,
    SingleParent,
    Boolean,
}

impl DimKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Scalar => "scalar",
            Self::Cidr => "cidr",
            Self::SingleParent => "single_parent",
            Self::Boolean => "boolean",
        }
    }
}

#[derive(Debug, Clone)]
struct LatticeNode {
    /// `None` for `TOP` (index 0); `Some(cedar_expr)` for all refined nodes.
    expr: Option<String>,
    parent: Option<usize>,
    children: Vec<usize>,
}

#[derive(Debug, Clone)]
struct DimensionLattice {
    key: String,
    kind: DimKind,
    priority: DimPriority,
    /// Node `0` is always `TOP`.
    nodes: Vec<LatticeNode>,
}

impl DimensionLattice {
    fn flat(key: String, kind: DimKind, priority: DimPriority, child_exprs: Vec<String>) -> Self {
        let mut nodes = Vec::with_capacity(child_exprs.len() + 1);
        let children: Vec<usize> = (1..=child_exprs.len()).collect();
        nodes.push(LatticeNode {
            expr: None,
            parent: None,
            children,
        });
        for expr in child_exprs {
            nodes.push(LatticeNode {
                expr: Some(expr),
                parent: Some(0),
                children: Vec::new(),
            });
        }
        Self {
            key,
            kind,
            priority,
            nodes,
        }
    }

    fn from_cidrs(key: String, path_str: &str, guards: &[String], cidrs: &[Cidr]) -> Self {
        let mut nodes = Vec::with_capacity(cidrs.len() + 1);
        nodes.push(LatticeNode {
            expr: None,
            parent: None,
            children: Vec::new(),
        });
        for cidr in cidrs {
            let raw = format!("{path_str}.isInRange(ip(\"{}\"))", cidr.to_cedar_arg());
            let expr = wrap_with_guards(&raw, guards, false);
            nodes.push(LatticeNode {
                expr: Some(expr),
                parent: Some(0),
                children: Vec::new(),
            });
        }
        // Each CIDR's unique immediate parent is the strictly containing CIDR with largest prefix, else TOP (0).
        for (idx, &cidr) in cidrs.iter().enumerate() {
            let node_id = idx + 1;
            let parent_id = cidrs
                .iter()
                .enumerate()
                .filter(|&(_, &cand)| cand.strictly_contains(cidr))
                .max_by_key(|&(_, &cand)| cand.prefix_len())
                .map_or(0, |(j, _)| j + 1);
            nodes[node_id].parent = Some(parent_id);
            nodes[parent_id].children.push(node_id);
        }
        Self {
            key,
            kind: DimKind::Cidr,
            priority: DimPriority::High,
            nodes,
        }
    }

    fn to_trace(&self) -> DimensionTrace {
        let nodes = self
            .nodes
            .iter()
            .enumerate()
            .map(|(id, node)| {
                let mut conjuncts = Vec::new();
                self.push_reduce_conjuncts(id, &mut conjuncts);
                LatticeNodeTrace {
                    id,
                    label: self.predicate_value(id),
                    reduce_expr: format_conjuncts(&conjuncts),
                    parent_id: node.parent,
                    children_ids: node.children.clone(),
                }
            })
            .collect();
        DimensionTrace {
            key: self.key.clone(),
            kind: self.kind.as_str().to_string(),
            priority: self.priority.as_str().to_string(),
            nodes,
        }
    }

    fn idom(&self, node_id: usize) -> &[usize] {
        &self.nodes[node_id].children
    }

    /// Returns `true` iff `child <= ancestor` in this dimension's tree lattice.
    fn refines(&self, mut child: usize, ancestor: usize) -> bool {
        if ancestor == 0 || child == ancestor {
            return true;
        }
        while let Some(p) = self.nodes[child].parent {
            if p == ancestor {
                return true;
            }
            child = p;
        }
        false
    }

    /// `ReducePred(phi) = phi && /\_{c in idom(phi)} !(c)`.
    fn push_reduce_conjuncts(&self, node_id: usize, out: &mut Vec<String>) {
        if let Some(expr) = &self.nodes[node_id].expr {
            out.push(expr.clone());
        }
        for &child_id in &self.nodes[node_id].children {
            if let Some(child_expr) = &self.nodes[child_id].expr {
                out.push(format!("!({child_expr})"));
            }
        }
    }

    fn predicate_value(&self, node_id: usize) -> String {
        self.nodes[node_id]
            .expr
            .clone()
            .unwrap_or_else(|| TOP_LABEL.to_string())
    }
}

fn state_refines(dims: &[DimensionLattice], state: &[usize], ancestor: &[usize]) -> bool {
    dims.iter()
        .enumerate()
        .all(|(k, dim)| dim.refines(state[k], ancestor[k]))
}

fn is_covered(dims: &[DimensionLattice], state: &[usize], accepted: &[Vec<usize>]) -> bool {
    accepted.iter().any(|r| state_refines(dims, state, r))
}

// ---------------------------------------------------------------------------
// Schema relevance, static env folding, single-parent safety & strict guards
// ---------------------------------------------------------------------------

fn can_be_strict_descendant(schema: &ValidatorSchema, desc: &EntityType, anc: &EntityType) -> bool {
    schema
        .get_entity_type(anc)
        .is_some_and(|v| v.has_descendant_entity_type(desc))
}

fn entity_type_can_be_in(
    schema: &ValidatorSchema,
    child_ty: &EntityType,
    parent_ty: &EntityType,
) -> bool {
    child_ty == parent_ty || can_be_strict_descendant(schema, child_ty, parent_ty)
}

/// Returns `true` iff `child_ty -> target_ty` is a strictly 1-hop, acyclic, declared
/// single-parent relation under `schema` and `single_parent_types`.
///
/// Note: `cedar_policy::Schema` (`ValidatorSchema`) stores only the transitive closure
/// `descendants` and discards direct `memberOfTypes` edges, so any intermediate type `M`
/// with `child_ty ->+ M ->+ target_ty` is indistinguishable from a schema containing a
/// shortcut bypass edge `child_ty in [M, target_ty]`. Requiring `V_{C,T} == {C, T}`
/// (no intermediate types, no self-recursion on `C` or `T`, `C != T`, and `T` declared
/// single-parent) is therefore the exact sound criterion recoverable from `&Schema`.
fn is_safe_single_parent_relation(
    schema: &ValidatorSchema,
    child_ty: &EntityType,
    target_ty: &EntityType,
    single_parent_types: &[String],
) -> bool {
    let target_name = target_ty.to_string();
    if child_ty == target_ty
        || !single_parent_types.iter().any(|t| t == &target_name)
        || !can_be_strict_descendant(schema, child_ty, target_ty)
        || can_be_strict_descendant(schema, target_ty, target_ty)
        || can_be_strict_descendant(schema, child_ty, child_ty)
    {
        return false;
    }

    // Reject any multi-hop or bypass-edge hierarchy (`V_{C,T}` must contain no intermediate type).
    !schema.entity_types().any(|ety| {
        let mid = ety.name();
        mid != child_ty
            && mid != target_ty
            && can_be_strict_descendant(schema, child_ty, mid)
            && can_be_strict_descendant(schema, mid, target_ty)
    })
}

fn action_uid_in(schema: &ValidatorSchema, a_uid: &EntityUID, target: &EntityUID) -> bool {
    a_uid == target
        || schema
            .get_action_id(target)
            .is_some_and(|act| act.descendants().any(|d| d == a_uid))
}

fn action_matches_env(
    schema: &ValidatorSchema,
    a_uid: &EntityUID,
    constraint: &ActionConstraint,
) -> bool {
    match constraint {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(u) => u.as_ref() == a_uid,
        ActionConstraint::In(uids) => uids
            .iter()
            .any(|u| action_uid_in(schema, a_uid, u.as_ref())),
    }
}

fn entity_constraint_matches_env(
    schema: &ValidatorSchema,
    target_ty: &EntityType,
    constraint: &PrincipalOrResourceConstraint,
) -> bool {
    match constraint {
        PrincipalOrResourceConstraint::Any => true,
        PrincipalOrResourceConstraint::Is(ety) => ety.as_ref() == target_ty,
        PrincipalOrResourceConstraint::Eq(EntityReference::EUID(euid)) => {
            euid.entity_type() == target_ty
        }
        PrincipalOrResourceConstraint::In(EntityReference::EUID(euid)) => {
            entity_type_can_be_in(schema, target_ty, euid.entity_type())
        }
        PrincipalOrResourceConstraint::IsIn(ety, EntityReference::EUID(euid)) => {
            ety.as_ref() == target_ty
                && entity_type_can_be_in(schema, target_ty, euid.entity_type())
        }
        PrincipalOrResourceConstraint::IsIn(ety, EntityReference::Slot(_)) => {
            ety.as_ref() == target_ty
        }
        PrincipalOrResourceConstraint::Eq(EntityReference::Slot(_))
        | PrincipalOrResourceConstraint::In(EntityReference::Slot(_)) => true,
    }
}

fn policy_matches_env(schema: &ValidatorSchema, env: &RequestEnv, policy: &CorePolicy) -> bool {
    action_matches_env(schema, env.action().as_ref(), policy.action_constraint())
        && entity_constraint_matches_env(
            schema,
            env.principal().as_ref(),
            policy.principal_constraint().as_inner(),
        )
        && entity_constraint_matches_env(
            schema,
            env.resource().as_ref(),
            policy.resource_constraint().as_inner(),
        )
}

/// Returns `true` when `pset` contains at least one `permit` policy whose scope matches `env`
/// and whose condition does not statically fold to `false` in `env`.
pub(crate) fn pset_has_matching_permit(
    vschema: &ValidatorSchema,
    env: &RequestEnv,
    pset: &PolicySet,
) -> bool {
    pset.policies().any(|policy| {
        let core: &CorePolicy = policy.as_ref();
        core.effect() == CoreEffect::Permit
            && policy_matches_env(vschema, env, core)
            && core
                .non_scope_constraints()
                .is_none_or(|c| eval_static_bool_in_env(c, vschema, env) != Some(false))
    })
}

/// Fold boolean expressions whose truth value is statically fixed by `RequestEnv`
/// (`principal is T`, `resource is T`, `action == A`, `action in [...]`, boolean literals,
/// and `!` / `&&` / `||` / `if` combinations).
fn eval_static_bool_in_env(
    expr: &Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
) -> Option<bool> {
    match expr.expr_kind() {
        ExprKind::Lit(Literal::Bool(b)) => Some(*b),
        ExprKind::Is {
            expr: inner,
            entity_type,
        } => match inner.expr_kind() {
            ExprKind::Var(Var::Principal) => Some(entity_type == env.principal().as_ref()),
            ExprKind::Var(Var::Resource) => Some(entity_type == env.resource().as_ref()),
            ExprKind::Var(Var::Action) => Some(entity_type == env.action().as_ref().entity_type()),
            _ => None,
        },
        ExprKind::BinaryApp {
            op: BinaryOp::Eq,
            arg1,
            arg2,
        } => match (arg1.expr_kind(), arg2.expr_kind()) {
            (ExprKind::Var(Var::Action), ExprKind::Lit(Literal::EntityUID(u)))
            | (ExprKind::Lit(Literal::EntityUID(u)), ExprKind::Var(Var::Action)) => {
                Some(u.as_ref() == env.action().as_ref())
            }
            (ExprKind::Var(Var::Principal), ExprKind::Lit(Literal::EntityUID(u)))
            | (ExprKind::Lit(Literal::EntityUID(u)), ExprKind::Var(Var::Principal))
                if u.entity_type() != env.principal().as_ref() =>
            {
                Some(false)
            }
            (ExprKind::Var(Var::Resource), ExprKind::Lit(Literal::EntityUID(u)))
            | (ExprKind::Lit(Literal::EntityUID(u)), ExprKind::Var(Var::Resource))
                if u.entity_type() != env.resource().as_ref() =>
            {
                Some(false)
            }
            (ExprKind::Lit(Literal::Bool(b)), _) => {
                eval_static_bool_in_env(arg2, schema, env).map(|v| v == *b)
            }
            (_, ExprKind::Lit(Literal::Bool(b))) => {
                eval_static_bool_in_env(arg1, schema, env).map(|v| v == *b)
            }
            _ => None,
        },
        ExprKind::BinaryApp {
            op: BinaryOp::In,
            arg1,
            arg2,
        } => match arg1.expr_kind() {
            ExprKind::Var(Var::Action) => match arg2.expr_kind() {
                ExprKind::Lit(Literal::EntityUID(u)) => {
                    Some(action_uid_in(schema, env.action().as_ref(), u.as_ref()))
                }
                ExprKind::Set(elems)
                    if elems
                        .iter()
                        .all(|e| matches!(e.expr_kind(), ExprKind::Lit(Literal::EntityUID(_)))) =>
                {
                    Some(elems.iter().any(|e| match e.expr_kind() {
                        ExprKind::Lit(Literal::EntityUID(u)) => {
                            action_uid_in(schema, env.action().as_ref(), u.as_ref())
                        }
                        _ => false,
                    }))
                }
                _ => None,
            },
            ExprKind::Var(Var::Principal) => {
                if let ExprKind::Lit(Literal::EntityUID(u)) = arg2.expr_kind()
                    && !entity_type_can_be_in(schema, env.principal().as_ref(), u.entity_type())
                {
                    return Some(false);
                }
                None
            }
            ExprKind::Var(Var::Resource) => {
                if let ExprKind::Lit(Literal::EntityUID(u)) = arg2.expr_kind()
                    && !entity_type_can_be_in(schema, env.resource().as_ref(), u.entity_type())
                {
                    return Some(false);
                }
                None
            }
            _ => None,
        },
        ExprKind::UnaryApp {
            op: UnaryOp::Not,
            arg,
        } => eval_static_bool_in_env(arg, schema, env).map(|b| !b),
        ExprKind::And { left, right } => {
            let l = eval_static_bool_in_env(left, schema, env);
            if l == Some(false) {
                return Some(false);
            }
            let r = eval_static_bool_in_env(right, schema, env);
            match (l, r) {
                (_, Some(false)) => Some(false),
                (Some(true), v) | (v, Some(true)) => v,
                _ => None,
            }
        }
        ExprKind::Or { left, right } => {
            let l = eval_static_bool_in_env(left, schema, env);
            if l == Some(true) {
                return Some(true);
            }
            let r = eval_static_bool_in_env(right, schema, env);
            match (l, r) {
                (_, Some(true)) => Some(true),
                (Some(false), v) | (v, Some(false)) => v,
                _ => None,
            }
        }
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => match eval_static_bool_in_env(test_expr, schema, env) {
            Some(true) => eval_static_bool_in_env(then_expr, schema, env),
            Some(false) => eval_static_bool_in_env(else_expr, schema, env),
            None => None,
        },
        _ => None,
    }
}

fn lookup_attr_type(schema: &ValidatorSchema, ty: &Type, attr: &str) -> Option<AttributeType> {
    match ty {
        Type::Record { attrs, .. } => attrs.get_attr(attr).cloned(),
        Type::Entity(ek) => ek.all_known_attrs(schema).get_attr(attr).cloned(),
        _ => None,
    }
}

fn single_entity_type(ty: &Type) -> Option<&EntityType> {
    match ty {
        Type::Entity(EntityKind::Entity(lub)) => lub.get_single_entity(),
        _ => None,
    }
}

fn extension_name(ty: &Type) -> Option<String> {
    match ty {
        Type::ExtensionType { name } => Some(name.to_string()),
        _ => None,
    }
}

fn types_eq_compatible(t1: &Type, t2: &Type) -> bool {
    match (t1, t2) {
        (Type::Bool(_), Type::Bool(_))
        | (Type::Long, Type::Long)
        | (Type::String, Type::String)
        | (Type::Set { .. }, Type::Set { .. })
        | (Type::Record { .. }, Type::Record { .. }) => true,
        (Type::ExtensionType { name: n1 }, Type::ExtensionType { name: n2 }) => n1 == n2,
        (Type::Entity(_), Type::Entity(_)) => {
            match (single_entity_type(t1), single_entity_type(t2)) {
                (Some(e1), Some(e2)) => e1 == e2,
                _ => true,
            }
        }
        _ => false,
    }
}

fn push_unique(guards: &mut Vec<String>, guard: String) {
    if !guards.contains(&guard) {
        guards.push(guard);
    }
}

/// Type-check `expr` in `env` and collect all required `has` / `hasTag` guards
/// needed to keep `expr` valid under `ValidationMode::Strict`.
/// Returns `None` if `expr` is invalid or impossible in `env`.
fn resolve_expr_and_guards(
    expr: &Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
    guards: &mut Vec<String>,
) -> Option<Type> {
    match expr.expr_kind() {
        ExprKind::Lit(lit) => Some(match lit {
            Literal::Bool(_) => Type::primitive_boolean(),
            Literal::Long(_) => Type::Long,
            Literal::String(_) => Type::String,
            Literal::EntityUID(uid) => Type::Entity(EntityKind::Entity(EntityLUB::single_entity(
                uid.entity_type().clone(),
            ))),
        }),
        ExprKind::Var(var) => match var {
            Var::Principal => Some(Type::Entity(EntityKind::Entity(EntityLUB::single_entity(
                env.principal().as_ref().clone(),
            )))),
            Var::Resource => Some(Type::Entity(EntityKind::Entity(EntityLUB::single_entity(
                env.resource().as_ref().clone(),
            )))),
            Var::Action => Some(Type::Entity(EntityKind::Entity(EntityLUB::single_entity(
                env.action().as_ref().entity_type().clone(),
            )))),
            Var::Context => schema
                .get_action_id(env.action().as_ref())?
                .context_type()
                .cloned(),
        },
        ExprKind::GetAttr { expr: base, attr } => {
            let base_ty = resolve_expr_and_guards(base, schema, env, guards)?;
            let attr_ty = lookup_attr_type(schema, &base_ty, attr)?;
            if !attr_ty.is_required {
                push_unique(
                    guards,
                    Expr::has_attr(base.as_ref().clone(), attr.clone()).to_string(),
                );
            }
            Some(attr_ty.attr_type.as_ref().clone())
        }
        ExprKind::HasAttr { expr: base, .. } | ExprKind::ExtHasAttr { expr: base, .. } => {
            let base_ty = resolve_expr_and_guards(base, schema, env, guards)?;
            match base_ty {
                Type::Record { .. } | Type::Entity(_) => Some(Type::primitive_boolean()),
                _ => None,
            }
        }
        ExprKind::UnaryApp { op, arg } => {
            let arg_ty = resolve_expr_and_guards(arg, schema, env, guards)?;
            match op {
                UnaryOp::Not => matches!(arg_ty, Type::Bool(_)).then(Type::primitive_boolean),
                UnaryOp::Neg => matches!(arg_ty, Type::Long).then_some(Type::Long),
                UnaryOp::IsEmpty => {
                    matches!(arg_ty, Type::Set { .. }).then(Type::primitive_boolean)
                }
            }
        }
        ExprKind::BinaryApp { op, arg1, arg2 } => {
            let t1 = resolve_expr_and_guards(arg1, schema, env, guards)?;
            let t2 = resolve_expr_and_guards(arg2, schema, env, guards)?;
            match op {
                BinaryOp::Eq => types_eq_compatible(&t1, &t2).then(Type::primitive_boolean),
                BinaryOp::In => {
                    if !matches!(t1, Type::Entity(_)) {
                        return None;
                    }
                    match &t2 {
                        Type::Entity(_) => {
                            if let (Some(c), Some(p)) =
                                (single_entity_type(&t1), single_entity_type(&t2))
                                && !entity_type_can_be_in(schema, c, p)
                            {
                                return None;
                            }
                            Some(Type::primitive_boolean())
                        }
                        Type::Set { .. } => Some(Type::primitive_boolean()),
                        _ => None,
                    }
                }
                BinaryOp::Less | BinaryOp::LessEq => {
                    let ok = matches!((&t1, &t2), (Type::Long, Type::Long))
                        || matches!(
                            (
                                extension_name(&t1).as_deref(),
                                extension_name(&t2).as_deref()
                            ),
                            (Some("datetime"), Some("datetime"))
                                | (Some("duration"), Some("duration"))
                        );
                    ok.then(Type::primitive_boolean)
                }
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => {
                    matches!((t1, t2), (Type::Long, Type::Long)).then_some(Type::Long)
                }
                BinaryOp::Contains => matches!(t1, Type::Set { .. }).then(Type::primitive_boolean),
                BinaryOp::ContainsAll | BinaryOp::ContainsAny => {
                    matches!((t1, t2), (Type::Set { .. }, Type::Set { .. }))
                        .then(Type::primitive_boolean)
                }
                BinaryOp::HasTag => matches!((t1, t2), (Type::Entity(_), Type::String))
                    .then(Type::primitive_boolean),
                BinaryOp::GetTag => {
                    if !matches!(t2, Type::String) {
                        return None;
                    }
                    let ety = single_entity_type(&t1)?;
                    let tag_ty = schema.get_entity_type(ety)?.tag_type()?.clone();
                    push_unique(
                        guards,
                        Expr::has_tag(arg1.as_ref().clone(), arg2.as_ref().clone()).to_string(),
                    );
                    Some(tag_ty)
                }
            }
        }
        ExprKind::Like { expr: base, .. } => {
            let base_ty = resolve_expr_and_guards(base, schema, env, guards)?;
            matches!(base_ty, Type::String).then(Type::primitive_boolean)
        }
        ExprKind::Is { expr: base, .. } => {
            let base_ty = resolve_expr_and_guards(base, schema, env, guards)?;
            matches!(base_ty, Type::Entity(_)).then(Type::primitive_boolean)
        }
        ExprKind::ExtensionFunctionApp { fn_name, args } => {
            let mut arg_tys = Vec::with_capacity(args.len());
            for arg in args.iter() {
                arg_tys.push(resolve_expr_and_guards(arg, schema, env, guards)?);
            }
            let name_str = fn_name.to_string();
            match name_str.as_str() {
                "isInRange" => {
                    let ok = arg_tys.len() >= 2
                        && arg_tys
                            .iter()
                            .all(|t| extension_name(t).as_deref() == Some("ipaddr"));
                    ok.then(Type::primitive_boolean)
                }
                "isIpv4" | "isIpv6" | "isLoopback" | "isMulticast" => {
                    let ok = arg_tys.len() == 1
                        && extension_name(&arg_tys[0]).as_deref() == Some("ipaddr");
                    ok.then(Type::primitive_boolean)
                }
                "lessThan" | "lessThanOrEqual" | "greaterThan" | "greaterThanOrEqual" => {
                    let ok = arg_tys.len() == 2
                        && extension_name(&arg_tys[0]).as_deref() == Some("decimal")
                        && extension_name(&arg_tys[1]).as_deref() == Some("decimal");
                    ok.then(Type::primitive_boolean)
                }
                "ip" => Some(Type::ExtensionType {
                    name: "ipaddr".parse().ok()?,
                }),
                "decimal" => Some(Type::ExtensionType {
                    name: "decimal".parse().ok()?,
                }),
                "datetime" | "offset" | "toDate" => Some(Type::ExtensionType {
                    name: "datetime".parse().ok()?,
                }),
                "duration" | "durationSince" | "toTime" => Some(Type::ExtensionType {
                    name: "duration".parse().ok()?,
                }),
                "toMilliseconds" | "toSeconds" | "toMinutes" | "toHours" | "toDays" => {
                    let ok = arg_tys.len() == 1
                        && extension_name(&arg_tys[0]).as_deref() == Some("duration");
                    ok.then(Type::primitive_long)
                }
                _ => Some(Type::primitive_boolean()),
            }
        }
        ExprKind::And { left, right } | ExprKind::Or { left, right } => {
            let tl = resolve_expr_and_guards(left, schema, env, guards)?;
            let tr = resolve_expr_and_guards(right, schema, env, guards)?;
            matches!((tl, tr), (Type::Bool(_), Type::Bool(_))).then(Type::primitive_boolean)
        }
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => match eval_static_bool_in_env(test_expr, schema, env) {
            Some(true) => resolve_expr_and_guards(then_expr, schema, env, guards),
            Some(false) => resolve_expr_and_guards(else_expr, schema, env, guards),
            None => {
                let tc = resolve_expr_and_guards(test_expr, schema, env, guards)?;
                if !matches!(tc, Type::Bool(_)) {
                    return None;
                }
                let t_then = resolve_expr_and_guards(then_expr, schema, env, guards)?;
                let _ = resolve_expr_and_guards(else_expr, schema, env, guards)?;
                Some(t_then)
            }
        },
        ExprKind::Set(elems) => {
            let mut elem_ty = None;
            for elem in elems.iter() {
                let t = resolve_expr_and_guards(elem, schema, env, guards)?;
                if elem_ty.is_none() {
                    elem_ty = Some(t);
                }
            }
            Some(Type::Set {
                element_type: elem_ty.map(std::sync::Arc::new),
            })
        }
        ExprKind::Record(fields) => {
            let mut resolved = Vec::with_capacity(fields.len());
            for (name, val) in fields.iter() {
                let ty = resolve_expr_and_guards(val, schema, env, guards)?;
                resolved.push((name.clone(), std::sync::Arc::new(ty)));
            }
            Some(Type::record_with_required_attributes(
                resolved,
                OpenTag::ClosedAttributes,
            ))
        }
        ExprKind::Slot(_) | ExprKind::Unknown(_) => None,
    }
}

/// Final strict-validation safety net ensuring no ill-typed candidate predicate
/// ever enters a `RequestEnv`'s lattice or synthesized mask policy.
fn is_strict_valid_predicate(validator: &Validator, env: &RequestEnv, pred_expr: &str) -> bool {
    let p_ty = env.principal();
    let a_uid = env.action();
    let r_ty = env.resource();
    let src = format!(
        "permit(principal is {p_ty}, action == {a_uid}, resource is {r_ty}) when {{\n{pred_expr}\n}};"
    );
    src.parse::<PolicySet>().is_ok_and(|pset| {
        validator
            .validate(&pset, ValidationMode::Strict)
            .validation_passed()
    })
}

fn wrap_with_guards(expr_str: &str, guards: &[String], needs_inner_parens: bool) -> String {
    if guards.is_empty() {
        expr_str.to_string()
    } else if needs_inner_parens {
        format!("({} && ({expr_str}))", guards.join(" && "))
    } else {
        format!("({} && {expr_str})", guards.join(" && "))
    }
}

fn negate_with_guards(expr_str: &str, guards: &[String], needs_inner_parens: bool) -> String {
    if guards.is_empty() {
        format!("!({expr_str})")
    } else if needs_inner_parens {
        format!("!({} && ({expr_str}))", guards.join(" && "))
    } else {
        format!("!({} && {expr_str})", guards.join(" && "))
    }
}

// ---------------------------------------------------------------------------
// Predicate Lattice Builder (per RequestEnv)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pol {
    Pos,
    Neg,
}

impl Pol {
    fn flip(self) -> Self {
        match self {
            Self::Pos => Self::Neg,
            Self::Neg => Self::Pos,
        }
    }
}

#[derive(Debug, Default)]
struct BoolAtomEntry {
    raw_expr: String,
    guards: Vec<String>,
    needs_inner_parens: bool,
    has_pos: bool,
    has_neg: bool,
}

#[derive(Debug, Default)]
struct ScalarDimEntry {
    guards: Vec<String>,
    constants: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct CidrDimEntry {
    guards: Vec<String>,
    cidrs: BTreeSet<Cidr>,
}

#[derive(Debug, Default)]
struct SingleParentEntry {
    path_str: String,
    child_ty: String,
    parent_ty: String,
    guards: Vec<String>,
    fallback_guards: Vec<String>,
    targets: BTreeSet<String>,
}

struct EnvLattice {
    dims: Vec<DimensionLattice>,
    single_parent_axioms: Vec<String>,
    truncated: bool,
}

struct LatticeBuilder<'a> {
    vschema: &'a ValidatorSchema,
    env: &'a RequestEnv,
    single_parent_types: &'a [String],
    scalars: BTreeMap<String, ScalarDimEntry>,
    cidrs: BTreeMap<String, CidrDimEntry>,
    single_parents: BTreeMap<String, SingleParentEntry>,
    bool_atoms: BTreeMap<String, BoolAtomEntry>,
}

fn is_deterministic_path(expr: &Expr) -> bool {
    match expr.expr_kind() {
        ExprKind::Var(Var::Principal | Var::Resource) => true,
        ExprKind::GetAttr { expr: base, .. } => match base.expr_kind() {
            ExprKind::Var(Var::Context | Var::Principal | Var::Resource) => true,
            ExprKind::GetAttr { .. }
            | ExprKind::BinaryApp {
                op: BinaryOp::GetTag,
                ..
            } => is_deterministic_path(base),
            _ => false,
        },
        ExprKind::BinaryApp {
            op: BinaryOp::GetTag,
            arg1,
            arg2,
        } => {
            is_deterministic_path(arg1)
                && matches!(arg2.expr_kind(), ExprKind::Lit(Literal::String(_)))
        }
        _ => false,
    }
}

fn is_existence_guard(expr: &Expr) -> bool {
    matches!(
        expr.expr_kind(),
        ExprKind::HasAttr { .. }
            | ExprKind::ExtHasAttr { .. }
            | ExprKind::BinaryApp {
                op: BinaryOp::HasTag,
                ..
            }
    )
}

fn flatten_and<'e>(expr: &'e Expr, out: &mut Vec<&'e Expr>) {
    match expr.expr_kind() {
        ExprKind::And { left, right } => {
            flatten_and(left, out);
            flatten_and(right, out);
        }
        _ => out.push(expr),
    }
}

fn is_decomposable_bool_expr(expr: &Expr) -> bool {
    match expr.expr_kind() {
        ExprKind::Lit(Literal::Bool(_))
        | ExprKind::And { .. }
        | ExprKind::Or { .. }
        | ExprKind::UnaryApp {
            op: UnaryOp::Not, ..
        }
        | ExprKind::If { .. } => true,
        ExprKind::Is { expr: inner, .. }
            if matches!(
                inner.expr_kind(),
                ExprKind::Var(Var::Principal | Var::Resource)
            ) =>
        {
            true
        }
        ExprKind::BinaryApp {
            op: BinaryOp::Eq,
            arg1,
            arg2,
        } => {
            matches!(arg1.expr_kind(), ExprKind::Lit(Literal::Bool(_)))
                || matches!(arg2.expr_kind(), ExprKind::Lit(Literal::Bool(_)))
                || (is_deterministic_path(arg1) && extract_scalar_const(arg2).is_some())
                || (is_deterministic_path(arg2) && extract_scalar_const(arg1).is_some())
        }
        ExprKind::ExtensionFunctionApp { fn_name, args } => {
            fn_name.to_string() == "isInRange"
                && args.len() >= 2
                && is_deterministic_path(&args[0])
                && args[1..].iter().all(|a| extract_ip_literal(a).is_some())
        }
        ExprKind::BinaryApp {
            op: BinaryOp::In,
            arg1,
            arg2,
        } if is_deterministic_path(arg1) => {
            matches!(arg2.expr_kind(), ExprKind::Lit(Literal::EntityUID(_)))
                || matches!(arg2.expr_kind(), ExprKind::Set(elems) if !elems.is_empty()
                    && elems
                        .iter()
                        .all(|e| matches!(e.expr_kind(), ExprKind::Lit(Literal::EntityUID(_)))))
        }
        _ => false,
    }
}

/// Returns the non-empty guard list when `!(arg)` represents a negated atomic predicate
/// referencing optional attributes/tags (for example, `context.score > 10` desugared as
/// `!(context.score <= 10)`), so the guard stays outside the negation: `(guard && !(arg))`.
fn guarded_negated_bool_atom_guards(
    arg: &Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
) -> Option<Vec<String>> {
    if is_decomposable_bool_expr(arg) {
        return None;
    }
    let mut guards = Vec::new();
    let ty = resolve_expr_and_guards(arg, schema, env, &mut guards)?;
    (matches!(ty, Type::Bool(_)) && !guards.is_empty()).then_some(guards)
}

/// Collect `has` / `hasTag` guards guaranteed to be consumed on every positive evaluation path of `expr`.
fn required_guards_of_expr(
    expr: &Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
) -> HashSet<String> {
    if eval_static_bool_in_env(expr, schema, env).is_some() {
        return HashSet::new();
    }
    match expr.expr_kind() {
        ExprKind::And { left, right } => {
            let mut out = required_guards_of_expr(left, schema, env);
            out.extend(required_guards_of_expr(right, schema, env));
            out
        }
        ExprKind::Or { left, right } => {
            if eval_static_bool_in_env(left, schema, env) == Some(false) {
                return required_guards_of_expr(right, schema, env);
            }
            if eval_static_bool_in_env(right, schema, env) == Some(false) {
                return required_guards_of_expr(left, schema, env);
            }
            let l = required_guards_of_expr(left, schema, env);
            let r = required_guards_of_expr(right, schema, env);
            l.intersection(&r).cloned().collect()
        }
        ExprKind::UnaryApp {
            op: UnaryOp::Not,
            arg,
        } => guarded_negated_bool_atom_guards(arg, schema, env)
            .map(|gs| gs.into_iter().collect())
            .unwrap_or_default(),
        ExprKind::BinaryApp {
            op: BinaryOp::Eq,
            arg1,
            arg2,
        } if matches!(
            (arg1.expr_kind(), arg2.expr_kind()),
            (ExprKind::Lit(Literal::Bool(false)), _) | (_, ExprKind::Lit(Literal::Bool(false)))
        ) =>
        {
            HashSet::new()
        }
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => match eval_static_bool_in_env(test_expr, schema, env) {
            Some(true) => required_guards_of_expr(then_expr, schema, env),
            Some(false) => required_guards_of_expr(else_expr, schema, env),
            None => {
                let mut out = required_guards_of_expr(test_expr, schema, env);
                let t = required_guards_of_expr(then_expr, schema, env);
                let e = required_guards_of_expr(else_expr, schema, env);
                out.extend(t.intersection(&e).cloned());
                out
            }
        },
        _ => {
            let mut guards = Vec::new();
            if resolve_expr_and_guards(expr, schema, env, &mut guards).is_some() {
                guards.into_iter().collect()
            } else {
                HashSet::new()
            }
        }
    }
}

fn collect_lexical_guards(
    expr: &Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
    out: &mut Vec<String>,
) {
    if eval_static_bool_in_env(expr, schema, env).is_some() {
        return;
    }
    match expr.expr_kind() {
        ExprKind::And { left, right } => {
            collect_lexical_guards(left, schema, env, out);
            collect_lexical_guards(right, schema, env, out);
        }
        _ if is_existence_guard(expr) => {
            push_unique(out, expr.to_string());
        }
        _ => {}
    }
}

fn collect_target_euids<'e>(
    expr: &'e Expr,
    schema: &ValidatorSchema,
    env: &RequestEnv,
    out: &mut Vec<&'e EntityUID>,
) {
    match expr.expr_kind() {
        ExprKind::Lit(Literal::EntityUID(uid)) => out.push(uid),
        ExprKind::Set(elems) => {
            for elem in elems.iter() {
                collect_target_euids(elem, schema, env, out);
            }
        }
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => match eval_static_bool_in_env(test_expr, schema, env) {
            Some(true) => collect_target_euids(then_expr, schema, env, out),
            Some(false) => collect_target_euids(else_expr, schema, env, out),
            None => {
                collect_target_euids(then_expr, schema, env, out);
                collect_target_euids(else_expr, schema, env, out);
            }
        },
        _ => {}
    }
}

/// Lightweight full-subexpression collector for single-parent mutual exclusion axioms.
struct SingleParentCollector<'a> {
    vschema: &'a ValidatorSchema,
    env: &'a RequestEnv,
    single_parent_types: &'a [String],
    entries: BTreeMap<String, SingleParentEntry>,
}

impl<'a> SingleParentCollector<'a> {
    fn new(
        vschema: &'a ValidatorSchema,
        env: &'a RequestEnv,
        single_parent_types: &'a [String],
    ) -> Self {
        Self {
            vschema,
            env,
            single_parent_types,
            entries: BTreeMap::new(),
        }
    }

    fn record_target(&mut self, path: &Expr, target: &EntityUID, lexical_guards: &[String]) {
        let mut guards = Vec::new();
        let Some(path_ty) = resolve_expr_and_guards(path, self.vschema, self.env, &mut guards)
        else {
            return;
        };
        let Some(child_ty) = single_entity_type(&path_ty) else {
            return;
        };
        if !is_safe_single_parent_relation(
            self.vschema,
            child_ty,
            target.entity_type(),
            self.single_parent_types,
        ) {
            return;
        }
        let path_str = path.to_string();
        let parent_ty = target.entity_type().to_string();
        let key = format!("{path_str} in {parent_ty}");
        let entry = self.entries.entry(key).or_default();
        if entry.path_str.is_empty() {
            entry.path_str = path_str;
            entry.child_ty = child_ty.to_string();
            entry.parent_ty = parent_ty;
            entry.guards = guards.clone();
            let mut fallback = guards;
            for g in lexical_guards {
                push_unique(&mut fallback, g.clone());
            }
            entry.fallback_guards = fallback;
        }
        entry.targets.insert(target.to_string());
    }

    fn visit_scope_constraint(&mut self, var: Var, constraint: &PrincipalOrResourceConstraint) {
        if let PrincipalOrResourceConstraint::In(EntityReference::EUID(uid))
        | PrincipalOrResourceConstraint::IsIn(_, EntityReference::EUID(uid)) = constraint
        {
            self.record_target(&Expr::var(var), uid, &[]);
        }
    }

    fn visit_policy(&mut self, policy: &CorePolicy) {
        self.visit_scope_constraint(Var::Principal, policy.principal_constraint().as_inner());
        self.visit_scope_constraint(Var::Resource, policy.resource_constraint().as_inner());
        if let Some(cond) = policy.non_scope_constraints() {
            self.visit_expr(cond, &[]);
        }
    }

    fn visit_expr(&mut self, expr: &Expr, lexical_guards: &[String]) {
        if eval_static_bool_in_env(expr, self.vschema, self.env).is_some() {
            return;
        }
        match expr.expr_kind() {
            ExprKind::If {
                test_expr,
                then_expr,
                else_expr,
            } => match eval_static_bool_in_env(test_expr, self.vschema, self.env) {
                Some(true) => self.visit_expr(then_expr, lexical_guards),
                Some(false) => self.visit_expr(else_expr, lexical_guards),
                None => {
                    self.visit_expr(test_expr, lexical_guards);
                    self.visit_expr(then_expr, lexical_guards);
                    self.visit_expr(else_expr, lexical_guards);
                }
            },
            ExprKind::And { left, right } => {
                self.visit_expr(left, lexical_guards);
                let mut right_guards = lexical_guards.to_vec();
                collect_lexical_guards(left, self.vschema, self.env, &mut right_guards);
                self.visit_expr(right, &right_guards);
            }
            ExprKind::Or { left, right } => {
                if eval_static_bool_in_env(left, self.vschema, self.env) != Some(false) {
                    self.visit_expr(left, lexical_guards);
                }
                if eval_static_bool_in_env(right, self.vschema, self.env) != Some(false) {
                    self.visit_expr(right, lexical_guards);
                }
            }
            ExprKind::BinaryApp {
                op: BinaryOp::In,
                arg1,
                arg2,
            } => {
                if is_deterministic_path(arg1) {
                    let mut targets = Vec::new();
                    collect_target_euids(arg2, self.vschema, self.env, &mut targets);
                    for uid in targets {
                        self.record_target(arg1, uid, lexical_guards);
                    }
                }
                self.visit_expr(arg1, lexical_guards);
                self.visit_expr(arg2, lexical_guards);
            }
            ExprKind::BinaryApp { arg1, arg2, .. } => {
                self.visit_expr(arg1, lexical_guards);
                self.visit_expr(arg2, lexical_guards);
            }
            ExprKind::UnaryApp { arg, .. } => self.visit_expr(arg, lexical_guards),
            ExprKind::GetAttr { expr: inner, .. }
            | ExprKind::HasAttr { expr: inner, .. }
            | ExprKind::ExtHasAttr { expr: inner, .. }
            | ExprKind::Like { expr: inner, .. }
            | ExprKind::Is { expr: inner, .. } => self.visit_expr(inner, lexical_guards),
            ExprKind::ExtensionFunctionApp { args, .. } | ExprKind::Set(args) => {
                for arg in args.iter() {
                    self.visit_expr(arg, lexical_guards);
                }
            }
            ExprKind::Record(fields) => {
                for val in fields.values() {
                    self.visit_expr(val, lexical_guards);
                }
            }
            ExprKind::Lit(_) | ExprKind::Var(_) | ExprKind::Slot(_) | ExprKind::Unknown(_) => {}
        }
    }

    fn finish_axioms(self, validator: &Validator) -> Vec<String> {
        struct ValidSingleParent {
            path_str: String,
            guards: Vec<String>,
            targets: Vec<(String, String)>,
        }

        let mut axioms: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut sp_by_relation: BTreeMap<(String, String), Vec<ValidSingleParent>> =
            BTreeMap::new();

        for entry in self.entries.into_values() {
            let mut active_guards = entry.guards;
            let mut valid_targets: Vec<(String, String)> = entry
                .targets
                .iter()
                .map(|t| {
                    let expr = wrap_with_guards(
                        &format!("{} in {t}", entry.path_str),
                        &active_guards,
                        false,
                    );
                    (t.clone(), expr)
                })
                .filter(|(_, expr)| is_strict_valid_predicate(validator, self.env, expr))
                .collect();

            if valid_targets.is_empty() && entry.fallback_guards.len() > active_guards.len() {
                active_guards = entry.fallback_guards;
                valid_targets = entry
                    .targets
                    .iter()
                    .map(|t| {
                        let expr = wrap_with_guards(
                            &format!("{} in {t}", entry.path_str),
                            &active_guards,
                            false,
                        );
                        (t.clone(), expr)
                    })
                    .filter(|(_, expr)| is_strict_valid_predicate(validator, self.env, expr))
                    .collect();
            }

            if valid_targets.is_empty() {
                continue;
            }

            for i in 0..valid_targets.len() {
                for j in (i + 1)..valid_targets.len() {
                    let axiom = format!("!(({}) && ({}))", valid_targets[i].1, valid_targets[j].1);
                    if seen.insert(axiom.clone())
                        && is_strict_valid_predicate(validator, self.env, &axiom)
                    {
                        axioms.push(axiom);
                    }
                }
            }

            sp_by_relation
                .entry((entry.child_ty, entry.parent_ty))
                .or_default()
                .push(ValidSingleParent {
                    path_str: entry.path_str,
                    guards: active_guards,
                    targets: valid_targets,
                });
        }

        // Cross-path single-parent mutual exclusion for distinct paths of the same (child_ty, parent_ty).
        for group in sp_by_relation.values() {
            for i in 0..group.len() {
                for j in (i + 1)..group.len() {
                    let a = &group[i];
                    let b = &group[j];
                    if a.path_str == b.path_str {
                        continue;
                    }
                    let mut combined_guards = a.guards.clone();
                    for g in &b.guards {
                        push_unique(&mut combined_guards, g.clone());
                    }
                    let eq_expr = wrap_with_guards(
                        &format!("{} == {}", a.path_str, b.path_str),
                        &combined_guards,
                        false,
                    );
                    for (t_a, expr_a) in &a.targets {
                        for (t_b, expr_b) in &b.targets {
                            if t_a != t_b {
                                let axiom = format!("!(({eq_expr}) && ({expr_a}) && ({expr_b}))");
                                if seen.insert(axiom.clone())
                                    && is_strict_valid_predicate(validator, self.env, &axiom)
                                {
                                    axioms.push(axiom);
                                }
                            }
                        }
                    }
                }
            }
        }

        axioms
    }
}

fn collect_single_parent_axioms(
    vschema: &ValidatorSchema,
    validator: &Validator,
    env: &RequestEnv,
    policy_sets: &[&PolicySet],
    single_parent_types: &[String],
) -> Vec<String> {
    if single_parent_types.is_empty() {
        return Vec::new();
    }
    let mut collector = SingleParentCollector::new(vschema, env, single_parent_types);
    for pset in policy_sets {
        for policy in pset.policies() {
            let core_policy: &CorePolicy = policy.as_ref();
            if policy_matches_env(vschema, env, core_policy) {
                collector.visit_policy(core_policy);
            }
        }
    }
    collector.finish_axioms(validator)
}

fn extract_scalar_const(expr: &Expr) -> Option<Literal> {
    match expr.expr_kind() {
        ExprKind::Lit(lit @ (Literal::String(_) | Literal::Long(_) | Literal::EntityUID(_))) => {
            Some(lit.clone())
        }
        ExprKind::UnaryApp {
            op: UnaryOp::Neg,
            arg,
        } => {
            if let ExprKind::Lit(Literal::Long(n)) = arg.expr_kind() {
                n.checked_neg().map(Literal::Long)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_ip_literal(expr: &Expr) -> Option<Cidr> {
    if let ExprKind::ExtensionFunctionApp { fn_name, args } = expr.expr_kind()
        && fn_name.to_string() == "ip"
        && args.len() == 1
        && let ExprKind::Lit(Literal::String(s)) = args[0].expr_kind()
    {
        return Cidr::parse(s);
    }
    None
}

impl<'a> LatticeBuilder<'a> {
    fn new(
        vschema: &'a ValidatorSchema,
        env: &'a RequestEnv,
        single_parent_types: &'a [String],
    ) -> Self {
        Self {
            vschema,
            env,
            single_parent_types,
            scalars: BTreeMap::new(),
            cidrs: BTreeMap::new(),
            single_parents: BTreeMap::new(),
            bool_atoms: BTreeMap::new(),
        }
    }

    fn record_scalar(&mut self, path: &Expr, lit: &Literal) {
        let mut guards = Vec::new();
        let Some(path_ty) = resolve_expr_and_guards(path, self.vschema, self.env, &mut guards)
        else {
            return;
        };
        let compatible = match lit {
            Literal::String(_) => matches!(path_ty, Type::String),
            Literal::Long(_) => matches!(path_ty, Type::Long),
            Literal::EntityUID(uid) => {
                single_entity_type(&path_ty).is_some_and(|ety| ety == uid.entity_type())
            }
            Literal::Bool(_) => false,
        };
        if !compatible {
            return;
        }
        let key = path.to_string();
        let entry = self.scalars.entry(key).or_default();
        if entry.guards.is_empty() {
            entry.guards = guards;
        }
        entry.constants.insert(lit.to_string());
    }

    fn record_cidr(&mut self, path: &Expr, cidr: Cidr) {
        let mut guards = Vec::new();
        let Some(path_ty) = resolve_expr_and_guards(path, self.vschema, self.env, &mut guards)
        else {
            return;
        };
        if extension_name(&path_ty).as_deref() != Some("ipaddr") {
            return;
        }
        let key = path.to_string();
        let entry = self.cidrs.entry(key).or_default();
        if entry.guards.is_empty() {
            entry.guards = guards;
        }
        entry.cidrs.insert(cidr);
    }

    fn record_in_entity(&mut self, path: &Expr, target: &EntityUID, pol: Pol) {
        let mut guards = Vec::new();
        let Some(path_ty) = resolve_expr_and_guards(path, self.vschema, self.env, &mut guards)
        else {
            return;
        };
        let child_ty = single_entity_type(&path_ty);
        if let Some(c) = child_ty
            && !entity_type_can_be_in(self.vschema, c, target.entity_type())
        {
            return;
        }
        let path_str = path.to_string();
        if let Some(c) = child_ty
            && is_safe_single_parent_relation(
                self.vschema,
                c,
                target.entity_type(),
                self.single_parent_types,
            )
        {
            let parent_ty = target.entity_type().to_string();
            let key = format!("{path_str} in {parent_ty}");
            let entry = self.single_parents.entry(key).or_default();
            if entry.path_str.is_empty() {
                entry.path_str = path_str;
                entry.child_ty = c.to_string();
                entry.parent_ty = parent_ty;
                entry.guards = guards;
            }
            entry.targets.insert(target.to_string());
        } else {
            let raw = format!("{path_str} in {target}");
            self.record_bool_atom_raw(raw.clone(), raw, guards, false, pol);
        }
    }

    fn record_bool_atom_expr(&mut self, expr: &Expr, pol: Pol) {
        let mut guards = Vec::new();
        let Some(ty) = resolve_expr_and_guards(expr, self.vschema, self.env, &mut guards) else {
            return;
        };
        if !matches!(ty, Type::Bool(_)) {
            return;
        }
        let raw = expr.to_string();
        let needs_inner_parens = matches!(
            expr.expr_kind(),
            ExprKind::If { .. } | ExprKind::Or { .. } | ExprKind::And { .. }
        );
        self.record_bool_atom_raw(raw.clone(), raw, guards, needs_inner_parens, pol);
    }

    fn record_bool_atom_raw(
        &mut self,
        key: String,
        raw_expr: String,
        guards: Vec<String>,
        needs_inner_parens: bool,
        pol: Pol,
    ) {
        let entry = self.bool_atoms.entry(key).or_insert_with(|| BoolAtomEntry {
            raw_expr,
            guards,
            needs_inner_parens,
            has_pos: false,
            has_neg: false,
        });
        match pol {
            Pol::Pos => entry.has_pos = true,
            Pol::Neg => entry.has_neg = true,
        }
    }

    fn visit_scope_constraint(
        &mut self,
        var: Var,
        constraint: &PrincipalOrResourceConstraint,
        pol: Pol,
    ) {
        let path = Expr::var(var);
        match constraint {
            PrincipalOrResourceConstraint::Eq(EntityReference::EUID(uid)) => {
                self.record_scalar(&path, &Literal::EntityUID(uid.clone()));
            }
            PrincipalOrResourceConstraint::In(EntityReference::EUID(uid))
            | PrincipalOrResourceConstraint::IsIn(_, EntityReference::EUID(uid)) => {
                self.record_in_entity(&path, uid, pol);
            }
            _ => {}
        }
    }

    fn visit_policy(&mut self, policy: &CorePolicy) {
        let base_pol = match policy.effect() {
            CoreEffect::Permit => Pol::Pos,
            CoreEffect::Forbid => Pol::Neg,
        };
        self.visit_scope_constraint(
            Var::Principal,
            policy.principal_constraint().as_inner(),
            base_pol,
        );
        self.visit_scope_constraint(
            Var::Resource,
            policy.resource_constraint().as_inner(),
            base_pol,
        );
        if let Some(cond) = policy.non_scope_constraints() {
            self.visit_bool_expr(cond, base_pol);
        }
    }

    fn visit_bool_expr(&mut self, expr: &Expr, pol: Pol) {
        if eval_static_bool_in_env(expr, self.vschema, self.env).is_some() {
            return;
        }
        match expr.expr_kind() {
            ExprKind::Lit(Literal::Bool(_)) => {}
            ExprKind::And { .. } => {
                let mut conjuncts = Vec::new();
                flatten_and(expr, &mut conjuncts);
                let mut consumed_guards = HashSet::new();
                for c in &conjuncts {
                    if eval_static_bool_in_env(c, self.vschema, self.env) != Some(true) {
                        consumed_guards.extend(required_guards_of_expr(c, self.vschema, self.env));
                    }
                }
                for c in conjuncts {
                    if eval_static_bool_in_env(c, self.vschema, self.env) == Some(true) {
                        continue;
                    }
                    if is_existence_guard(c) && consumed_guards.contains(&c.to_string()) {
                        continue;
                    }
                    self.visit_bool_expr(c, pol);
                }
            }
            ExprKind::Or { left, right } => {
                if eval_static_bool_in_env(left, self.vschema, self.env) != Some(false) {
                    self.visit_bool_expr(left, pol);
                }
                if eval_static_bool_in_env(right, self.vschema, self.env) != Some(false) {
                    self.visit_bool_expr(right, pol);
                }
            }
            ExprKind::UnaryApp {
                op: UnaryOp::Not,
                arg,
            } => {
                if guarded_negated_bool_atom_guards(arg, self.vschema, self.env).is_some() {
                    self.record_bool_atom_expr(expr, pol);
                } else {
                    self.visit_bool_expr(arg, pol.flip());
                }
            }
            ExprKind::If {
                test_expr,
                then_expr,
                else_expr,
            } => {
                match eval_static_bool_in_env(test_expr, self.vschema, self.env) {
                    Some(true) => self.visit_bool_expr(then_expr, pol),
                    Some(false) => self.visit_bool_expr(else_expr, pol),
                    None => match (
                        eval_static_bool_in_env(then_expr, self.vschema, self.env),
                        eval_static_bool_in_env(else_expr, self.vschema, self.env),
                    ) {
                        (Some(true), Some(true)) | (Some(false), Some(false)) => {}
                        (Some(true), Some(false)) => self.visit_bool_expr(test_expr, pol),
                        (Some(false), Some(true)) => self.visit_bool_expr(test_expr, pol.flip()),
                        (Some(false), None) => {
                            // `if c then false else e` == `!c && e`
                            self.visit_bool_expr(test_expr, pol.flip());
                            self.visit_bool_expr(else_expr, pol);
                        }
                        (None, Some(true)) => {
                            // `if c then e else true` == `!c || e`
                            self.visit_bool_expr(test_expr, pol.flip());
                            self.visit_bool_expr(then_expr, pol);
                        }
                        (Some(true), None) => {
                            // `if c then true else e` == `c || e`
                            self.visit_bool_expr(test_expr, pol);
                            self.visit_bool_expr(else_expr, pol);
                        }
                        (None, Some(false)) => {
                            // `if c then e else false` == `c && e`
                            self.visit_bool_expr(test_expr, pol);
                            self.visit_bool_expr(then_expr, pol);
                        }
                        (None, None) => {
                            self.visit_bool_expr(test_expr, Pol::Pos);
                            self.visit_bool_expr(test_expr, Pol::Neg);
                            self.visit_bool_expr(then_expr, pol);
                            self.visit_bool_expr(else_expr, pol);
                        }
                    },
                }
            }
            ExprKind::Is { expr: inner, .. }
                if matches!(
                    inner.expr_kind(),
                    ExprKind::Var(Var::Principal | Var::Resource)
                ) => {}
            ExprKind::BinaryApp {
                op: BinaryOp::Eq,
                arg1,
                arg2,
            } => {
                if let ExprKind::Lit(Literal::Bool(b)) = arg1.expr_kind() {
                    self.visit_bool_expr(arg2, if *b { pol } else { pol.flip() });
                    return;
                }
                if let ExprKind::Lit(Literal::Bool(b)) = arg2.expr_kind() {
                    self.visit_bool_expr(arg1, if *b { pol } else { pol.flip() });
                    return;
                }
                if is_deterministic_path(arg1)
                    && let Some(lit) = extract_scalar_const(arg2)
                {
                    self.record_scalar(arg1, &lit);
                    return;
                }
                if is_deterministic_path(arg2)
                    && let Some(lit) = extract_scalar_const(arg1)
                {
                    self.record_scalar(arg2, &lit);
                    return;
                }
                self.record_bool_atom_expr(expr, pol);
            }
            ExprKind::ExtensionFunctionApp { fn_name, args }
                if fn_name.to_string() == "isInRange"
                    && args.len() >= 2
                    && is_deterministic_path(&args[0])
                    && args[1..].iter().all(|a| extract_ip_literal(a).is_some()) =>
            {
                for arg in &args[1..] {
                    if let Some(cidr) = extract_ip_literal(arg) {
                        self.record_cidr(&args[0], cidr);
                    }
                }
            }
            ExprKind::BinaryApp {
                op: BinaryOp::In,
                arg1,
                arg2,
            } => {
                if is_deterministic_path(arg1) {
                    if let ExprKind::Lit(Literal::EntityUID(uid)) = arg2.expr_kind() {
                        self.record_in_entity(arg1, uid, pol);
                        return;
                    }
                    if let ExprKind::Set(elems) = arg2.expr_kind()
                        && !elems.is_empty()
                        && elems
                            .iter()
                            .all(|e| matches!(e.expr_kind(), ExprKind::Lit(Literal::EntityUID(_))))
                    {
                        for elem in elems.iter() {
                            if let ExprKind::Lit(Literal::EntityUID(uid)) = elem.expr_kind() {
                                self.record_in_entity(arg1, uid, pol);
                            }
                        }
                        return;
                    }
                }
                self.record_bool_atom_expr(expr, pol);
            }
            _ => {
                self.record_bool_atom_expr(expr, pol);
            }
        }
    }

    fn finish(
        self,
        validator: &Validator,
        single_parent_axioms: Vec<String>,
        config: &AnalyzerConfig,
    ) -> EnvLattice {
        let mut dims: Vec<DimensionLattice> = Vec::new();

        for (key, entry) in self.scalars {
            let children: Vec<String> = entry
                .constants
                .into_iter()
                .map(|c| wrap_with_guards(&format!("{key} == {c}"), &entry.guards, false))
                .filter(|expr| is_strict_valid_predicate(validator, self.env, expr))
                .collect();
            if !children.is_empty() {
                dims.push(DimensionLattice::flat(
                    key,
                    DimKind::Scalar,
                    DimPriority::High,
                    children,
                ));
            }
        }

        for (key, entry) in self.cidrs {
            let valid_cidrs: Vec<Cidr> = entry
                .cidrs
                .into_iter()
                .filter(|c| {
                    let raw = format!("{key}.isInRange(ip(\"{}\"))", c.to_cedar_arg());
                    let expr = wrap_with_guards(&raw, &entry.guards, false);
                    is_strict_valid_predicate(validator, self.env, &expr)
                })
                .collect();
            if !valid_cidrs.is_empty() {
                dims.push(DimensionLattice::from_cidrs(
                    key.clone(),
                    &key,
                    &entry.guards,
                    &valid_cidrs,
                ));
            }
        }

        for (key, entry) in self.single_parents {
            let children: Vec<String> = entry
                .targets
                .into_iter()
                .map(|t| {
                    wrap_with_guards(&format!("{} in {t}", entry.path_str), &entry.guards, false)
                })
                .filter(|expr| is_strict_valid_predicate(validator, self.env, expr))
                .collect();
            if !children.is_empty() {
                dims.push(DimensionLattice::flat(
                    key,
                    DimKind::SingleParent,
                    DimPriority::High,
                    children,
                ));
            }
        }

        let focus_set: Option<HashSet<&str>> = config
            .focus_dims
            .as_ref()
            .map(|f| f.iter().map(String::as_str).collect());

        for (key, entry) in self.bool_atoms {
            // Option A: single-child polarity-aware lattice `TOP -> { l }`.
            let child = if !entry.has_pos && entry.has_neg {
                negate_with_guards(&entry.raw_expr, &entry.guards, entry.needs_inner_parens)
            } else {
                wrap_with_guards(&entry.raw_expr, &entry.guards, entry.needs_inner_parens)
            };
            if is_strict_valid_predicate(validator, self.env, &child) {
                dims.push(DimensionLattice::flat(
                    key,
                    DimKind::Boolean,
                    DimPriority::Normal,
                    vec![child],
                ));
            }
        }

        if let Some(focus_set) = focus_set {
            dims.retain(|d| focus_set.contains(d.key.as_str()));
        }

        let mut truncated = false;
        if dims.len() > config.max_dims {
            dims.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.key.cmp(&b.key)));
            dims.truncate(config.max_dims);
            truncated = true;
        }

        // Stable lexicographical ordering for `EnvSummary.dimensions`.
        dims.sort_by(|a, b| a.key.cmp(&b.key));

        EnvLattice {
            dims,
            single_parent_axioms,
            truncated,
        }
    }
}

fn build_env_lattice_with_validator(
    schema: &Schema,
    validator: &Validator,
    env: &RequestEnv,
    policies: &PolicySet,
    config: &AnalyzerConfig,
) -> EnvLattice {
    let vschema: &ValidatorSchema = schema.as_ref();
    let mut builder = LatticeBuilder::new(vschema, env, &config.single_parent_types);
    for policy in policies.policies() {
        let core_policy: &CorePolicy = policy.as_ref();
        if policy_matches_env(vschema, env, core_policy) {
            builder.visit_policy(core_policy);
        }
    }
    let single_parent_axioms = collect_single_parent_axioms(
        vschema,
        validator,
        env,
        &[policies],
        &config.single_parent_types,
    );
    builder.finish(validator, single_parent_axioms, config)
}

#[cfg(test)]
fn build_env_lattice(
    schema: &Schema,
    env: &RequestEnv,
    policies: &PolicySet,
    config: &AnalyzerConfig,
) -> EnvLattice {
    let validator = Validator::new(schema.clone());
    build_env_lattice_with_validator(schema, &validator, env, policies, config)
}

pub(crate) fn single_parent_axioms_for_env_with_validator(
    schema: &Schema,
    validator: &Validator,
    env: &RequestEnv,
    policy_sets: &[&PolicySet],
    config: &AnalyzerConfig,
) -> Vec<String> {
    collect_single_parent_axioms(
        schema.as_ref(),
        validator,
        env,
        policy_sets,
        &config.single_parent_types,
    )
}

// ---------------------------------------------------------------------------
// Mask policy synthesis & finding construction
// ---------------------------------------------------------------------------

pub(crate) fn build_mask_policy_set(env: &RequestEnv, conjuncts: &[String]) -> Result<PolicySet> {
    let p_ty = env.principal();
    let a_uid = env.action();
    let r_ty = env.resource();
    let src = if conjuncts.is_empty() {
        format!("permit(principal is {p_ty}, action == {a_uid}, resource is {r_ty});")
    } else {
        let body = conjuncts
            .iter()
            .map(|c| format!("(\n{c}\n)"))
            .collect::<Vec<_>>()
            .join(" && ");
        format!(
            "permit(principal is {p_ty}, action == {a_uid}, resource is {r_ty}) when {{\n{body}\n}};"
        )
    };
    src.parse::<PolicySet>().map_err(|e| {
        Error::PolicyParse(format!(
            "synthesized SA mask policy failed to parse: {e}\nsource: {src}"
        ))
    })
}

/// Restrict an arbitrary mask `PolicySet` to requests satisfying `axioms` in `env`
/// by appending `forbid(principal is P, action == A, resource is R) unless { <axioms> };`.
pub(crate) fn attach_axioms_to_mask(
    mask: &PolicySet,
    env: &RequestEnv,
    axioms: &[String],
) -> Result<PolicySet> {
    if axioms.is_empty() {
        return Ok(mask.clone());
    }
    let mut restricted = mask.clone();
    let id = (0usize..)
        .map(|i| PolicyId::new(format!("__cedar_owl_sp_axiom_{i}")))
        .find(|pid| restricted.policy(pid).is_none())
        .expect("unbounded iterator always finds an unused PolicyId");
    let body = axioms
        .iter()
        .map(|a| format!("(\n{a}\n)"))
        .collect::<Vec<_>>()
        .join(" && ");
    let src = format!(
        "forbid(principal is {}, action == {}, resource is {}) unless {{\n{body}\n}};",
        env.principal(),
        env.action(),
        env.resource()
    );
    let forbid_policy = Policy::parse(Some(id), &src).map_err(|e| {
        Error::PolicyParse(format!(
            "synthesized single-parent axiom policy failed to parse: {e}\nsource: {src}"
        ))
    })?;
    restricted.add(forbid_policy).map_err(|e| {
        Error::PolicyParse(format!("failed to attach single-parent axiom to mask: {e}"))
    })?;
    Ok(restricted)
}

fn format_conjuncts(conjuncts: &[String]) -> String {
    match conjuncts {
        [] => "true".to_string(),
        [single] => single.clone(),
        many => many
            .iter()
            .map(|c| format!("({c})"))
            .collect::<Vec<_>>()
            .join(" && "),
    }
}

fn state_map(dims: &[DimensionLattice], state: &[usize]) -> BTreeMap<String, String> {
    dims.iter()
        .enumerate()
        .map(|(k, dim)| (dim.key.clone(), dim.predicate_value(state[k])))
        .collect()
}

fn state_to_finding(
    dims: &[DimensionLattice],
    state: &[usize],
    approximate: bool,
    note: Option<String>,
) -> Finding {
    Finding {
        predicates: state_map(dims, state),
        approximate,
        note,
    }
}

fn push_step(
    steps: &mut Vec<BfsStepTrace>,
    kind: &str,
    state: BTreeMap<String, String>,
    reduce_expr: Option<String>,
    outcome: &str,
    enqueued_children: Vec<BTreeMap<String, String>>,
    pruned_children: Vec<BTreeMap<String, String>>,
) {
    let step = steps.len() + 1;
    steps.push(BfsStepTrace {
        step,
        kind: kind.to_string(),
        state,
        reduce_expr,
        outcome: outcome.to_string(),
        enqueued_children,
        pruned_children,
    });
}

// ---------------------------------------------------------------------------
// Public API: summarize, summarize_with_trace, validate_when_envs, export_ceiling
// ---------------------------------------------------------------------------

async fn summarize_inner(
    engine: &mut SymEngine,
    policies: &PolicySet,
    config: &AnalyzerConfig,
    record_trace: bool,
) -> Result<(SummaryReport, SaTraceReport)> {
    validate_config_against_schema(config, engine.schema())?;
    let mut envs = engine.request_envs();
    envs.sort_by_key(|e| RequestEnvSummary::from(e));
    if envs.is_empty() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }

    let validator = Validator::new(engine.schema().clone());
    let mut env_summaries = Vec::with_capacity(envs.len());
    let mut env_traces = if record_trace {
        Vec::with_capacity(envs.len())
    } else {
        Vec::new()
    };

    for env in &envs {
        let env_summary = RequestEnvSummary::from(env);
        let vschema: &ValidatorSchema = engine.schema().as_ref();

        // P1: short-circuit environments with zero matching permit policies.
        if !pset_has_matching_permit(vschema, env, policies) {
            env_summaries.push(EnvSummary {
                env: env_summary.clone(),
                dimensions: Vec::new(),
                findings: Vec::new(),
                queries_used: 0,
                truncated: false,
            });
            if record_trace {
                let mut steps = Vec::new();
                push_step(
                    &mut steps,
                    "fast_no_matching_permit",
                    BTreeMap::new(),
                    None,
                    "always_denies",
                    Vec::new(),
                    Vec::new(),
                );
                env_traces.push(EnvTrace {
                    env: env_summary,
                    dimensions: Vec::new(),
                    single_parent_axioms: Vec::new(),
                    total_state_space: 1,
                    steps,
                    findings: Vec::new(),
                    queries_used: 0,
                    truncated: false,
                });
            }
            continue;
        }

        let lattice =
            build_env_lattice_with_validator(engine.schema(), &validator, env, policies, config);
        let dimensions: Vec<String> = lattice.dims.iter().map(|d| d.key.clone()).collect();
        let dim_traces: Vec<DimensionTrace> = if record_trace {
            lattice
                .dims
                .iter()
                .map(DimensionLattice::to_trace)
                .collect()
        } else {
            Vec::new()
        };
        let total_state_space: u128 = lattice
            .dims
            .iter()
            .fold(1u128, |acc, d| acc.saturating_mul(d.nodes.len() as u128));
        let mut steps: Vec<BfsStepTrace> = Vec::new();
        let mut truncated = lattice.truncated;
        let mut queries_used: usize = 0;

        let cp = engine.compile_pset(policies, env)?;

        // Budget guard before the initial quick all-denies check.
        if queries_used >= config.max_queries {
            let sigma_top = vec![0usize; lattice.dims.len()];
            let finding = state_to_finding(
                &lattice.dims,
                &sigma_top,
                true,
                Some("max_queries budget reached".into()),
            );
            let findings = vec![finding];
            if record_trace {
                push_step(
                    &mut steps,
                    "budget_exhausted",
                    state_map(&lattice.dims, &sigma_top),
                    None,
                    "approximate_finding",
                    Vec::new(),
                    Vec::new(),
                );
                env_traces.push(EnvTrace {
                    env: env_summary.clone(),
                    dimensions: dim_traces,
                    single_parent_axioms: lattice.single_parent_axioms,
                    total_state_space,
                    steps,
                    findings: findings.clone(),
                    queries_used,
                    truncated: true,
                });
            }
            env_summaries.push(EnvSummary {
                env: env_summary,
                dimensions,
                findings,
                queries_used,
                truncated: true,
            });
            continue;
        }

        // Fast all-denies check (respecting verified single-parent mutual exclusion axioms).
        let cp_axioms = if lattice.single_parent_axioms.is_empty() {
            None
        } else {
            let axiom_mask = build_mask_policy_set(env, &lattice.single_parent_axioms)?;
            Some(engine.compile_pset(&axiom_mask, env)?)
        };
        let fast_reduce = if lattice.single_parent_axioms.is_empty() {
            "true".to_string()
        } else {
            format_conjuncts(&lattice.single_parent_axioms)
        };

        queries_used += 1;
        let always_denies = match &cp_axioms {
            None => engine.check_always_denies_opt(&cp).await,
            Some(c_ax) => engine.check_disjoint_opt(&cp, c_ax).await,
        };

        let sigma_top = vec![0usize; lattice.dims.len()];
        match always_denies {
            Ok(true) => {
                if record_trace {
                    push_step(
                        &mut steps,
                        "fast_all_denies",
                        state_map(&lattice.dims, &sigma_top),
                        Some(fast_reduce),
                        "always_denies",
                        Vec::new(),
                        Vec::new(),
                    );
                    env_traces.push(EnvTrace {
                        env: env_summary.clone(),
                        dimensions: dim_traces,
                        single_parent_axioms: lattice.single_parent_axioms,
                        total_state_space,
                        steps,
                        findings: Vec::new(),
                        queries_used,
                        truncated,
                    });
                }
                env_summaries.push(EnvSummary {
                    env: env_summary,
                    dimensions,
                    findings: Vec::new(),
                    queries_used,
                    truncated,
                });
                continue;
            }
            Ok(false) => {
                if record_trace {
                    push_step(
                        &mut steps,
                        "fast_all_denies",
                        state_map(&lattice.dims, &sigma_top),
                        Some(fast_reduce.clone()),
                        "satisfiable",
                        Vec::new(),
                        Vec::new(),
                    );
                }
            }
            Err(e) if e.is_solver_unknown() => {
                let finding = state_to_finding(
                    &lattice.dims,
                    &sigma_top,
                    true,
                    Some("solver query timed out".into()),
                );
                let findings = vec![finding];
                if record_trace {
                    push_step(
                        &mut steps,
                        "fast_all_denies",
                        state_map(&lattice.dims, &sigma_top),
                        Some(fast_reduce),
                        "timeout_approximate",
                        Vec::new(),
                        Vec::new(),
                    );
                    env_traces.push(EnvTrace {
                        env: env_summary.clone(),
                        dimensions: dim_traces,
                        single_parent_axioms: lattice.single_parent_axioms,
                        total_state_space,
                        steps,
                        findings: findings.clone(),
                        queries_used,
                        truncated: true,
                    });
                }
                env_summaries.push(EnvSummary {
                    env: env_summary,
                    dimensions,
                    findings,
                    queries_used,
                    truncated: true,
                });
                continue;
            }
            Err(e) => return Err(e),
        }

        // M1(f): empty-dimension soundness safeguard — verify whether the policy truly allows
        // every request before emitting an exact empty finding.
        if lattice.dims.is_empty() {
            let (finding, outcome) = if queries_used >= config.max_queries {
                truncated = true;
                (
                    Finding {
                        predicates: BTreeMap::new(),
                        approximate: true,
                        note: Some("max_queries budget reached".into()),
                    },
                    "budget_approximate",
                )
            } else {
                queries_used += 1;
                let always_allows = match &cp_axioms {
                    None => engine.check_always_allows_opt(&cp).await,
                    Some(c_ax) => engine.check_implies_opt(c_ax, &cp).await,
                };
                match always_allows {
                    Ok(true) => (
                        Finding {
                            predicates: BTreeMap::new(),
                            approximate: false,
                            note: None,
                        },
                        "always_allows_exact",
                    ),
                    Ok(false) => (
                        Finding {
                            predicates: BTreeMap::new(),
                            approximate: true,
                            note: Some(
                                "no abstract dimensions available; over-approximated as TOP".into(),
                            ),
                        },
                        "over_approximated",
                    ),
                    Err(e) if e.is_solver_unknown() => {
                        truncated = true;
                        (
                            Finding {
                                predicates: BTreeMap::new(),
                                approximate: true,
                                note: Some("solver query timed out".into()),
                            },
                            "timeout_approximate",
                        )
                    }
                    Err(e) => return Err(e),
                }
            };
            let findings = vec![finding];
            if record_trace {
                push_step(
                    &mut steps,
                    "empty_dims_check",
                    BTreeMap::new(),
                    Some(fast_reduce),
                    outcome,
                    Vec::new(),
                    Vec::new(),
                );
                env_traces.push(EnvTrace {
                    env: env_summary.clone(),
                    dimensions: dim_traces,
                    single_parent_axioms: lattice.single_parent_axioms,
                    total_state_space,
                    steps,
                    findings: findings.clone(),
                    queries_used,
                    truncated,
                });
            }
            env_summaries.push(EnvSummary {
                env: env_summary,
                dimensions,
                findings,
                queries_used,
                truncated,
            });
            continue;
        }

        // Standard CAV 2020 Fig. 4 BFS worklist loop with dequeue pruning.
        let mut wkl: VecDeque<Vec<usize>> = VecDeque::from([sigma_top.clone()]);
        let mut visited: HashSet<Vec<usize>> = HashSet::from([sigma_top]);
        let mut accepted_states: Vec<Vec<usize>> = Vec::new();
        let mut findings: Vec<Finding> = Vec::new();

        while let Some(sigma) = wkl.pop_front() {
            if is_covered(&lattice.dims, &sigma, &accepted_states) {
                if record_trace {
                    push_step(
                        &mut steps,
                        "dequeue_pruned",
                        state_map(&lattice.dims, &sigma),
                        None,
                        "covered_by_finding",
                        Vec::new(),
                        Vec::new(),
                    );
                }
                continue;
            }

            if queries_used >= config.max_queries {
                if record_trace {
                    push_step(
                        &mut steps,
                        "budget_exhausted",
                        state_map(&lattice.dims, &sigma),
                        None,
                        "approximate_finding",
                        Vec::new(),
                        Vec::new(),
                    );
                }
                findings.push(state_to_finding(
                    &lattice.dims,
                    &sigma,
                    true,
                    Some("max_queries budget reached".into()),
                ));
                accepted_states.push(sigma);
                truncated = true;
                continue;
            }

            let mut conjuncts = Vec::new();
            for (k, dim) in lattice.dims.iter().enumerate() {
                dim.push_reduce_conjuncts(sigma[k], &mut conjuncts);
            }
            conjuncts.extend(lattice.single_parent_axioms.iter().cloned());

            let reduce_str = if record_trace {
                Some(format_conjuncts(&conjuncts))
            } else {
                None
            };
            let mask_pset = build_mask_policy_set(env, &conjuncts)?;
            let cp_reduce = engine.compile_pset(&mask_pset, env)?;
            queries_used += 1;

            match engine.check_disjoint_opt(&cp, &cp_reduce).await {
                Ok(false) => {
                    if record_trace {
                        push_step(
                            &mut steps,
                            "bfs_query",
                            state_map(&lattice.dims, &sigma),
                            reduce_str,
                            "finding_accepted",
                            Vec::new(),
                            Vec::new(),
                        );
                    }
                    findings.push(state_to_finding(&lattice.dims, &sigma, false, None));
                    accepted_states.push(sigma);
                }
                Ok(true) => {
                    let mut enqueued_children = Vec::new();
                    let mut pruned_children = Vec::new();
                    for (k, dim) in lattice.dims.iter().enumerate() {
                        for &child_id in dim.idom(sigma[k]) {
                            let mut next = sigma.clone();
                            next[k] = child_id;
                            if !visited.contains(&next)
                                && !is_covered(&lattice.dims, &next, &accepted_states)
                            {
                                if record_trace {
                                    enqueued_children.push(state_map(&lattice.dims, &next));
                                }
                                visited.insert(next.clone());
                                wkl.push_back(next);
                            } else if record_trace {
                                pruned_children.push(state_map(&lattice.dims, &next));
                            }
                        }
                    }
                    if record_trace {
                        push_step(
                            &mut steps,
                            "bfs_query",
                            state_map(&lattice.dims, &sigma),
                            reduce_str,
                            "disjoint_refined",
                            enqueued_children,
                            pruned_children,
                        );
                    }
                }
                Err(e) if e.is_solver_unknown() => {
                    if record_trace {
                        push_step(
                            &mut steps,
                            "bfs_query",
                            state_map(&lattice.dims, &sigma),
                            reduce_str,
                            "timeout_approximate",
                            Vec::new(),
                            Vec::new(),
                        );
                    }
                    findings.push(state_to_finding(
                        &lattice.dims,
                        &sigma,
                        true,
                        Some("solver query timed out".into()),
                    ));
                    accepted_states.push(sigma);
                    truncated = true;
                }
                Err(e) => return Err(e),
            }
        }

        if record_trace {
            env_traces.push(EnvTrace {
                env: env_summary.clone(),
                dimensions: dim_traces,
                single_parent_axioms: lattice.single_parent_axioms,
                total_state_space,
                steps,
                findings: findings.clone(),
                queries_used,
                truncated,
            });
        }
        env_summaries.push(EnvSummary {
            env: env_summary,
            dimensions,
            findings,
            queries_used,
            truncated,
        });
    }

    Ok((
        SummaryReport {
            envs: env_summaries,
            exported_ceiling: None,
        },
        SaTraceReport { envs: env_traces },
    ))
}

/// Run Stratified Abstraction (CAV 2020) over `policies` across all schema request environments.
pub async fn summarize(
    engine: &mut SymEngine,
    policies: &PolicySet,
    config: &AnalyzerConfig,
) -> Result<SummaryReport> {
    let (report, _) = summarize_inner(engine, policies, config, false).await?;
    Ok(report)
}

/// Run Stratified Abstraction and additionally capture the full per-environment lattice and BFS execution trace.
pub async fn summarize_with_trace(
    engine: &mut SymEngine,
    policies: &PolicySet,
    config: &AnalyzerConfig,
) -> Result<(SummaryReport, SaTraceReport)> {
    summarize_inner(engine, policies, config, true).await
}

/// Validate a `--when` expression and return all matching `(RequestEnv, narrowed_mask)`
/// pairs that pass `ValidationMode::Strict`. Fails fast if syntax is invalid, `action_filter`
/// matches no schema environment, or zero environments pass strict validation.
pub fn validate_when_envs(
    schema: &Schema,
    when_expr: &str,
    action_filter: Option<&EntityUid>,
) -> Result<Vec<(RequestEnv, PolicySet)>> {
    // Reject multi-policy injection, templates, and syntax errors up front.
    build_mask_from_when(when_expr, None)?;

    let mut envs: Vec<RequestEnv> = schema.request_envs().collect();
    envs.sort_by_key(|e| RequestEnvSummary::from(e));
    if envs.is_empty() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }

    let vschema: &ValidatorSchema = schema.as_ref();
    if let Some(a_uid) = action_filter {
        envs.retain(|env| action_uid_in(vschema, env.action().as_ref(), a_uid.as_ref()));
        if envs.is_empty() {
            return Err(Error::InvalidArgs(format!(
                "action `{a_uid}` does not match any schema request environment"
            )));
        }
    }

    let validator = Validator::new(schema.clone());
    let mut valid = Vec::new();
    let mut validation_errors = Vec::new();
    let cond = vec![when_expr.to_string()];

    for env in envs {
        let mask = build_mask_policy_set(&env, &cond)?;
        let res = validator.validate(&mask, ValidationMode::Strict);
        if res.validation_passed() {
            valid.push((env, mask));
        } else {
            validation_errors.extend(res.validation_errors().map(ToString::to_string));
        }
    }

    if valid.is_empty() {
        return Err(Error::Validation {
            errors: if validation_errors.is_empty() {
                vec![format!(
                    "when expression `{when_expr}` failed strict validation in all matching request environments"
                )]
            } else {
                validation_errors
            },
        });
    }

    Ok(valid)
}

/// Convert an audited SA `SummaryReport` into a standard Cedar ceiling policy document.
pub fn export_ceiling(report: &SummaryReport) -> Result<String> {
    let mut policies = Vec::new();

    for env_summary in &report.envs {
        let p_ty = &env_summary.env.principal;
        let a_uid = &env_summary.env.action;
        let r_ty = &env_summary.env.resource;

        for finding in &env_summary.findings {
            let conds: Vec<String> = finding
                .predicates
                .values()
                .filter(|v| v.as_str() != TOP_LABEL)
                .map(|c| format!("({c})"))
                .collect();

            let stmt = if conds.is_empty() {
                format!("permit(principal is {p_ty}, action == {a_uid}, resource is {r_ty});")
            } else {
                format!(
                    "permit(principal is {p_ty}, action == {a_uid}, resource is {r_ty})\nwhen {{ {} }};",
                    conds.join(" && ")
                )
            };
            policies.push(stmt);
        }
    }

    let output = if policies.is_empty() {
        "// No permitted access found (default deny).\n".to_string()
    } else {
        format!("{}\n", policies.join("\n\n"))
    };

    output.parse::<PolicySet>().map_err(|e| {
        Error::PolicyParse(format!("exported ceiling failed to parse: {e}\n{output}"))
    })?;

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{load_schema_str, validate_strict};

    #[test]
    fn cidr_prefix_tree_builds_exact_idom() {
        let mut set = BTreeSet::new();
        for s in [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.3",
            "10.2.0.0/16",
            "192.168.0.0/16",
            "2001:db8::/32",
            "2001:db8:1::/48",
        ] {
            set.insert(Cidr::parse(s).expect("valid cidr"));
        }
        let ordered: Vec<Cidr> = set.into_iter().collect();
        let lat =
            DimensionLattice::from_cidrs("context.src_ip".into(), "context.src_ip", &[], &ordered);

        let id_of = |needle: &str| -> usize {
            lat.nodes
                .iter()
                .position(|n| n.expr.as_deref() == Some(needle))
                .unwrap_or_else(|| panic!("missing node {needle}"))
        };

        let n_10_8 = id_of("context.src_ip.isInRange(ip(\"10.0.0.0/8\"))");
        let n_10_1_16 = id_of("context.src_ip.isInRange(ip(\"10.1.0.0/16\"))");
        let n_10_1_2_3 = id_of("context.src_ip.isInRange(ip(\"10.1.2.3\"))");
        let n_10_2_16 = id_of("context.src_ip.isInRange(ip(\"10.2.0.0/16\"))");
        let n_192_16 = id_of("context.src_ip.isInRange(ip(\"192.168.0.0/16\"))");
        let n_v6_32 = id_of("context.src_ip.isInRange(ip(\"2001:db8:0:0:0:0:0:0/32\"))");
        let n_v6_48 = id_of("context.src_ip.isInRange(ip(\"2001:db8:1:0:0:0:0:0/48\"))");

        assert_eq!(lat.idom(0), &[n_10_8, n_192_16, n_v6_32]);
        assert_eq!(lat.idom(n_10_8), &[n_10_1_16, n_10_2_16]);
        assert_eq!(lat.idom(n_10_1_16), &[n_10_1_2_3]);
        assert!(lat.idom(n_10_1_2_3).is_empty());
        assert_eq!(lat.idom(n_v6_32), &[n_v6_48]);
        assert!(lat.refines(n_10_1_2_3, n_10_8));
        assert!(!lat.refines(n_10_8, n_10_1_2_3));
        assert!(!lat.refines(n_v6_48, n_10_8));
    }

    #[tokio::test]
    async fn polarity_and_if_bool_literal_branches_preserve_negative_child() {
        let schema = load_schema_str(
            r#"
            entity User = { blocked: Bool, active: Bool, verified: Bool };
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let policies: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { if principal.blocked then false else principal.active };
            forbid(principal, action == Action::"read", resource)
            when { principal.verified == false };
        "#
        .parse()
        .unwrap();
        validate_strict(&schema, &policies).unwrap();

        let env = schema.request_envs().next().unwrap();
        let cfg = AnalyzerConfig::default();
        let lattice = build_env_lattice(&schema, &env, &policies, &cfg);
        let child_of = |key: &str| -> String {
            let dim = lattice.dims.iter().find(|d| d.key == key).unwrap();
            assert_eq!(dim.nodes.len(), 2);
            dim.nodes[1].expr.clone().unwrap()
        };
        assert_eq!(child_of("principal.blocked"), "!(principal.blocked)");
        assert_eq!(child_of("principal.active"), "principal.active");
        assert_eq!(child_of("principal.verified"), "principal.verified");

        let mut engine = SymEngine::new(&schema, &cfg).unwrap();
        let report = summarize(&mut engine, &policies, &cfg).await.unwrap();
        assert_eq!(report.envs[0].findings.len(), 1);
        let f = &report.envs[0].findings[0];
        assert_eq!(f.predicates["principal.blocked"], "!(principal.blocked)");
        assert_eq!(f.predicates["principal.active"], "principal.active");
        assert_eq!(f.predicates["principal.verified"], "principal.verified");

        let ceiling: PolicySet = export_ceiling(&report).unwrap().parse().unwrap();
        validate_strict(&schema, &ceiling).unwrap();
        let cp = engine.compile_pset(&policies, &env).unwrap();
        let cc = engine.compile_pset(&ceiling, &env).unwrap();
        assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn single_parent_recursive_and_multihop_fallbacks_and_probe_alignment() {
        // [B1-a] Self-recursive Folder in [Folder]: Doc can legitimately be in both public and root.
        let rec_schema = load_schema_str(
            r#"
            entity Folder in [Folder];
            entity Doc in [Folder];
            entity User;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let rec_policies: PolicySet = r#"
            permit(principal, action == Action::"read", resource in Folder::"public")
            when { resource in Folder::"root" };
        "#
        .parse()
        .unwrap();
        validate_strict(&rec_schema, &rec_policies).unwrap();

        let rec_cfg = AnalyzerConfig {
            single_parent_types: vec!["Folder".into()],
            ..AnalyzerConfig::default()
        };
        let mut engine = SymEngine::new(&rec_schema, &rec_cfg).unwrap();
        let rep = summarize(&mut engine, &rec_policies, &rec_cfg)
            .await
            .unwrap();
        assert_eq!(
            rep.envs[0].findings.len(),
            1,
            "self-recursive single_parent_types must fall back to Option A without under-reporting"
        );
        let ceiling: PolicySet = export_ceiling(&rep).unwrap().parse().unwrap();
        validate_strict(&rec_schema, &ceiling).unwrap();
        let env = rec_schema.request_envs().next().unwrap();
        let cp = engine.compile_pset(&rec_policies, &env).unwrap();
        let cc = engine.compile_pset(&ceiling, &env).unwrap();
        assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
        engine.close().await.unwrap();

        // [B1-b] Multi-hop User in [Group], Group in [Org] where Group is NOT single-parent.
        let dag_schema = load_schema_str(
            r#"
            entity Org;
            entity Group in [Org];
            entity User in [Group];
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let dag_policies: PolicySet = r#"
            permit(principal in Org::"o-1", action == Action::"read", resource)
            when { principal in Org::"o-2" };
        "#
        .parse()
        .unwrap();
        validate_strict(&dag_schema, &dag_policies).unwrap();

        let dag_cfg = AnalyzerConfig {
            single_parent_types: vec!["Org".into()],
            ..AnalyzerConfig::default()
        };
        let mut engine = SymEngine::new(&dag_schema, &dag_cfg).unwrap();
        let rep = summarize(&mut engine, &dag_policies, &dag_cfg)
            .await
            .unwrap();
        assert_eq!(
            rep.envs[0].findings.len(),
            1,
            "multi-hop DAG through non-single-parent Group must fall back to Option A"
        );
        let ceiling: PolicySet = export_ceiling(&rep).unwrap().parse().unwrap();
        validate_strict(&dag_schema, &ceiling).unwrap();
        let env = dag_schema.request_envs().next().unwrap();
        let cp = engine.compile_pset(&dag_policies, &env).unwrap();
        let cc = engine.compile_pset(&ceiling, &env).unwrap();
        assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
        engine.close().await.unwrap();

        // [B1-b2] Bypass shortcut edge `User in [Group, Org]; Group in [Org];` even when BOTH
        // Group and Org are declared single-parent: User can hold Org::o-1 directly and Org::o-2
        // via Group, so it must fall back to Option A without under-reporting.
        let bypass_schema = load_schema_str(
            r#"
            entity Org;
            entity Group in [Org];
            entity User in [Group, Org];
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let bypass_policies: PolicySet = r#"
            permit(principal in Org::"o-1", action == Action::"read", resource)
            when { principal in Org::"o-2" };
        "#
        .parse()
        .unwrap();
        validate_strict(&bypass_schema, &bypass_policies).unwrap();

        let bypass_cfg = AnalyzerConfig {
            single_parent_types: vec!["Group".into(), "Org".into()],
            ..AnalyzerConfig::default()
        };
        let mut engine = SymEngine::new(&bypass_schema, &bypass_cfg).unwrap();
        let rep = summarize(&mut engine, &bypass_policies, &bypass_cfg)
            .await
            .unwrap();
        assert_eq!(
            rep.envs[0].dimensions,
            vec![
                r#"principal in Org::"o-1""#.to_string(),
                r#"principal in Org::"o-2""#.to_string(),
            ],
            "bypass-edge hierarchy must fall back to independent Option A boolean dimensions"
        );
        assert_eq!(
            rep.envs[0].findings.len(),
            1,
            "bypass-edge hierarchy must not under-report dual-Org access"
        );
        let ceiling: PolicySet = export_ceiling(&rep).unwrap().parse().unwrap();
        validate_strict(&bypass_schema, &ceiling).unwrap();
        let env = bypass_schema.request_envs().next().unwrap();
        let cp = engine.compile_pset(&bypass_policies, &env).unwrap();
        let cc = engine.compile_pset(&ceiling, &env).unwrap();
        assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
        engine.close().await.unwrap();

        // [B1-c] Safe direct single-parent User in [Org]: summarize AND probe agree dual-Org is denied.
        let flat_schema = load_schema_str(
            r#"
            entity Org;
            entity User in [Org];
            entity Doc;
            action "read" appliesTo { principal: [User], resource: [Doc] };
            "#,
            Some(false),
        )
        .unwrap();
        let flat_policies: PolicySet = r#"
            permit(principal in Org::"o-1", action == Action::"read", resource)
            when { principal in Org::"o-2" };
        "#
        .parse()
        .unwrap();
        validate_strict(&flat_schema, &flat_policies).unwrap();

        let flat_cfg = AnalyzerConfig {
            single_parent_types: vec!["Org".into()],
            ..AnalyzerConfig::default()
        };
        let mut engine = SymEngine::new(&flat_schema, &flat_cfg).unwrap();
        let rep = summarize(&mut engine, &flat_policies, &flat_cfg)
            .await
            .unwrap();
        assert!(rep.envs[0].findings.is_empty());

        let check_when_res = crate::checks::check_access_not_granted_when(
            &mut engine,
            &flat_policies,
            r#"principal in Org::"o-1" && principal in Org::"o-2""#,
            None,
            &flat_cfg,
        )
        .await
        .unwrap();
        assert!(
            check_when_res.not_granted,
            "check_access_not_granted_when must enforce the same single-parent axiom as summarize"
        );
        let single_org_mask = build_mask_from_when(r#"principal in Org::"o-1""#, None).unwrap();
        let check_pset_res = crate::checks::check_access_not_granted_pset(
            &mut engine,
            &flat_policies,
            &single_org_mask,
            "single org",
            &flat_cfg,
        )
        .await
        .unwrap();
        assert!(
            check_pset_res.not_granted,
            "check_access_not_granted_pset must enforce the same single-parent axiom as summarize"
        );
        assert_eq!(check_pset_res.checked_envs.len(), 1);

        let dual_org_mask = build_mask_from_when(
            r#"principal in Org::"o-1" && principal in Org::"o-2""#,
            None,
        )
        .unwrap();
        let unsat_pset_res = crate::checks::check_access_not_granted_pset(
            &mut engine,
            &flat_policies,
            &dual_org_mask,
            "dual org",
            &flat_cfg,
        )
        .await;
        assert!(
            matches!(unsat_pset_res, Err(Error::InvalidArgs(_))),
            "unsatisfiable --access policy set under single-parent constraints must return InvalidArgs"
        );
        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn heterogeneous_resource_if_branch_pruning_and_validator_safety_net() {
        let schema = load_schema_str(
            r#"
            entity User;
            entity Doc = { items: Set<String> };
            entity Folder = { items: String };
            action "read" appliesTo {
                principal: [User],
                resource: [Doc, Folder],
            };
            "#,
            Some(false),
        )
        .unwrap();
        let policies: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { if resource is Doc then !(resource.items.isEmpty()) else resource.items == "ok" };
        "#
        .parse()
        .unwrap();
        validate_strict(&schema, &policies).unwrap();

        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();
        let report = summarize(&mut engine, &policies, &cfg).await.unwrap();
        assert_eq!(report.envs.len(), 2);

        let doc_sum = report
            .envs
            .iter()
            .find(|e| e.env.resource == "Doc")
            .unwrap();
        let folder_sum = report
            .envs
            .iter()
            .find(|e| e.env.resource == "Folder")
            .unwrap();
        assert_eq!(doc_sum.findings.len(), 1);
        assert_eq!(folder_sum.findings.len(), 1);
        assert_eq!(
            folder_sum.findings[0].predicates["resource.items"],
            r#"resource.items == "ok""#
        );

        let ceiling: PolicySet = export_ceiling(&report).unwrap().parse().unwrap();
        validate_strict(&schema, &ceiling).unwrap();
        for env in engine.request_envs() {
            let cp = engine.compile_pset(&policies, &env).unwrap();
            let cc = engine.compile_pset(&ceiling, &env).unwrap();
            assert!(engine.check_implies_opt(&cp, &cc).await.unwrap());
        }
        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn probe_when_multi_action_heterogeneous_context_and_checked_envs() {
        let schema = load_schema_str(
            r#"
            entity User;
            entity Doc;
            action "read" appliesTo {
                principal: [User],
                resource: [Doc],
                context: { src_vpc: String },
            };
            action "delete" appliesTo {
                principal: [User],
                resource: [Doc],
                context: { reason: String },
            };
            "#,
            Some(false),
        )
        .unwrap();
        let policies: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { context.src_vpc == "vpc-a" };
            permit(principal, action == Action::"delete", resource)
            when { context.reason == "cleanup" };
        "#
        .parse()
        .unwrap();
        validate_strict(&schema, &policies).unwrap();

        let cfg = AnalyzerConfig::default();
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();

        // Without --action, `context.src_vpc` only exists on `read`; must not fail on `delete`.
        let hit = crate::checks::check_access_not_granted_when(
            &mut engine,
            &policies,
            r#"context.src_vpc == "vpc-a""#,
            None,
            &cfg,
        )
        .await
        .unwrap();
        assert!(!hit.not_granted);
        assert_eq!(hit.violations.len(), 1);
        assert_eq!(hit.violations[0].env.action, r#"Action::"read""#);
        assert_eq!(hit.checked_envs.len(), 1);
        assert_eq!(hit.checked_envs[0].action, r#"Action::"read""#);

        let miss = crate::checks::check_access_not_granted_when(
            &mut engine,
            &policies,
            r#"context.src_vpc == "vpc-z""#,
            None,
            &cfg,
        )
        .await
        .unwrap();
        assert!(miss.not_granted);
        assert!(miss.violations.is_empty());
        assert_eq!(miss.checked_envs.len(), 1);
        assert_eq!(miss.checked_envs[0].action, r#"Action::"read""#);

        // Expression invalid in ALL RequestEnvs must fail with Validation error.
        let invalid = crate::checks::check_access_not_granted_when(
            &mut engine,
            &policies,
            r#"context.nonexistent == "x""#,
            None,
            &cfg,
        )
        .await;
        assert!(matches!(invalid, Err(Error::Validation { .. })));

        engine.close().await.unwrap();
    }

    #[tokio::test]
    async fn cross_path_single_parent_alias_and_optional_guard_dedup() {
        // Cross-path single-parent alias: principal == resource.owner with optional owner.
        let schema = load_schema_str(
            r#"
            entity Org;
            entity User in [Org];
            entity Doc = { owner?: User };
            action "read" appliesTo {
                principal: [User],
                resource: [Doc],
                context: { tag?: String, flag?: Bool },
            };
            "#,
            Some(false),
        )
        .unwrap();
        let policies: PolicySet = r#"
            permit(principal in Org::"o-1", action == Action::"read", resource)
            when { resource has owner && principal == resource.owner && resource.owner in Org::"o-2" };
        "#
        .parse()
        .unwrap();
        validate_strict(&schema, &policies).unwrap();

        let cfg = AnalyzerConfig {
            single_parent_types: vec!["Org".into()],
            ..AnalyzerConfig::default()
        };
        let mut engine = SymEngine::new(&schema, &cfg).unwrap();
        let rep = summarize(&mut engine, &policies, &cfg).await.unwrap();
        assert!(
            rep.envs[0].findings.is_empty(),
            "cross-path single-parent contradiction must yield zero findings, got: {}",
            rep.envs[0]
        );

        // N1: optional attribute `context has tag && context.tag == "v1"` must not create
        // a duplicate `context has tag` dimension, while standalone `context has flag` stays.
        let opt_policies: PolicySet = r#"
            permit(principal, action == Action::"read", resource)
            when { context has tag && context.tag == "v1" };
            permit(principal, action == Action::"read", resource)
            when { context has flag };
        "#
        .parse()
        .unwrap();
        validate_strict(&schema, &opt_policies).unwrap();
        let opt_rep = summarize(&mut engine, &opt_policies, &AnalyzerConfig::default())
            .await
            .unwrap();
        assert_eq!(
            opt_rep.envs[0].dimensions,
            vec!["context has flag".to_string(), "context.tag".to_string()]
        );

        engine.close().await.unwrap();
    }
}
