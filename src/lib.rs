//! Static access analysis and formal verification toolkit for Cedar v4 policies.
//!
//! `cedar-owl` combines Stratified Abstraction (CAV 2020) with `cedar-policy-symcc` and `cvc5`
//! to provide four IAM Access Analyzer-style capabilities:
//!
//! - [`sa`]: Stratified Abstraction findings generation, ceiling policy export, and execution trace export.
//! - [`checks`]: `CheckNoNewAccess` policy-diff verification and `CheckAccessNotGranted` reachability checks.
//! - [`validate`]: Strict schema validation plus SMT-backed semantic defect detection (`RuntimeError`,
//!   `AlwaysDenies`, `AlwaysAllows`, `ImpossibleCondition`, `ShadowedPermit`, `ForbidOverride`).
//! - [`solver`]: Reusable `cvc5` verification session (`SymEngine`) and Authorizer-verified counterexample extraction.
//!
//! # Quick Example
//!
//! ```rust
//! use cedar_owl::{
//!     AnalyzerConfig, load_schema_str, parse_static_policy_set,
//!     validate_config_against_schema, validate_strict,
//! };
//!
//! let schema = load_schema_str(
//!     r#"
//!     entity Org;
//!     entity User in [Org];
//!     entity Doc;
//!     action "read" appliesTo { principal: [User], resource: [Doc] };
//!     "#,
//!     Some(false),
//! )?;
//! let policies = parse_static_policy_set(
//!     r#"permit(principal in Org::"o-1", action == Action::"read", resource);"#,
//! )?;
//!
//! let warnings = validate_strict(&schema, &policies)?;
//! assert!(warnings.is_empty());
//!
//! let config = AnalyzerConfig {
//!     single_parent_types: vec!["Org".into()],
//!     ..AnalyzerConfig::default()
//! };
//! validate_config_against_schema(&config, &schema)?;
//! # Ok::<(), cedar_owl::Error>(())
//! ```

pub mod checks;
pub mod cli;
pub mod model;
pub mod sa;
pub mod solver;
pub mod validate;

pub use model::{
    AccessNotGrantedReport, AnalyzerConfig, BfsStepTrace, DecisionKind, DimensionTrace,
    EnvNoNewAccess, EnvSummary, EnvTrace, Error, Finding, GrantedAccessViolation, LatticeNodeTrace,
    NoNewAccessReport, PolicyRelationship, RequestEnvSummary, Result, SaTraceReport, SummaryReport,
    ValidateFinding, ValidateFindingKind, ValidateReport, Witness, WitnessDecision, WitnessEntity,
    load_config, load_policy_set, load_schema, load_schema_str, parse_static_policy_set,
    validate_config_against_schema, validate_strict,
};
pub use solver::{
    SymEngine, extract_witness_with_decisions, resolve_cvc5_path, resolve_cvc5_path_with,
    verify_and_extract_witness, verify_and_extract_witness_labeled,
};
