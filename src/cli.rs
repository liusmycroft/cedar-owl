use std::fmt::Display;
use std::fs;
use std::path::PathBuf;

use cedar_policy::{Effect, EntityUid, PolicySet, RequestEnv};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::checks;
use crate::model::{
    Error, Result, load_config, load_policy_set, load_schema, validate_config_against_schema,
    validate_strict,
};
use crate::sa;
use crate::solver::SymEngine;
use crate::validate;

/// Exit code: passed / no new access / access not granted / policy clean.
pub const EXIT_OK: i32 = 0;
/// Exit code: new access detected / forbidden access granted / validation finding.
pub const EXIT_FINDING: i32 = 1;
/// Exit code: CLI argument, I/O, schema/validation, or solver error.
pub const EXIT_ERROR: i32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "cedar-owl",
    version,
    about = "Static Cedar policy access analyzer powered by Stratified Abstraction and CVC5"
)]
pub struct Cli {
    /// Path to the Cedar schema file (.cedarschema or .json).
    #[arg(
        long,
        global = true,
        help = "Path to the Cedar schema file (.cedarschema or .json) [required]"
    )]
    pub schema: Option<PathBuf>,

    /// Path to an optional JSON analyzer config file.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate access findings using Stratified Abstraction (Access Findings).
    Findings(FindingsArgs),
    /// Check that a new policy grants no access beyond an existing baseline/ceiling (CheckNoNewAccess).
    CheckNoNewAccess(CheckNoNewAccessArgs),
    /// Check that specified forbidden access is not granted by a policy (CheckAccessNotGranted).
    CheckAccessNotGranted(CheckAccessNotGrantedArgs),
    /// Validate a policy set for schema, runtime, and semantic defects (ValidatePolicy).
    ValidatePolicy(ValidatePolicyArgs),
}

#[derive(Debug, Args)]
pub struct FindingsArgs {
    /// Target policy set (.cedar).
    #[arg(long)]
    pub policy: PathBuf,

    /// Optional path to write an exported Cedar ceiling policy.
    #[arg(long)]
    pub export_ceiling: Option<PathBuf>,

    /// Optional path to write the Stratified Abstraction execution trace JSON.
    #[arg(long)]
    pub export_trace: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct CheckNoNewAccessArgs {
    /// Baseline policy set (existing policy or ceiling guardrail, .cedar).
    #[arg(long)]
    pub existing: PathBuf,

    /// Candidate new policy set (.cedar).
    #[arg(long)]
    pub new: PathBuf,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct AccessTarget {
    /// Forbidden access policy set (.cedar) representing access that must not be granted.
    #[arg(long)]
    pub access: Option<PathBuf>,

    /// Inline Cedar `when { ... }` boolean expression representing access that must not be granted.
    #[arg(long)]
    pub when: Option<String>,
}

#[derive(Debug, Args)]
pub struct CheckAccessNotGrantedArgs {
    /// Target policy set (.cedar).
    #[arg(long)]
    pub policy: PathBuf,

    #[command(flatten)]
    pub target: AccessTarget,

    /// Optional action constraint when using `--when` (e.g. `Action::"read"`).
    #[arg(long, conflicts_with = "access")]
    pub action: Option<String>,
}

#[derive(Debug, Args)]
pub struct ValidatePolicyArgs {
    /// Policy set to validate (.cedar).
    #[arg(long)]
    pub policy: PathBuf,
}

enum PreparedCommand {
    Findings {
        policies: PolicySet,
        export_ceiling: Option<PathBuf>,
        export_trace: Option<PathBuf>,
    },
    CheckNoNewAccess {
        existing: PolicySet,
        new: PolicySet,
    },
    CheckAccessNotGrantedPset {
        policies: PolicySet,
        access: PolicySet,
        label: String,
    },
    CheckAccessNotGrantedWhen {
        policies: PolicySet,
        when_expr: String,
        valid_envs: Vec<(RequestEnv, PolicySet)>,
    },
    ValidatePolicy {
        policies: PolicySet,
        warnings: Vec<String>,
    },
}

fn format_report<T: Serialize + Display>(report: &T, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(report.to_string()),
        OutputFormat::Json => {
            serde_json::to_string_pretty(report).map_err(|e| Error::Serialization(e.to_string()))
        }
    }
}

/// Synthesize a single-policy `permit` mask from a `--when` expression and optional action UID.
/// Rejects injected multi-policy text, templates, or non-`permit` policies.
pub fn build_mask_from_when(expr: &str, action: Option<&str>) -> Result<PolicySet> {
    let action_clause = match action {
        Some(raw) => {
            let uid: EntityUid = raw.parse().map_err(|e| {
                Error::InvalidArgs(format!("invalid --action entity UID `{raw}`: {e}"))
            })?;
            format!("action == {uid}")
        }
        None => "action".to_string(),
    };
    let src = format!("permit(principal, {action_clause}, resource) when {{\n{expr}\n}};");
    let pset = src
        .parse::<PolicySet>()
        .map_err(|e| Error::PolicyParse(format!("invalid --when expression: {e}")))?;

    if pset.templates().next().is_some() {
        return Err(Error::InvalidArgs(
            "--when expression must not define policy templates".into(),
        ));
    }
    let policies: Vec<_> = pset.policies().collect();
    if policies.len() != 1 || policies[0].effect() != Effect::Permit {
        return Err(Error::InvalidArgs(
            "--when expression must produce exactly one permit policy".into(),
        ));
    }
    Ok(pset)
}

/// Execute a parsed CLI invocation, returning `(exit_code, formatted_stdout)`.
pub async fn execute(cli: Cli) -> Result<(i32, String)> {
    let schema_path = cli
        .schema
        .as_deref()
        .ok_or_else(|| Error::InvalidArgs("missing required option `--schema <PATH>`".into()))?;
    let schema = load_schema(schema_path)?;
    if schema.request_envs().next().is_none() {
        return Err(Error::InvalidArgs(
            "schema defines no applicable request environments (actions)".into(),
        ));
    }
    let config = load_config(cli.config.as_deref())?;
    validate_config_against_schema(&config, &schema)?;

    // Validate CLI arguments, parse all inputs, and run strict schema validation before
    // spawning the `cvc5` solver subprocess.
    let prepared = match cli.command {
        Command::Findings(args) => {
            let policies = load_policy_set(&args.policy)?;
            validate_strict(&schema, &policies)?;
            PreparedCommand::Findings {
                policies,
                export_ceiling: args.export_ceiling,
                export_trace: args.export_trace,
            }
        }
        Command::CheckNoNewAccess(args) => {
            let existing = load_policy_set(&args.existing)?;
            let new = load_policy_set(&args.new)?;
            validate_strict(&schema, &existing)?;
            validate_strict(&schema, &new)?;
            PreparedCommand::CheckNoNewAccess { existing, new }
        }
        Command::CheckAccessNotGranted(args) => {
            let policies = load_policy_set(&args.policy)?;
            validate_strict(&schema, &policies)?;
            match (&args.target.access, &args.target.when) {
                (Some(path), None) => {
                    let access = load_policy_set(path)?;
                    if !access.policies().any(|p| p.effect() == Effect::Permit) {
                        return Err(Error::InvalidArgs(
                            "--access policy set must contain at least one permit rule specifying target access"
                                .into(),
                        ));
                    }
                    validate_strict(&schema, &access)?;
                    PreparedCommand::CheckAccessNotGrantedPset {
                        policies,
                        access,
                        label: path.display().to_string(),
                    }
                }
                (None, Some(expr)) => {
                    let action = args
                        .action
                        .as_deref()
                        .map(|raw| {
                            raw.parse::<EntityUid>().map_err(|e| {
                                Error::InvalidArgs(format!(
                                    "invalid --action entity UID `{raw}`: {e}"
                                ))
                            })
                        })
                        .transpose()?;
                    let valid_envs = sa::validate_when_envs(&schema, expr, action.as_ref())?;
                    PreparedCommand::CheckAccessNotGrantedWhen {
                        policies,
                        when_expr: expr.clone(),
                        valid_envs,
                    }
                }
                _ => {
                    return Err(Error::InvalidArgs(
                        "check-access-not-granted requires either `--access <PATH>` or `--when <EXPR>`"
                            .into(),
                    ));
                }
            }
        }
        Command::ValidatePolicy(args) => {
            let policies = load_policy_set(&args.policy)?;
            // Short-circuit strict validation errors without starting `cvc5`.
            match validate::check_strict_validation_with_warnings(&schema, &policies) {
                Ok(warnings) => PreparedCommand::ValidatePolicy { policies, warnings },
                Err(report) => return Ok((EXIT_FINDING, format_report(&report, cli.format)?)),
            }
        }
    };

    let mut engine = SymEngine::new(&schema, &config)?;
    let outcome = async {
        match prepared {
            PreparedCommand::Findings {
                policies,
                export_ceiling,
                export_trace,
            } => {
                let mut report = if let Some(trace_path) = &export_trace {
                    let (report, trace) =
                        sa::summarize_with_trace(&mut engine, &policies, &config).await?;
                    let trace_json = serde_json::to_string_pretty(&trace)
                        .map_err(|e| Error::Serialization(e.to_string()))?;
                    fs::write(trace_path, trace_json).map_err(|source| Error::Io {
                        path: trace_path.clone(),
                        source,
                    })?;
                    report
                } else {
                    sa::summarize(&mut engine, &policies, &config).await?
                };
                if let Some(out_path) = &export_ceiling {
                    let ceiling_text = sa::export_ceiling(&report)?;
                    fs::write(out_path, &ceiling_text).map_err(|source| Error::Io {
                        path: out_path.clone(),
                        source,
                    })?;
                    report.exported_ceiling = Some(ceiling_text);
                }
                Ok((EXIT_OK, format_report(&report, cli.format)?))
            }
            PreparedCommand::CheckNoNewAccess { existing, new } => {
                let report =
                    checks::check_no_new_access(&mut engine, &existing, &new, &config).await?;
                let code = if report.has_new_access {
                    EXIT_FINDING
                } else {
                    EXIT_OK
                };
                Ok((code, format_report(&report, cli.format)?))
            }
            PreparedCommand::CheckAccessNotGrantedPset {
                policies,
                access,
                label,
            } => {
                let report = checks::check_access_not_granted_pset(
                    &mut engine,
                    &policies,
                    &access,
                    &label,
                    &config,
                )
                .await?;
                let code = if report.not_granted {
                    EXIT_OK
                } else {
                    EXIT_FINDING
                };
                Ok((code, format_report(&report, cli.format)?))
            }
            PreparedCommand::CheckAccessNotGrantedWhen {
                policies,
                when_expr,
                valid_envs,
            } => {
                let report = checks::check_access_not_granted_when_prepared(
                    &mut engine,
                    &policies,
                    &when_expr,
                    &valid_envs,
                    &config,
                )
                .await?;
                let code = if report.not_granted {
                    EXIT_OK
                } else {
                    EXIT_FINDING
                };
                Ok((code, format_report(&report, cli.format)?))
            }
            PreparedCommand::ValidatePolicy { policies, warnings } => {
                let report = validate::validate_policy_prevalidated(
                    &mut engine,
                    &policies,
                    &config,
                    warnings,
                )
                .await?;
                let code = if report.clean { EXIT_OK } else { EXIT_FINDING };
                Ok((code, format_report(&report, cli.format)?))
            }
        }
    }
    .await;

    let _ = engine.close().await;
    outcome
}
