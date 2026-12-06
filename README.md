# cedar-owl

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](Cargo.toml)
[![Engine: cedar-policy-symcc 0.9.1 + cvc5](https://img.shields.io/badge/Engine-cedar--policy--symcc%200.9.1%20%2B%20cvc5-2ea44f.svg)](docs/symcc_integration_notes.md)

**Static access analysis and formal verification toolkit for [Cedar](https://www.cedarpolicy.com/) policies**, achieving 1:1 parity with **AWS IAM Access Analyzer's four static analysis capabilities** (excluding runtime-log-based Policy Generation).

Powered by **Stratified Abstraction (CAV 2020)** and AWS's Lean-verified symbolic compiler [`cedar-policy-symcc`](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md) with a local [`cvc5`](https://cvc5.github.io/) SMT backend, `cedar-owl` summarizes effective permissions without pre-authored guardrails, gates policy changes in CI/CD, verifies forbidden access boundaries, and catches subtle semantic defects with `Authorizer`-verified counterexample witnesses.

| CLI Subcommand | AWS IAM Access Analyzer Parity | Purpose |
| :--- | :--- | :--- |
| `findings` | **Access Findings** | Statically discover minimal, irreducible positive access findings without pre-authored ceilings or entity stores; supports `--export-ceiling` and `--export-trace` |
| `check-no-new-access` | **`CheckNoNewAccess`** | Compare candidate policies against a baseline or exported ceiling across all `RequestEnv`s (`Equivalent` / `LessPermissive` / `MorePermissive` / `Incomparable`) with replayed counterexamples |
| `check-access-not-granted` | **`CheckAccessNotGranted`** | Prove policies never grant specified forbidden access via policy file (`--access`) or inline Cedar condition (`--when`, optional `--action`) for spot-checking SA over-approximations |
| `validate-policy` | **`ValidatePolicy`** | Combine strict Cedar schema validation with SMT semantic defect checks (`RuntimeError`, `AlwaysDenies`, `AlwaysAllows`, `ImpossibleCondition`, `ShadowedPermit`, `ForbidOverride`) |

---

## Why `cedar-owl` Beyond Official Cedar Tools?

Official Cedar crates provide strong primitives, each targeting a specific slice of policy engineering. `cedar-owl` bridges the gap between low-level symbolic primitives and an end-to-end IAM Access Analyzer workflow:

| Tool / Crate | What It Solves | Where `cedar-owl` Adds Value |
| :--- | :--- | :--- |
| `cedar validate` | Static syntax and `ValidationMode::Strict` type checking | Misses semantic bugs in well-typed policies: 64-bit `Long` runtime overflows, single-parent dead rules, shadowed/duplicate permits, and partial `forbid` overrides |
| `cedar-policy` `tpe` | Type-aware partial evaluation for a known principal over an in-memory entity store | Requires concrete principals and entity snapshots; cannot summarize permissions for arbitrary uninstantiated principals or infinite IP/string/numeric domains |
| `cedar-policy-symcc` | Lean-verified SMT compilation and single-environment `implies` / `disjoint` checks | Requires users to pre-author a ceiling policy before calling `implies`; provides no Stratified Abstraction engine, cross-env orchestration, single-parent axiom injection, or standalone visualizer |
| **`cedar-owl`** | **End-to-end static analyzer & CI/CD gate** | Implements **Stratified Abstraction** to discover access boundaries from scratch, solves **Cedar multi-group DAG lattice splitting**, enforces **verified single-parent axioms**, replays every witness (including Cedar v4 entity `tags`) through `Authorizer`, and exports interactive BFS traces for `visualizer/index.html` |

### Key Algorithmic Solutions

1. **Stratified Abstraction without Pre-Authored Ceilings**: Computes a positive access summary satisfying **Coverage** (sound: every allowed request is covered), **Irreducibility**, and **Minimality** (CAV 2020 Theorem 1). Individual findings may safely over-approximate denied sub-slices; `check-access-not-granted --when` settles any sub-slice with exact SMT precision.
2. **Cedar Multi-Group DAG Lattice Splitting**: Cedar allows entities to inherit from multiple parent groups simultaneously (a DAG, violating SA's tree-ordered lattice assumption). `PredicateLatticeBuilder` splits multi-membership groups into independent **polarity-aware single-child boolean dimensions**, preserving BFS early stopping and avoiding the `2^N` leaf explosion of full two-child partitions (see [docs/boolean_lattice_options_explained.md](docs/boolean_lattice_options_explained.md)).
3. **Verified Single-Parent Mutual Exclusion**: When an entity type truly represents a single-parent isolation boundary (such as a multi-tenant `Tenant`), declaring it in `single_parent_types` causes `cedar-owl` to verify strict acyclicity and directness against the schema, inject mutual-exclusion axioms into SMT across all four subcommands, and model sibling parents cleanly in one lattice dimension.

---

## Architecture

`cedar-owl` separates algorithm orchestration from authorization semantics and SMT encoding, reusing AWS's formally verified components directly:

```mermaid
flowchart TB
    subgraph L1["Layer 1: Product Capabilities (CLI Subcommands & Visualizer)"]
        F["findings (Access Findings / --export-ceiling / --export-trace)"]
        N["check-no-new-access (CheckNoNewAccess)"]
        G["check-access-not-granted (CheckAccessNotGranted)"]
        V["validate-policy (ValidatePolicy)"]
        VIS["visualizer/index.html (Zero-Build Interactive SA Trace Explorer)"]
    end

    subgraph L2["Layer 2: Algorithm & Multi-Env Orchestration (cedar-owl)"]
        SA["src/sa.rs: PredicateLatticeBuilder + AccessSummary BFS Engine"]
        CK["src/checks.rs: Cross-Env Implication & Disjointness Guardrails"]
        VA["src/validate.rs: Strict Validation + 6 SMT Semantic Checks"]
    end

    subgraph L3["Layer 3: Officially Verified Authorization & SymCC Primitives"]
        CP["cedar-policy = 4.15.0 (Parser, Strict Validator, Authorizer Replay)"]
        CPC["cedar-policy-core = 4.15.0 (Core AST Extraction)"]
        SYM["cedar-policy-symcc = 0.9.1 (Wrapped in src/solver.rs)"]
    end

    subgraph L4["Layer 4: SMT Solver Backend"]
        CVC["Local cvc5 (>= 1.0.5, tested 1.4.2) with --tlimit-per"]
    end

    F --> SA
    F -. "--export-trace JSON" .-> VIS
    N --> CK
    G --> CK
    V --> VA
    SA --> SYM
    CK --> SYM
    VA --> SYM
    SA --> CP
    CK --> CP
    VA --> CP
    SYM --> CP
    SYM --> CPC
    SYM --> CVC
```

| Layer | Component | Origin | Responsibility |
| :--- | :--- | :--- | :--- |
| 1 | `findings` / `check-no-new-access` / `check-access-not-granted` / `validate-policy` | `cedar-owl` CLI | Four IAM-aligned static analysis commands with CI exit codes (`0` / `1` / `2`) and `text` / `json` output |
| 1 | `visualizer/index.html` | `cedar-owl` UI | Standalone single-file HTML explorer for `--export-trace` JSON (predicate lattices, BFS pruning timeline, findings coverage) |
| 2 | `src/sa.rs` | `cedar-owl` | Normalizes arbitrary Cedar v4 schemas (scalars, Cedar v4 `getTag`, IPv4/IPv6 CIDRs, duration/decimal/record expressions, multi-group DAGs) into predicate lattices and runs `AccessSummary` BFS per `RequestEnv` |
| 2 | `src/checks.rs` | `cedar-owl` | Orchestrates bidirectional `check_implies` classification (`check-no-new-access`) and `--access` / `--when` disjointness checks (`check-access-not-granted`) across all applicable `RequestEnv`s |
| 2 | `src/validate.rs` | `cedar-owl` | Short-circuits strict schema errors without starting `cvc5`, then runs 6 SMT semantic checks with `@id` annotations and non-fatal warnings |
| 3 | `cedar-policy = 4.15.0` & `cedar-policy-core = 4.15.0` | AWS Official | Policy/schema parsing, `ValidationMode::Strict`, AST inspection, and mandatory `Authorizer::is_authorized` counterexample replay (including entity `tags`) |
| 3 | `cedar-policy-symcc = 0.9.1` | AWS Official | Lean-verified Cedar-to-SMT-LIB compiler (`CompiledSchema`, `CompiledPolicySet`, `*_opt` verification APIs), managed in `src/solver.rs` |
| 4 | `cvc5` | cvc5 Official | Local SMT solver run as a persistent subprocess with `--tlimit-per` per-query timeouts and `kill_on_drop(true)` |

> **Version pinning note:** `cedar-policy-symcc 0.9.1` pins `cedar-policy` and `cedar-policy-core` to `=4.15.0`. Upgrade all three crates together.

---

## Installation & `cvc5` Setup

### Prerequisites

1. **Rust >= 1.85** (`edition = "2024"`).
2. **Local `cvc5` binary (`>= 1.0.5`, tested with `1.4.2`)**.
   Homebrew does not provide a `cvc5` formula. Download a static release binary from [cvc5 GitHub Releases](https://github.com/cvc5/cvc5/releases) (`cvc5-macOS-arm64-static.zip` or `cvc5-Linux-x86_64-static.zip`) and place `cvc5` on your `PATH`:

   ```bash
   mkdir -p "$HOME/.local/bin"
   install -m 0755 cvc5-dist/*/bin/cvc5 "$HOME/.local/bin/cvc5"
   export PATH="$HOME/.local/bin:$PATH"
   cvc5 --version
   ```

   `cedar-owl` locates `cvc5` in strict priority order:
   `config.cvc5_path` -> non-empty `CVC5` environment variable -> `PATH` lookup -> fallback `/opt/homebrew/bin/cvc5`.

### Build & Test

```bash
cargo build --release
cargo test --all-targets
```

---

## Quick Start

Run the classic CAV 2020 Fig. 1 closed loop in seconds:

```bash
# 1. Discover minimal access findings, export a Cedar ceiling guardrail, and record an SA trace
cedar-owl findings \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --export-ceiling ceiling.cedar \
  --export-trace trace.json

# 2. Spot-check an over-approximated sub-slice ({vpc-b, o-2}) -> EXIT=0 (PASS: genuinely denied)
cedar-owl check-access-not-granted \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --when 'context.src_vpc == "vpc-b" && principal.org_id == "o-2"'

# 3. Verify no new access relative to the exported ceiling -> EXIT=0 (PASS)
cedar-owl check-no-new-access \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --existing ceiling.cedar \
  --new tests/fixtures/cav2020_fig1/policies.cedar
```

Or run the entire suite of three production-scale enterprise showcases right away:

```bash
bash examples/run_all.sh
```

---

## CLI Reference

### Global Options & Exit Codes

All subcommands accept the following global options:

| Option | Description |
| :--- | :--- |
| `--schema <FILE>` | Path to the Cedar schema file (`.cedarschema` or `.json`) `[required]` |
| `--config <FILE>` | Path to an optional JSON analyzer config file (see [Configuration](#configuration---config)) |
| `--format <text\|json>` | Output format (`text` by default; `json` emits machine-readable structured reports) |

**Unified CI/CD Exit Codes:**
- `0`: Passed (no new access / forbidden access not granted / policy clean / findings completed)
- `1`: Risk detected (new access granted / forbidden access reachable / validation or semantic defect found)
- `2`: Invalid arguments, I/O error, Cedar syntax error, unlinked template (`?principal` / `?resource`), config error, or solver failure

### 1. `findings` — Static Access Range Discovery

Runs Stratified Abstraction per `RequestEnv` and emits minimal, irreducible positive access findings.

- `--policy <FILE>`: Target Cedar policy set (`.cedar`).
- `--export-ceiling <FILE>`: Materialize the findings into a standard Cedar guardrail policy set for downstream `check-no-new-access --existing` checks.
- `--export-trace <FILE>`: Export the full `SaTraceReport` JSON (predicate lattices, single-parent axioms, state-space size, step-by-step BFS `Reduce(sigma)` queries, and final findings) for auditing and `visualizer/index.html`.

```bash
cedar-owl findings \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --export-ceiling ceiling.cedar \
  --export-trace trace.json \
  --format json
```

### 2. `check-no-new-access` — Policy Diff & Ceiling Guardrail

Compares `--new <FILE>` against `--existing <FILE>` (either a prior policy revision or a ceiling exported by `findings --export-ceiling`) across every `RequestEnv`. Classifies the relationship as `Equivalent`, `LessPermissive`, `MorePermissive`, or `Incomparable`. Exits `1` whenever `--new` permits at least one request denied by `--existing`, printing an `Authorizer`-replayed counterexample witness (including Cedar v4 entity `tags`).

```bash
cedar-owl check-no-new-access \
  --schema tests/fixtures/zelkova_s3_exam/schema.cedarschema \
  --existing tests/fixtures/zelkova_s3_exam/policy_x.cedar \
  --new tests/fixtures/zelkova_s3_exam/policy_y.cedar
```

### 3. `check-access-not-granted` — Forbidden Access & Finding Spot-Checks

Proves that `--policy <FILE>` is strictly disjoint from a target access specification. Supports two mutually exclusive modes:

- **Policy file mode (`--access <FILE>`)**: Verify that no request permitted by the forbidden-access policy set is permitted by `--policy`.
- **Inline expression mode (`--when <EXPR>`, optional `--action <ACTION_UID>`)**: Spot-check any Cedar boolean predicate (ideal for verifying denied sub-slices inside an over-approximated SA Finding). Automatically filters heterogeneous `RequestEnv`s where the expression does not type-check.

```bash
# Policy file mode (--access)
cedar-owl check-access-not-granted \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
  --access examples/01_ai_agent_mcp_gateway/forbidden_guardrails.cedar

# Inline condition mode (--when with optional --action)
cedar-owl check-access-not-granted \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --when 'context.src_vpc == "vpc-b" && principal.org_id == "o-2"'
```

Exits `0` if forbidden access is never granted; exits `1` with a verified counterexample witness if reachable.

### 4. `validate-policy` — Schema, Runtime & Semantic Defect Validation

Runs `ValidationMode::Strict` first (short-circuiting to a structured `ValidationError` report at exit code `1` without spawning `cvc5`), then runs six SMT semantic checks. Reports include each policy's `@id("...")` annotation when present, non-fatal validation warnings, and concrete `Authorizer`-replayed witnesses.

```bash
cedar-owl validate-policy \
  --schema tests/fixtures/lint_defects/schema.cedarschema \
  --policy tests/fixtures/lint_defects/forbid_override.cedar
```

| Category | Description |
| :--- | :--- |
| `ValidationError` | Syntactically valid Cedar policy that fails `ValidationMode::Strict` (type mismatch, unknown entity/action, misspelled attribute, unguarded optional attribute) |
| `RuntimeError` | Well-typed policy that can trigger evaluation errors at runtime (e.g., 64-bit `Long` arithmetic/negation overflow or `datetime`/`duration` overflow) |
| `AlwaysDenies` | Entire policy set denies all requests across every environment |
| `AlwaysAllows` | Policy set grants unrestricted access across an entire environment |
| `ImpossibleCondition` | Individual policy condition is unsatisfiable (dead code, including contradictions under `single_parent_types`) |
| `ShadowedPermit` | Permit with zero net effect (blocked by forbids or subsumed by broader/duplicate permits; for exact duplicates, the earliest representative is kept and only copies are flagged) |
| `ForbidOverride` | Permit whose granted requests are partially overridden by a `forbid` rule, illustrated with a concrete denied witness |

Cedar syntax errors and unlinked templates (`?principal` / `?resource`) fail immediately with exit code `2`.

---

## Interactive Visualizer (`visualizer/index.html`)

`cedar-owl` ships a zero-build, zero-backend interactive browser visualizer at [`visualizer/index.html`](visualizer/index.html).

1. Generate a trace file from any policy set:
   ```bash
   cedar-owl findings \
     --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
     --config examples/01_ai_agent_mcp_gateway/config.json \
     --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
     --export-trace gateway_trace.json
   ```
2. Open [`visualizer/index.html`](visualizer/index.html) directly in your browser (double-click or `open visualizer/index.html`).
3. Browse the built-in demos or load `gateway_trace.json` to inspect each `RequestEnv`'s predicate lattices (`scalar`, `cidr`, `single_parent`, `boolean`), single-parent axioms, step-by-step BFS `Reduce(sigma)` pruning decisions, and final minimal Findings.

---

## Enterprise Showcases (`examples/`)

Three runnable enterprise Cedar v4 scenarios demonstrate `cedar-owl` on realistic security architectures (full guide in [examples/README.md](examples/README.md)):

| Showcase | Scenario Highlights | Demonstrated Workflow |
| :--- | :--- | :--- |
| [`examples/01_ai_agent_mcp_gateway/`](examples/01_ai_agent_mcp_gateway/) | Multi-tenant AI Agent & MCP tool gateway across two namespaces (`AgentPlatform::Identity` / `AgentPlatform::Prod`); single-parent `Tenant` + multi-role DAG; Cedar v4 `tags` (`sensitivity`, `region`); 3-tier IPv4 & IPv6 CIDRs; `duration` (`toMinutes() <= 30`), `decimal` risk score, optional `approval_ticket`; 12 interwoven policies | `findings` (`--export-ceiling`, `--export-trace`), `check-no-new-access` (equivalent refactor `EXIT=0` vs leaky PR with `tags` witness `EXIT=1`), `check-access-not-granted --access` guardrails |
| [`examples/02_cloud_datalake_gitops/`](examples/02_cloud_datalake_gitops/) | Financial cloud Lakehouse (`FinLake::Core`); 3-level IPv4/IPv6 CIDR tree (`10.0.0.0/8` -> `10.32.0.0/12` -> `10.32.99.0/24`); S3 wildcard paths (`like "s3://fin-prod-*/pii/*"`); cross-border `jurisdiction` tags; overlapping non-single-parent groups | Full 4-step GitOps loop: `findings --export-ceiling` -> `--when` spot-checking over-approximated quarantine & multi-group subsets -> `check-no-new-access` gating compliant (`EXIT=0`) vs cross-border leak PR (`EXIT=1`) |
| [`examples/03_policy_defect_clinic/`](examples/03_policy_defect_clinic/) | Cloud billing schema where `defects_showcase.cedar` passes `cedar validate` 100% cleanly yet embeds all four subtle semantic defects with `@id` annotations | `validate-policy` detects `RuntimeError` (64-bit `Long` overflow), `ImpossibleCondition` (single-parent `Tenant` contradiction), `ShadowedPermit` (duplicate representative preserved + subsumed rule), and `ForbidOverride` (`EXIT=1`), then verifies `clean_remediated.cedar` (`EXIT=0`) |

Run all 14 end-to-end showcase checks in one command:

```bash
bash examples/run_all.sh
# Optional: persist exported ceilings and trace JSONs for visualizer/index.html
CEDAR_OWL_OUT_DIR=./showcase-out bash examples/run_all.sh
```

---

## Configuration (`--config`)

Pass an optional JSON configuration file with `--config config.json`. Strict field checking (`deny_unknown_fields`) is enabled: unknown keys or invalid values (such as `solver_timeout_ms: 0` or an unqualified/unknown `single_parent_types` entry) exit with code `2`.

```json
{
  "single_parent_types": ["AgentPlatform::Identity::Tenant"],
  "max_dims": 8,
  "max_queries": 512,
  "solver_timeout_ms": 60000
}
```

| Field | Default | Description |
| :--- | :--- | :--- |
| `focus_dims` | All dimensions | Optional dimension allowlist; dimensions outside the list stay fixed at `TOP` |
| `single_parent_types` | `[]` | Fully qualified **parent container entity type names** where each child belongs to at most one parent (e.g., `["AgentPlatform::Identity::Tenant"]`). Verified against the schema and injected into SMT uniformly across all four subcommands |
| `max_dims` | `8` | Maximum dimensions expanded per `RequestEnv` before applying dimension-explosion protection |
| `max_queries` | `512` | Per-environment SMT query budget during `AccessSummary`; unexpanded nodes degrade safely into coarse approximate Findings, preserving Coverage |
| `solver_timeout_ms` | `60000` | Per-query timeout in milliseconds, mapped to `cvc5 --tlimit-per` (must be `>= 1`) |
| `cvc5_path` | Auto-discovered | Explicit path to the `cvc5` executable (highest priority in discovery order) |

---

## Documentation & Community

- [docs/product_decisions.md](docs/product_decisions.md) — Product scope, CLI convergence, community comparison, and ADR log
- [docs/architecture_and_research.md](docs/architecture_and_research.md) — Stratified Abstraction theory, ecosystem research, and core architecture
- [docs/boolean_lattice_options_explained.md](docs/boolean_lattice_options_explained.md) — Multi-group DAG polarity-aware lattice design vs `2^N` blowup
- [docs/symcc_integration_notes.md](docs/symcc_integration_notes.md) — `cedar-policy-symcc` API integration and `cvc5 --tlimit-per` timeout behavior
- [examples/README.md](examples/README.md) — Walkthrough of the three enterprise showcases and `examples/run_all.sh`
- [tests/fixtures/README.md](tests/fixtures/README.md) — Benchmark fixture suite (CAV 2020 Fig. 1, Zelkova, DAG, CIDR, Lint defects)
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)
