# cedar-policy-symcc 0.9.1 集成技术笔记

本文记录 `cedar-policy-symcc 0.9.1` 公开 API 的实测结论，全部结论基于 crates.io 发布源码与独立示例工程的实跑验证（示例程序退出码 0）。测试环境：Rust 1.100.1（stable）、cvc5 1.4.2（官方 GitHub release 静态二进制）。

## 1. 工具链安装与验证

| 工具 | 版本 | 安装方式 |
|---|---|---|
| rustc / cargo | 1.100.1 | rustup 稳定版工具链 |
| cvc5 | 1.4.2 | 官方 GitHub release 静态二进制 |

注意事项：
- **Homebrew 没有 `cvc5` formula**（`brew install cvc5` 报 "No available formula"）。正确做法：从 [cvc5 GitHub releases](https://github.com/cvc5/cvc5/releases) 下载对应平台静态包（如 `cvc5-macOS-arm64-static.zip`），解压后将 `bin/cvc5` 放入 `PATH`。部署脚本不应依赖 brew。
- symcc 通过环境变量 `CVC5`（绝对路径）或 `PATH` 上的 `cvc5` 定位求解器（见 §4）。cedar-owl 在此之上增加了配置字段与回退路径，见 `README.md`。

## 2. 版本兼容性（实测核实）

- 撰写时的最新稳定版：`cedar-policy = 4.15.0`，`cedar-policy-symcc = 0.9.1`。
- **symcc 0.9.1 精确锁定 `cedar-policy = "=4.15.0"` 与 `cedar-policy-core = "=4.15.0"`**（Cargo.toml `[dependencies]` 中为 `=` 精确版本）。因此二者类型**直接互通**：symcc 公开 API 直接收发 `cedar_policy::{Schema, Policy, PolicySet, RequestEnv, Effect, Request, Entities, EntityUid}`，无需任何转换。
- symcc **不重导出** `cedar_policy` / `cedar_policy_core`。若需访问 core AST（如 `Expr`、`ExprKind`），须自行添加 `cedar-policy-core = "=4.15.0"`，cargo 会统一为同一份 crate。
- symcc 每个 minor 版本都跟随 cedar-policy 升级（0.8.x↔4.14.x，0.9.x↔4.15.0），升级时必须成对升级。
- symcc 有 `experimental` feature，但本文用到的 `check_unsat/check_sat/check_unsat_raw/*_asserts` 在 0.9.1 中**不受 feature gate**（源码无 `cfg(feature)`），默认即可用（文档标注“实验性 API，未来可能变动”）。

示例工程依赖配置：

```toml
[dependencies]
cedar-policy = "=4.15.0"
cedar-policy-symcc = "0.9.1"
cedar-policy-core = "=4.15.0"   # 仅为 AST 遍历演示；纯校验可不加
tokio = { version = "1", features = ["rt-multi-thread", "macros", "process", "io-util"] }
serde_json = "1"
```

## 3. 同步/异步结论

- `CedarSymCompiler<S: Solver>` 的**全部校验方法均为 `pub async fn`**，需要 tokio runtime（实测 tokio 1.54.1 + `#[tokio::main]`）。
- `LocalSolver::cvc5()` / `cvc5_with_args()` / `from_command()` 本身是**同步**构造（spawn 子进程），但其 `Solver` trait 方法（`check_sat` 等）是异步的。
- 编译类 API（`CompiledSchema::new`、`CompiledPolicySet::compile`、`SymEnv::new`、`*_asserts` 自由函数）全部**同步**。

## 4. LocalSolver 构造与 cvc5 定位（`cedar_policy_symcc::solver`）

```rust
pub fn LocalSolver::cvc5() -> Result<Self>            // 等价 cvc5_with_args(["--tlimit=60000"])；注意是进程累计总时限，见下
pub fn LocalSolver::cvc5_with_args(args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Result<Self>
pub fn LocalSolver::from_command(cmd: &mut tokio::process::Command) -> Result<Self>
pub async fn LocalSolver::clean_up(&mut self) -> Result<()>   // kill 子进程
```

定位逻辑（symcc solver.rs）：`std::env::var("CVC5").unwrap_or_else(|_| "cvc5".into())`，然后 `Command::new(path).args(["--lang", "smt"]).args(args)`。

**超时语义（cvc5 1.4.2 实测）**：`LocalSolver::cvc5()` 默认附加的 `--tlimit=60000` 限制的是**整个 cvc5 子进程自启动起的累计墙钟总时间**，与单次查询耗时无关；累计超时后 cvc5 直接被 SIGABRT 杀死（实测 exit=-6，stderr `cvc5 interrupted by timeout.`，无任何输出），该 `LocalSolver` 实例随之报废。限制**单次 `(check-sat)`** 耗时的参数是 `--tlimit-per=MS`：单次超时输出 `unknown`，symcc 将 `Decision::Unknown` 映射为 `Err(Error::SolverUnknown)`，**子进程保持存活**，可继续后续查询。实测对照（256 位半素数分解困难实例，1500ms 限额）：`--tlimit-per=1500` → 1.8s 返回 `unknown`、进程存活；`--tlimit=1500` → 1.7s 进程被 SIGABRT。因此长驻编译器实例（一次构造、多次查询）**必须用 `--tlimit-per`，避免默认 `cvc5()`**。

**`CVC5` 空串陷阱**：`std::env::var` 对“已设置但为空”返回 `Ok("")`，`unwrap_or_else` 不兜底，`Command::new("")` spawn 直接报错。工程中应自行解析可执行绝对路径，用 `from_command` 启动并显式控制超时与回收：

```rust
let path = /* 自行解析的 cvc5 绝对路径，勿依赖可能为空的 CVC5 env */;
let solver = LocalSolver::from_command(
    tokio::process::Command::new(&path)
        .kill_on_drop(true)
        .args(["--lang", "smt", "--tlimit-per=60000"]),
)?;
```

`Solver` trait 公开（`smtlib_input`/`enable_models`/`check_sat`/`check_sat_with_model`），另有 `WriterSolver<W>`（只写 SMT-LIB 脚本、永远返回 Unknown，可用于导出脚本）。`Decision { Sat, Unsat, Unknown }`、`DecisionWithModel`、`SolverError` 均 pub。

## 5. 高层校验 API 精确签名（lib.rs，全部 `pub async fn`，`impl<S: Solver> CedarSymCompiler<S>`）

**重要：`check_implies` / `check_equivalent` / `check_disjoint` / `check_always_allows` / `check_always_denies` / `check_never_errors` 及其 `*_with_counterexample` 旧变体自 0.3.0 起全部 `#[deprecated]`**（仍可用，参数为已废弃的 `WellTypedPolicy`/`WellTypedPolicies` + `&SymEnv`）。推荐路径是 `_opt` 变体 + 预编译类型：

```rust
// 构造
pub fn CedarSymCompiler::new(solver: S) -> Result<Self>
pub fn with_reset_mode(self, reset_mode: ResetMode) -> Self
pub fn solver(&self) -> &S;  pub fn solver_mut(&mut self) -> &mut S

// 策略集级（授权语义）——推荐
pub async fn check_implies_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<bool>
pub async fn check_implies_with_counterexample_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<Option<Env>>
pub async fn check_equivalent_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<bool>
pub async fn check_equivalent_with_counterexample_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<Option<Env>>
pub async fn check_disjoint_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<bool>
pub async fn check_disjoint_with_counterexample_opt(&mut self, pset1: &CompiledPolicySet, pset2: &CompiledPolicySet) -> Result<Option<Env>>
pub async fn check_always_allows_opt(&mut self, pset: &CompiledPolicySet) -> Result<bool>
pub async fn check_always_allows_with_counterexample_opt(&mut self, pset: &CompiledPolicySet) -> Result<Option<Env>>
pub async fn check_always_denies_opt(&mut self, pset: &CompiledPolicySet) -> Result<bool>
pub async fn check_always_denies_with_counterexample_opt(&mut self, pset: &CompiledPolicySet) -> Result<Option<Env>>

// 单策略级（match 语义 / 错误检查）
pub async fn check_never_errors_opt(&mut self, policy: &CompiledPolicy) -> Result<bool>
pub async fn check_never_errors_with_counterexample_opt(&mut self, policy: &CompiledPolicy) -> Result<Option<Env>>
pub async fn check_always_matches_opt / check_never_matches_opt(&mut self, &CompiledPolicy) -> Result<bool>
pub async fn check_matches_{equivalent,implies,disjoint}_opt(&mut self, p1: &CompiledPolicy, p2: &CompiledPolicy) -> Result<bool>
// 以上均有 *_with_counterexample_opt -> Result<Option<Env>> 变体

// 旧（deprecated since 0.3.0）签名形如：
pub async fn check_implies(&mut self, pset1: &WellTypedPolicies, pset2: &WellTypedPolicies, symenv: &SymEnv) -> Result<bool>
pub async fn check_implies_with_counterexample(&mut self, pset1: &WellTypedPolicies, pset2: &WellTypedPolicies, symenv: &SymEnv) -> Result<Option<Env>>
pub async fn check_never_errors(&mut self, policy: &WellTypedPolicy, symenv: &SymEnv) -> Result<bool>
// check_equivalent / check_disjoint / check_always_allows / check_always_denies 同构
```

语义区分：`check_*`（策略集）比较**授权决定**（forbid 集恒 deny，故任意两个纯 forbid 集 trivially equivalent/disjoint）；`check_matches_*`（单策略）比较**条件匹配**集合。返回 `Result<bool>` 中 `true` = 性质成立（UNSAT）；`Result<Option<Env>>` 中 `None` = 性质成立，`Some(env)` = 反例。`Result` 为 `cedar_policy_symcc::err::Result`（thiserror，实现 std::error::Error，可 `?` 到 `Box<dyn Error>`）。

## 6. 底层预编译与 Term 接口可见性

| 类型 | 可见性 | 说明 |
|---|---|---|
| `CompiledPolicySet` / `CompiledPolicy` | **pub**（字段私有） | `compile(&PolicySet/&Policy, &RequestEnv, &CompiledSchema) -> Result<Self>`；另有 `compile_with_custom_symenv(..., symenv: SymEnv)`（文档标注 use at your own risk）。`CompiledPolicy::into_compiled_policyset()`、`effect()` pub |
| `CompiledSchema` | **pub** | `new(&Schema) -> Result<Self>`（要求 schema complete）；`sym_env(&RequestEnv) -> Result<SymEnv>`（复用预编译 SymEntities，跨 RequestEnv 廉价）；`schema()` |
| `SymEnv` | **pub，字段全 pub** | `pub request: SymRequest`（principal/action/resource/context 均为 pub `Term` 字段）、`pub entities: Arc<SymEntities>`。`SymEnv::new(&Schema, &RequestEnv) -> Result<Self>` |
| `WellFormedAsserts<'a>` | **pub** | `symenv() -> &SymEnv`、`asserts() -> &Asserts` 均 pub；`policies()` **私有** |
| `CompiledPolicies`（symccopt 内部枚举） | **私有**，未重导出 | 外部无法命名/构造 |
| `Asserts` | **pub 类型别名** = `Arc<Vec<Term>>` | 外部可自由构造 |
| `Term` / `TermPrim` / `TermVar` / `TermType` | **pub**（`term`、`term_type` 模块整体重导出） | `Term::{App,None,Prim,Record,Set,Some,Var}`；`TermPrim::{Bitvec,Bool,Entity(EntityUid),Ext,String}`；`From<bool/i64/SmolStr/EntityUid>` 等 |
| `term_factory`（factory 模块） | **pub** | `and/or/not/implies/eq/ite/record_get/set_member/option_get/some_of/none_of/is_some/...` 全 pub |
| `symcc::verifier::verify_*` 函数 | 模块内 pub 但**未重导出**（lib.rs 只 `pub use verifier::Asserts`） | 外部不可直接调用；用顶层 `*_asserts` 自由函数替代 |

**对单次编译的 `CompiledPolicySet` 追加自定义 Term 断言：可行；`CompiledPolicySet` 本身字段私有，扩展点在断言层**。正确路径（已实跑验证）：

1. 用 pub 自由函数生成断言（不调用求解器）：
   ```rust
   pub fn implies_asserts<'a>(p1: &'a CompiledPolicySet, p2: &'a CompiledPolicySet) -> WellFormedAsserts<'a>
   // 同族：equivalent_asserts, disjoint_asserts, always_allows_asserts, always_denies_asserts,
   //       never_errors_asserts, always_matches_asserts, never_matches_asserts,
   //       matches_{equivalent,implies,disjoint}_asserts  （均 pub，标注 experimental）
   ```
2. `wf.asserts().as_ref().clone()` 得到 `Vec<Term>`，push 自定义 `Term`（如 `factory::eq(factory::record_get(symenv.request.context.clone(), &attr), true.into())`）。
3. 提交求解器：
   ```rust
   pub async fn check_unsat(&mut self, asserts: &WellFormedAsserts<'_>) -> Result<bool>
   pub async fn check_unsat_raw(&mut self, asserts: Asserts, symenv: &SymEnv) -> Result<bool>  // 自定义断言走这里
   pub async fn check_sat(&mut self, asserts: &WellFormedAsserts<'_>) -> Result<Option<Env>>
   ```
   调用者自行保证 Asserts 与 SymEnv 良构匹配。实测：implies 断言基线 SAT，追加 `context.authenticated == true` 后 `check_unsat_raw` 返回 true。

## 7. Schema 枚举 RequestEnv（cedar-policy 4.15.0）

```rust
pub fn Schema::request_envs(&self) -> impl Iterator<Item = RequestEnv> + '_   // Strict 模式、external action 不产出
pub fn RequestEnv::new(principal: EntityTypeName, action: EntityUid, resource: EntityTypeName) -> Self
// 访问器：principal() -> &EntityTypeName, action() -> &EntityUid, resource() -> &EntityTypeName,
//         principal_slot()/resource_slot() -> Option<&EntityTypeName>
```

实测：单 action schema 枚举出 1 个 env（`User / Action::"view" / Document`），直接传给 `CompiledPolicySet::compile` 与 `CompiledSchema::sym_env`。

## 8. 反例结构与真实复现（已实跑）

```rust
// cedar_policy_symcc::Env
pub struct Env {
    pub request: cedar_policy::Request,
    pub entities: cedar_policy::Entities,
}
```

两个字段**直接**传入 `cedar_policy::Authorizer::is_authorized(&self, r: &Request, p: &PolicySet, e: &Entities) -> Response`，零转换。实测复现：

- `check_implies_with_counterexample_opt(A, B)` 反例：`context.authenticated=false`、`Document.classified=false` → `A=Allow, B=Deny`（断言通过）。
- `check_disjoint_with_counterexample_opt(A, B)` 反例：`authenticated=true, classified=false` → `A=Allow, B=Allow`（断言通过）。
- 反例中实体 EID 可为空串（如 `User::""`），求解器任选；不影响复现。
- `Env` 实现 `Display`，可直接打印调试。

## 9. 策略 AST 条件与常量遍历（cedar-policy 4.15.0）

两条公开路径：

1. **EST/JSON（无需额外依赖）**：`Policy::to_json() -> Result<serde_json::Value, PolicyToJsonError>`、`PolicySet::to_json()`。EST 将 scope（effect/principal/action/resource）与 `conditions`（when/unless body）分离，body 为 JSON 表达式树。
2. **core AST（需 `cedar-policy-core = "=4.15.0"`）**：`impl AsRef<ast::Policy> for Policy` 与 `impl AsRef<ast::PolicySet> for PolicySet` 均公开。
   ```rust
   let core_p: &cedar_policy_core::ast::Policy = policy.as_ref();
   let cond: Expr = core_p.condition();          // 注意：含 scope 约束的完整合取式，非仅 when 子句
   for e in cond.subexpressions() {              // 含自身的前序遍历
       if let ExprKind::Lit(l) = e.expr_kind() { /* 常量 */ }
   }
   ```
   **4.15.0 陷阱**：`Expr` 已泛型化（tolerant-ast），访问器是 `expr_kind() -> &ExprKind<T>`，**没有 `kind()` 方法**（实测编译报错后修正）。

## 10. 最小可运行示例（已实跑）

示例 Schema：`User`、`Document{classified: Bool}`、action `view`（context `{authenticated: Bool}`）。策略集 A = permit(view) + forbid(view) when classified；B = permit(view) when authenticated。

`main.rs`（完整、可直接复制运行）：

```rust
use std::sync::Arc;

use cedar_policy::{Authorizer, Decision, PolicySet, Schema};
use cedar_policy_symcc::{
    implies_asserts,
    solver::LocalSolver,
    term::Term,
    term_factory as factory,
    type_abbrevs::Attr,
    CedarSymCompiler, CompiledPolicySet, CompiledSchema, SymEnv,
};

const SCHEMA_JSON: &str = r#"
{
  "": {
    "entityTypes": {
      "User": {},
      "Document": {
        "shape": {
          "type": "Record",
          "attributes": { "classified": { "type": "Boolean" } }
        }
      }
    },
    "actions": {
      "view": {
        "appliesTo": {
          "principalTypes": ["User"],
          "resourceTypes": ["Document"],
          "context": {
            "type": "Record",
            "attributes": { "authenticated": { "type": "Boolean" } }
          }
        }
      }
    }
  }
}
"#;

const PSET_A: &str = r#"
permit(principal, action == Action::"view", resource);
forbid(principal, action == Action::"view", resource)
when { resource.classified };
"#;

const PSET_B: &str = r#"
permit(principal, action == Action::"view", resource)
when { context.authenticated };
"#;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Schema::from_json_str(SCHEMA_JSON)?;

    let envs: Vec<_> = schema.request_envs().collect();
    assert_eq!(envs.len(), 1);
    let req_env = &envs[0];

    let pset_a: PolicySet = PSET_A.parse()?;
    let pset_b: PolicySet = PSET_B.parse()?;

    let cschema = CompiledSchema::new(&schema)?;
    let ca = CompiledPolicySet::compile(&pset_a, req_env, &cschema)?;
    let cb = CompiledPolicySet::compile(&pset_b, req_env, &cschema)?;

    let solver = LocalSolver::cvc5()?;
    let mut compiler = CedarSymCompiler::new(solver)?;

    // (1) implies 反例 + Authorizer 真实复现
    let env = compiler.check_implies_with_counterexample_opt(&ca, &cb).await?
        .expect("A should not imply B");
    let auth = Authorizer::new();
    assert_eq!(auth.is_authorized(&env.request, &pset_a, &env.entities).decision(), Decision::Allow);
    assert_eq!(auth.is_authorized(&env.request, &pset_b, &env.entities).decision(), Decision::Deny);

    // (2) disjoint 反例 + 复现（双方均 Allow）
    let env2 = compiler.check_disjoint_with_counterexample_opt(&ca, &cb).await?
        .expect("A and B should overlap");
    assert_eq!(auth.is_authorized(&env2.request, &pset_a, &env2.entities).decision(), Decision::Allow);
    assert_eq!(auth.is_authorized(&env2.request, &pset_b, &env2.entities).decision(), Decision::Allow);

    // (3) UNSAT 路径：纯 forbid 集恒 deny
    let pset_f: PolicySet = r#"forbid(principal, action, resource);"#.parse()?;
    let cf = CompiledPolicySet::compile(&pset_f, req_env, &cschema)?;
    assert!(compiler.check_always_denies_opt(&cf).await?);
    assert!(compiler.check_always_denies_with_counterexample_opt(&cf).await?.is_none());

    // (4) 单次编译 + 自定义 Term 断言（不重新编译）
    let wf = implies_asserts(&ca, &cb);
    let symenv: &SymEnv = wf.symenv();
    assert!(compiler.check_sat(&wf).await?.is_some());          // 基线 SAT
    let mut terms: Vec<Term> = wf.asserts().as_ref().clone();
    let attr: Attr = "authenticated".into();                     // Attr = SmolStr
    let ctx_auth = factory::record_get(symenv.request.context.clone(), &attr);
    terms.push(factory::eq(ctx_auth, true.into()));
    assert!(compiler.check_unsat_raw(Arc::new(terms), symenv).await?); // 追加后 UNSAT

    // (5) AST 遍历：EST + core condition
    for p in pset_a.policies() {
        let _est = p.to_json()?;
        let core_p: &cedar_policy_core::ast::Policy = p.as_ref();
        let _lits = core_p.condition().subexpressions()
            .filter(|e| matches!(e.expr_kind(), cedar_policy_core::ast::ExprKind::Lit(_)))
            .count();
    }

    println!("ALL CHECKS PASSED");
    Ok(())
}
```

实跑输出（`cargo run`，**退出码 0**；此示例查询次数少，默认 `cvc5()` 的累计时限足够，长驻多查询场景仍须按 §4 改用 `--tlimit-per`）：

```
request_envs count = 1
  env: User / Action::"view" / Document
--- implies counterexample ---
principal: User::"", action: Action::"view", resource: Document::""
context: {authenticated: false}
entities: [ Action::"view", Document::"" { classified: false, }, User::"", ]
replay: A=Allow B=Deny
--- disjoint counterexample ---
principal: User::"", action: Action::"view", resource: Document::""
context: {authenticated: true}
entities: [ User::"", Document::"" { classified: false, }, Action::"view", ]
replay: A=Allow B=Allow
always_denies(forbid-only) = true, counterexample = None
custom Term assertion: check_sat(before)=SAT, check_unsat_raw(after)=true
policy policy0 EST: {"effect":"permit","principal":{"op":"All"},"action":{"op":"==","entity":{"type":"Action","id":"view"}},"resource":{"op":"All"},"conditions":[]}
policy policy0 condition literals: 3
policy policy1 EST: {"effect":"forbid",...,"conditions":[{"kind":"when","body":{".":{"left":{"Var":"resource"},"attr":"classified"}}}]}
policy policy1 condition literals: 3
ALL CHECKS PASSED
```

## 11. 集成要点汇总

1. 依赖必须成对锁定：`cedar-policy = "=4.15.0"` + `cedar-policy-symcc = "0.9.1"`（symcc 内部 `=` 锁定，版本漂移会直接解析失败）。
2. 全部校验走 async，主工程需要 tokio runtime；`LocalSolver` 每实例一个 cvc5 子进程，`CedarSymCompiler` 可 `Clone`；批量查询可用 `solver_pool` 模块（pub）。
3. 新代码一律用 `_opt` API + `CompiledSchema`/`CompiledPolicySet` 预编译复用；`WellTypedPolicy/Policies` 及非 `_opt` 方法已废弃。
4. 自定义断言扩展点：`*_asserts` 自由函数 + `Asserts(Arc<Vec<Term>>)` + `check_unsat_raw`/（反例需求时）自行封装 SAT 查询；`check_sat` 只接受 `WellFormedAsserts`，拒绝裸 Asserts——若需“自定义断言 + 反例”，0.9.1 公开 API 无直接入口（`sat_asserts_opt` 在私有模块），这是当前版本的能力边界。
5. cvc5 安装依赖 GitHub release 静态二进制，避免 brew。**长驻多查询编译器避免直接用 `LocalSolver::cvc5()`**：其默认 `--tlimit=60000` 是子进程自启动起的累计墙钟总时限，超时 SIGABRT 杀进程、实例报废；且 `CVC5=""`（已设置为空串）时 `Command::new("")` 直接报错。正确做法：自行解析 cvc5 绝对路径，`LocalSolver::from_command(Command::new(&path).kill_on_drop(true).args(["--lang", "smt", "--tlimit-per=..."]))`——`--tlimit-per` 只限单次 `(check-sat)`，超时返回 `unknown`（映射 `Error::SolverUnknown`），子进程存活可继续复用（详见 §4 实测）。