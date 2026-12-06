# cedar-owl 产品与架构决策记录

日期：2026-12-05。本文记录 cedar-owl 的产品边界、接口收敛决策、分层架构选型，以及与 Cedar 开源社区已有能力的逐项对比和关键算法取舍。事实依据见 `README.md`、`docs/architecture_and_research.md`、`docs/symcc_integration_notes.md`、`docs/boolean_lattice_options_explained.md` 与 `src/` 源码。

## 1. 产品目标与接口收敛决策

### 1.1 产品边界：1:1 对标 AWS IAM Access Analyzer 的静态分析能力

cedar-owl 覆盖 AWS IAM Access Analyzer 的全部 4 项静态策略分析能力：访问范围发现（Access Findings）、无新增访问校验（`CheckNoNewAccess`）、未授予指定访问校验（`CheckAccessNotGranted`）、策略验证（`ValidatePolicy`）。

产品明确排除第 5 项能力——基于运行时访问日志的最小权限生成（Policy Generation）。该能力依赖 CloudTrail 等审计日志，而 Cedar 生态目前没有统一日志规范；SA 算法本身也只消费策略与 Schema，不消费运行日志。排除该项后，产品输入收敛为「Cedar 策略集 + Cedar Schema + 可选分析配置」，全部分析在静态符号层面完成，结论具备数学可靠性。

### 1.2 命令收敛：4 个子命令与 AWS 能力一一对应

早期设计稿（`docs/architecture_and_research.md` §5、§6）曾拆分出 `summarize`、`diff`、`check-ceiling`、`check-disjoint`、`lint`、`probe` 等自拟命令。最终实现（`src/cli.rs` `Command` 枚举）将命令严格收敛为 4 项：

| 最终命令 | 对标 AWS 能力 | 归并的早期命令 |
| :--- | :--- | :--- |
| `findings` | Access Findings | `summarize` |
| `check-no-new-access` | `CheckNoNewAccess` | `diff`、`check-ceiling` |
| `check-access-not-granted` | `CheckAccessNotGranted` | `check-disjoint`、`probe` |
| `validate-policy` | `ValidatePolicy` | `lint` |

两条关键归并决策及理由：

1. **`diff` 与 `check-ceiling` 统一归入 `check-no-new-access`。** 版本对比回答「新策略相对旧策略是否扩权」，红线校验回答「新策略是否越过审定上限」；二者底层同构，都调用 `check_implies(P_new, P_baseline)`。CLI 以 `--existing` 统一接收基线，基线既可以是历史策略集，也可以是 `findings --export-ceiling` 导出的红线策略。合并后消除了同一数学问题对应两个命令的冗余。
2. **`probe` 归并入 `check-access-not-granted` 的 `--when` 模式。** 早期 `probe` 用于对 SA 过近似 Finding 的细分条件做定点核实，其底层原语与「未授予指定访问」完全相同，均为 `check_disjoint`。最终 CLI 提供互斥的两种输入（`src/cli.rs` `AccessTarget`）：`--access <FILE>` 接收整份待禁止策略文件，`--when <EXPR>` 接收内联 Cedar 布尔条件表达式（可配合 `--action` 收窄动作）。审计员核实某条 Finding 的细分条件时直接写 `--when 'context.src_vpc == "vpc-b" && principal.org_id == "o-2"'`，无需学习自造术语。

收敛后，全部命令名与 AWS 公开 API 名称一一对应，用户从 IAM Access Analyzer 迁移时可以直接复用既有概念；统一退出码 `0`（通过）/ `1`（检出风险）/ `2`（参数或运行错误）可直接接入 CI/CD 门禁。

## 2. 分层架构：复用官方组件，自研算法与编排

系统分四层。授权语义、SMT 编码与求解全部复用官方经形式化验证的组件；自研代码承担谓词格构造、SA 主循环、多环境编排与反例核验。

```mermaid
flowchart TB
    subgraph L1["第 1 层：产品能力层（CLI 子命令与可视化器）"]
        F["findings (Access Findings / --export-ceiling / --export-trace)"]
        N["check-no-new-access (CheckNoNewAccess)"]
        G["check-access-not-granted (CheckAccessNotGranted)"]
        V["validate-policy (ValidatePolicy)"]
        VIS["visualizer/index.html（纯前端 SA 轨迹与谓词格交互可视化）"]
    end

    subgraph L2["第 2 层：算法与多环境编排层（自研）"]
        SA["src/sa.rs：PredicateLatticeBuilder + AccessSummary BFS"]
        CK["src/checks.rs：跨环境蕴涵与不相交守卫"]
        VA["src/validate.rs：类型与语义缺陷编排"]
    end

    subgraph L3["第 3 层：官方形式化验证与授权原语层"]
        CP["cedar-policy 4.15.0"]
        CPC["cedar-policy-core 4.15.0"]
        SYM["cedar-policy-symcc 0.9.1（封装于 src/solver.rs）"]
    end

    subgraph L4["第 4 层：SMT 求解器层"]
        CVC["cvc5 1.4.2（--tlimit-per 单查询限时）"]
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

### 2.1 底层直接复用的开源组件

| 组件 | 版本 | 来源 | 本项目使用的职责 |
| :--- | :--- | :--- | :--- |
| `cedar-policy` | 4.15.0 | AWS 官方（crates.io） | Schema 解析、Strict 静态类型检查器 `Validator`、具体请求授权器 `Authorizer`（反例重放）、`Schema::request_envs()` 环境枚举 |
| `cedar-policy-core` | 4.15.0 | AWS 官方（crates.io） | core AST 表达式树遍历（`Policy::condition().subexpressions()`），供谓词与常量提取 |
| `cedar-policy-symcc` | 0.9.1 | AWS 官方（crates.io） | Cedar 版 Zelkova 符号编译器，策略到 SMT-LIB 的翻译正确性经 Lean 4 证明（cedar-spec/cedar-lean）。提供 `CompiledSchema`、`CompiledPolicySet`、`CompiledPolicy` 预编译类型，以及策略集级 / 单策略级 `check_*_opt` 与 `*_with_counterexample_opt` 校验原语 |
| `cvc5` | 1.4.2（要求 >= 1.0.5） | cvc5 官方 | 本地多理论 SMT 求解器：有限集、代数数据类型、位向量（CIDR 网段）、字符串与通配正则 |

版本约束：`cedar-policy-symcc 0.9.1` 在 Cargo.toml 中以 `=` 精确锁定 `cedar-policy` 与 `cedar-policy-core` 为 `4.15.0`，三者类型直接互通，升级必须成对进行（实测记录见 `docs/symcc_integration_notes.md` §2）。

### 2.2 cedar-owl 补充的自有组件

| 模块 | 职责 |
| :--- | :--- |
| `src/solver.rs` | 长驻 `cvc5` 会话管理：按四级优先顺序「配置 `cvc5_path` → 环境变量 `CVC5`（非空）→ `PATH` 查找 → 固定回退 `/opt/homebrew/bin/cvc5`」解析可执行文件；以 `--tlimit-per` 限制单次查询耗时，超时返回 unknown 且子进程存活；`kill_on_drop(true)` 防止进程泄漏。同时提供 `Authorizer` 反例强制重放校验器（`verify_and_extract_witness*`）：每个符号反例必须经 `Authorizer::is_authorized` 重放并命中预期决策，否则报错，杜绝未验证反例流入报告 |
| `src/sa.rs` | `PredicateLatticeBuilder`：自动从 Cedar AST 构建标量等值树（含 Cedar v4 `getTag` 高优标量维度）、IPv4/IPv6 CIDR 包含前缀树、极性感知单子节点布尔/群组格；以「严格无环、直连、零中间跳」判据核验单亲互斥公理后才注入 SMT；对异构 Schema 做静态分支折叠，并以 Strict 类型检查作为谓词准入防线。`AccessSummary` BFS 摘要引擎：按 `RequestEnv` 分治执行 CAV 2020 Fig. 4 主循环，达到 `max_queries` 预算或求解超时后以粗粒度过近似 Finding 安全降级（保持 Coverage）；支持 `--export-ceiling` 固化标准 Cedar 红线策略，以及 `--export-trace`（`sa::summarize_with_trace`）导出完整 `SaTraceReport` JSON（含维度谓词格、单亲公理、状态空间规模与逐轮 BFS `Reduce(sigma)` 剪枝轨迹） |
| `src/checks.rs` | 跨全量 `RequestEnv` 的双向蕴涵四分类聚合器（`check-no-new-access`）：逐环境调用两次 `check_implies_with_counterexample_opt`，聚合为 `Equivalent / LessPermissive / MorePermissive / Incomparable`。不相交检查器（`check-access-not-granted`）：支持整文件 `--access` 与内联 `--when` 两种目标，`--when` 按每个 `RequestEnv` 窄化校验并过滤不适用的异构环境 |
| `src/validate.rs` | 单策略集验证编排器（`validate-policy`）：先运行 `Validator` Strict 类型检查，失败直接短路为 `ValidationError` 报告（退出码 `1`，不启动求解器）；通过后串联 6 类 SMT 语义缺陷判定：`RuntimeError`、`AlwaysDenies`、`AlwaysAllows`、`ImpossibleCondition`、`ShadowedPermit`、`ForbidOverride`，并在报告中携带策略 `@id` 注解与非致命校验警告 |
| `visualizer/index.html` | 零构建、零后端依赖的纯前端交互可视化页面：直接用浏览器打开即可加载内置示例或任意 `findings --export-trace` 导出的 JSON 轨迹，交互式展示各 `RequestEnv` 的多维谓词格结构、BFS 逐步展开/剪枝过程与最终 Findings 覆盖范围 |

配置契约补充：`single_parent_types` 填写**父容器实体类型名**（例如 `User in [Org]` 且每个用户至多属于一个组织时填写 `["Org"]`），单亲互斥公理经核验注入 SMT 后，在 `findings`、`check-no-new-access`、`check-access-not-granted`、`validate-policy` 四个命令中全局统一生效。策略文件的 Cedar 语法解析错误与未链接模板（`?principal` / `?resource`）属于输入解析错误，直接以退出码 `2` 失败；`ValidationError` 仅指语法合法但未通过 Strict 校验的静态类型、未知实体/动作、属性拼写或可选属性未守卫错误。配置文件启用严格字段检查，未知字段报解析错误并以退出码 `2` 失败。

## 3. 与 Cedar 开源社区已有组件的逐项对比

以下区分「全新提供」与「有重合但做了增强」，社区现状引自 `docs/architecture_and_research.md` §2 的调研记录。

### 3.1 `findings`（Access Findings）——全新能力，填补 Cedar 开源生态空白

**社区现状**：官方与 crates.io 均无 Stratified Abstraction 实现。三个最接近的组件各有硬限制：

- `cedar-policy` 的 `tpe`（类型感知部分求值）面向已知具体主体，在内存实体集上筛选资源，无法覆盖未实例化的未知外部主体；
- `cedar-policy-symcc` 的 `check_implies` 要求用户先人工写出 `ceiling` 红线才能检验越界，猜错红线就查不到对应绕过路径；
- 社区实验项目 `cedar-woodpecker` 走符号求值转 DNF 化简路线，用于隐式权限与提权路径推导，未发布标准库。

**cedar-owl 新提供的能力**：

1. 无需预设红线、无需实体库，直接把 `permit` / `forbid` 交织的策略集总结为满足 Coverage（不漏报）、Irreducibility（不可约）、Minimality（极小）的正面访问清单（CAV 2020 Theorem 1）。
2. 解决 Cedar 多重继承 DAG 违反 SA 树状偏序前提的难题：`PredicateLatticeBuilder` 把群组/布尔谓词建模为极性感知单子节点格，避免双子节点完备划分导致的 `2^n` 查询爆炸（详见 §4 ADR-1）。
3. `--export-ceiling` 一键把审定后的 Findings 固化为标准 Cedar 红线策略，交给 `check-no-new-access --existing` 持续守卫，形成「审计摸底 -> 固化红线 -> CI 门禁」的完整闭环。
4. `--export-trace` 导出完整的 SA 执行轨迹 JSON（`SaTraceReport`，包含各 `RequestEnv` 的维度谓词格、`total_state_space`、单亲公理以及每步 BFS `Reduce(sigma)` 求解结果与剪枝记录），可直接导入纯前端可视化页 `visualizer/index.html` 做交互式审计回放与算法讲解。

单条 Finding 允许轻微过近似（论文 §2.1）；对过近似项的精确判定由 `check-access-not-granted --when` 定点完成。

### 3.2 `check-no-new-access`（`CheckNoNewAccess`）——有重合，面向纯 Rust 库与 CI 门禁的工程增强

**社区已有组件**：`cedar-policy-symcc` 提供单环境布尔原语 `check_implies_opt`；官方 `cedar-policy-cli` 提供基础 `symcc implies` 命令；`cedar-spec` 仓库下的 `cedar-lean-cli` 提供 `compare` 四分类命令。

**cedar-owl 的增强**：

1. **去除 Lean 4 / Protobuf 动态库构建门槛。** 官方 `cedar-lean-cli` 未发布到 crates.io（`publish = false`），构建依赖 `elan`/Lean 编译器、`protoc` 与 `libleanshared` C FFI 动态库。cedar-owl 基于 crates.io 纯 Rust 的 `cedar-policy-symcc` 构建，`cargo build` 加一个 cvc5 静态二进制即可运行，同时暴露结构化 Rust Library API 与单一二进制 CLI。
2. **统一全环境四分类与红线守卫。** 自动遍历 Schema 全部 `RequestEnv`，逐环境双向蕴涵检查后聚合出 `Equivalent / LessPermissive / MorePermissive / Incomparable` 全局结论（`src/checks.rs` `check_no_new_access`）；权限扩大与收紧两个方向都给出具象反例，且每条反例（含 Cedar v4 实体 `tags`）强制经 `Authorizer::is_authorized` 二次重放核验；输出结构化 JSON 与标准 CI 退出码，基线参数同一入口兼容历史版本与导出红线。

### 3.3 `check-access-not-granted`（`CheckAccessNotGranted`）——有重合，增强异构环境内联条件探测与公理对齐

**社区已有组件**：`cedar-policy-symcc` 提供 `check_disjoint_opt`；`cedar-policy-cli` 提供整文件级 `symcc disjoint` 命令。

**cedar-owl 的增强**：

1. **支持异构 Schema 下的 `--when` 内联表达式探测。** 除整文件 `--access` 模式外，允许直接传入布尔条件表达式（典型用途：核实某条 SA 过近似 Finding 的细分条件是否真的未被授权）。`validate_when_envs`（`src/sa.rs`）按每个 `RequestEnv` 构造窄化掩码并做 Strict 校验，自动过滤类型不适用的异构环境，避免全局类型检查因其他无关 Action 缺少某 `context` 字段而误报整体失败；同时前置拒绝多策略注入与模板（`src/cli.rs` `build_mask_from_when`）。
2. **与 `findings` 共享单亲互斥公理上下文。** 两条路径复用同一套单亲公理收集与核验逻辑（`src/sa.rs` `SingleParentCollector` / `single_parent_axioms_for_env_with_validator`）生成经核验的互斥公理并注入掩码，保证摘要与定点核实对实体层级的假设一致。报告输出全量受检环境清单 `checked_envs` 与经 `Authorizer` 重放核验的具象放行 `Witness`。

### 3.4 `validate-policy`（`ValidatePolicy`）——有重合，合并类型与语义检查、补齐安全向告警与具象反例

**社区已有组件**：`cedar-policy-cli validate` 仅做无 SMT 的静态类型检查；`cedar-spec/cedar-lean-cli analyze` 依赖 Lean FFI 检测 4 类冗余/冲突（`Impossible`、`Shadowed`、`ForbidOverride`、`CompleteDenials`），结果仅打印策略 ID。

**cedar-owl 的增强**：

1. **纯 Rust 一体化流水线。** 先运行 `Validator` Strict 类型检查，失败直接转为 `ValidationError` 报告并返回退出码 `1`，全程不启动求解器（`src/cli.rs`、`src/validate.rs` `check_strict_validation_with_warnings`）；通过后无缝衔接 `cedar-policy-symcc` 语义检查，一条命令覆盖社区两个工具的职责。
2. **补齐安全风险类检查。** 在死条件（`ImpossibleCondition`）、规则遮蔽（`ShadowedPermit`）与覆盖冲突（`ForbidOverride`、`AlwaysDenies`）之外，新增单策略潜在求值异常检测 `RuntimeError`（反例重放后必须取到真实 `diagnostics().errors()` 诊断，否则报错拒收，`src/validate.rs`）与无限制放行高危告警 `AlwaysAllows`。
3. **可复现具象反例与机器可读报告。** 每条可触发的语义问题附带策略 `@id` 注解与经 `Authorizer` 重放核实的具象请求 `Witness`（含 principal/action/resource/context/entities/tags 与逐策略集决策），支持 JSON 与文本双格式输出，可直接用于缺陷定位与回归夹具。

## 4. 关键算法与工程取舍记录（ADR 摘要）

| 编号 | 决策点 | 选择与理由 | 代价与兜底 | 依据 |
| :--- | :--- | :--- | :--- | :--- |
| ADR-1 | 布尔/群组维度建模：Option A 极性感知单子节点格 vs Option B 双子节点完备划分 + 事后互补归并 | 选 A。Option B 下 `Reduce(TOP)` 扣掉「是/否」两支后恒为空集，早停从数学上失效，只能 `2^n` 枚举叶子；Option A 每维只挂策略关心方向的 1 个子节点，否定侧留在 `Reduce` 扣除中，顶层测试非空、早停有效，查询数随清单条数增长（基准例 5 次查询 vs 8 个叶子） | 单条 Finding 可能安全过近似（把个别实际被拒者圈进清单）；Coverage 保持不漏报，疑点用 `check-access-not-granted --when` 定点澄清 | `docs/boolean_lattice_options_explained.md`；`tests/fixtures/dag_multi_group/` |
| ADR-2 | 单亲互斥公理的准入判据 | 采用「严格无环、直连、零中间跳」充要条件：`C != T`、`T` 在 `single_parent_types` 中显式声明、`C`/`T` 均无自递归、且不存在中间类型 `M` 使 `C ->+ M ->+ T`。原因：`ValidatorSchema` 只保留传递闭包 `descendants`，丢弃直接 `memberOfTypes` 边，无法区分直连与含捷径旁路的多跳层级，`V_{C,T} == {C, T}` 是从 `&Schema` 可恢复的精确可靠判据。通过核验后才把互斥公理注入 SMT，才允许同类型父实体作为互斥兄弟节点建模 | 含中间类型的层级即使业务上单亲也按普通 DAG 处理（拆独立布尔维度），结论保守但可靠 | `src/sa.rs` (`is_safe_single_parent_relation`) |
| ADR-3 | cvc5 超时语义：`--tlimit-per` 单查询限时 vs 默认 `--tlimit` 进程累计限时 | 选 `--tlimit-per`。实测（cvc5 1.4.2）默认 `--tlimit` 限制子进程累计墙钟时间，超时 SIGABRT 杀死进程、会话报废；`--tlimit-per` 只限单次 `(check-sat)`，超时返回 unknown（映射 `SolverUnknown`），进程存活可继续复用。配合 `kill_on_drop(true)` 防泄漏、`max_queries`（默认 512）预算护栏 | SA 主循环遇 unknown 或预算耗尽时，将当前节点标记为粗粒度过近似 Finding（`approximate=true`、`truncated=true`）继续收敛，保持 Coverage | `docs/symcc_integration_notes.md` §4；`src/solver.rs`；`src/sa.rs` |
| ADR-4 | 编译路径：单次主策略预编译 vs 每轮 BFS 重复编译 | `CompiledSchema` 每会话编译一次；主策略集按 `RequestEnv` 编译一次后在整个 BFS 中复用，每轮仅编译轻量的 `Reduce(sigma)` 掩码策略并调用 `check_disjoint_opt`。全部校验走推荐的 `_opt` API（非 `_opt` 变体自 symcc 0.3.0 起废弃） | 掩码策略仍逐节点编译；symcc 0.9.1 未公开「自定义断言 + 反例」组合入口，`CanAccess` 保持布尔判定，反例需求交给独立 `*_with_counterexample_opt` 调用 | `docs/symcc_integration_notes.md` §5-§6；`src/sa.rs` |
| ADR-5 | 反例可信度：符号反例强制重放 | 所有对外输出的 `Witness` 必须先经 `Authorizer::is_authorized` 按预期决策重放核验（含 Cedar v4 实体 `tags`），任一不符即返回 `WitnessVerification` 错误。符号编译虽经 Lean 证明，重放仍在工程层面兜住具体化（concretizer）与调用编排的缺陷 | 每条反例增加一次本地授权计算，开销相对 SMT 求解可忽略 | `src/solver.rs` (`verify_and_extract_witness*`) |