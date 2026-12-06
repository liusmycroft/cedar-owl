# cedar-owl

[English](README.md) | [简体中文](README_zh.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](Cargo.toml)
[![Engine: cedar-policy-symcc 0.9.1 + cvc5](https://img.shields.io/badge/Engine-cedar--policy--symcc%200.9.1%20%2B%20cvc5-2ea44f.svg)](docs/symcc_integration_notes.md)

`cedar-owl` 是一个开源 [Cedar](https://www.cedarpolicy.com/) 策略静态分析与形式化验证工具，1:1 对标 **AWS IAM Access Analyzer 的全部四项静态分析能力**（不包含依赖运行时审计日志的 Policy Generation）。

项目基于 CAV 2020 论文 *Stratified Abstraction of Access Control Policies* 中的分层谓词抽象（SA）算法，底层复用 AWS 官方经 Lean 4 形式化验证的符号编译器 [`cedar-policy-symcc`](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md) 与本地 [`cvc5`](https://cvc5.github.io/) SMT 求解器，支持无预设红线的静态权限摸底、CI/CD 越权变更门禁、禁用权限边界核验、复杂语义缺陷诊断以及交互式轨迹可视化。

| CLI 子命令 | 对标 AWS IAM Access Analyzer | 核心能力 |
| :--- | :--- | :--- |
| `findings` | **Access Findings** | 无需预设红线与实体库，静态提炼满足 Coverage / Irreducibility / Minimality 的极小正面 Findings 清单；支持 `--export-ceiling` 与 `--export-trace` |
| `check-no-new-access` | **`CheckNoNewAccess`** | 遍历全量 `RequestEnv` 对比候选策略与历史基线或导出红线，输出四分类关系与经 `Authorizer` 重放核验的具象反例 |
| `check-access-not-granted` | **`CheckAccessNotGranted`** | 验证策略集与禁用目标严格不相交，支持 `--access` 策略文件模式与 `--when` 内联条件模式（可配 `--action`）对 SA 过近似项做定点核实 |
| `validate-policy` | **`ValidatePolicy`** | 合并 `ValidationMode::Strict` 类型校验与 6 类 SMT 语义缺陷检查，输出策略 `@id` 注解、校验告警与可复现反例 |

---

## 为什么在官方 Cedar 工具之上还需要 `cedar-owl`？

官方 Cedar 生态已提供优秀的底层组件，各自覆盖特定环节；`cedar-owl` 将这些原语提升为面向安全工程的端到端静态分析工作流：

| 工具 / 组件 | 覆盖范围 | `cedar-owl` 补齐的关键能力 |
| :--- | :--- | :--- |
| `cedar validate` | 语法解析与 `ValidationMode::Strict` 静态类型检查 | 无法检出类型合法策略中的语义缺陷：64 位 `Long` 溢出异常、单亲层级矛盾死规则、被覆盖/重复 permit 以及全局 `forbid` 局部遮蔽 |
| `cedar-policy` `tpe` | 面向已知具体主体的类型感知部分求值 | 依赖内存实体快照与已知主体，无法覆盖未实例化主体或无限 IP / 字符串 / 数值空间 |
| `cedar-policy-symcc` | Lean 证明的符号编译器与单环境 `implies` / `disjoint` 布尔原语 | 要求用户先手工写出红线才能调 `implies`；缺少 SA 摸底引擎、跨环境聚合、单亲公理注入与可视化工具 |
| **`cedar-owl`** | **端到端静态权限分析与 CI/CD 门禁** | 实现 **Stratified Abstraction** 无红线摸底、解决 **Cedar 多群组 DAG 谓词格分列**、统一注入经核验的单亲互斥公理、对含 Cedar v4 `tags` 的每条反例做 `Authorizer` 强制重放，并配套零构建交互可视化器 `visualizer/index.html` |

### 核心机制

1. **Stratified Abstraction 静态权限摸底**：直接从 `permit` 与 `forbid` 交织的策略集中提炼满足 Coverage（不漏报）、Irreducibility（不可约）与 Minimality（极小）的正面 Findings 清单（CAV 2020 Theorem 1）。单条 Finding 允许轻微安全过近似，疑点子集交给 `check-access-not-granted --when` 做精确 SMT 判定。
2. **Cedar 多群组 DAG 谓词格分列**：Cedar 允许主体同时属于多个群组，形成 DAG 结构并破坏 SA 算法的树状偏序前提。`PredicateLatticeBuilder` 自动把多归属群组拆分为独立的**极性感知单子节点布尔维度**，保持 BFS 早停有效，规避双子节点完备划分引发的 `2^N` 叶子爆炸（详见 [docs/boolean_lattice_options_explained.md](docs/boolean_lattice_options_explained.md)）。
3. **经核验的单亲互斥公理**：当业务中某容器类型严格满足单亲归属（例如多租户场景下的 `Tenant`），在 `single_parent_types` 中声明其全限定类型名后，引擎先核验无环与直连条件，再向 SMT 注入互斥公理并在四个子命令中全局一致生效。

---

## 系统架构

系统划分为四层，授权语义与 SMT 编码完全复用官方形式化验证组件，自研层专注算法构造、多环境编排与可视化输出：

```mermaid
flowchart TB
    subgraph L1["第 1 层：产品能力层（CLI 子命令与可视化器）"]
        F["findings (Access Findings / --export-ceiling / --export-trace)"]
        N["check-no-new-access (CheckNoNewAccess)"]
        G["check-access-not-granted (CheckAccessNotGranted)"]
        V["validate-policy (ValidatePolicy)"]
        VIS["visualizer/index.html（纯前端 SA 轨迹与谓词格交互可视化）"]
    end

    subgraph L2["第 2 层：算法与多环境编排层（cedar-owl 自研）"]
        SA["src/sa.rs: PredicateLatticeBuilder + AccessSummary BFS 引擎"]
        CK["src/checks.rs: 跨环境蕴涵分类与不相交守卫编排"]
        VA["src/validate.rs: 严格类型校验 + 6 类 SMT 语义检查"]
    end

    subgraph L3["第 3 层：官方形式化验证与授权原语层"]
        CP["cedar-policy = 4.15.0（解析、严格校验与 Authorizer 反例重放）"]
        CPC["cedar-policy-core = 4.15.0（核心 AST 条件与常量提取）"]
        SYM["cedar-policy-symcc = 0.9.1（统一封装于 src/solver.rs）"]
    end

    subgraph L4["第 4 层：SMT 求解器层"]
        CVC["本地 cvc5 (>= 1.0.5，实测 1.4.2) 启用 --tlimit-per"]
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

| 层级 | 组件 | 来源 | 职责 |
| :--- | :--- | :--- | :--- |
| 1 | `findings` / `check-no-new-access` / `check-access-not-granted` / `validate-policy` | 自研 CLI | 对标 AWS IAM Access Analyzer 的四项命令行能力，统一退出码（`0` / `1` / `2`）与 `text` / `json` 输出 |
| 1 | `visualizer/index.html` | 自研前端 | 零构建单文件可视化页面，直接加载 `--export-trace` JSON 展示多维谓词格、BFS 剪枝步骤与 Findings 覆盖范围 |
| 2 | `src/sa.rs` | 自研 | 归一化任意 Cedar v4 Schema（标量、Cedar v4 `getTag` 标签、IPv4/IPv6 CIDR、`duration`/`decimal`/嵌套记录、多群组 DAG），按 `RequestEnv` 分治执行 SA BFS 引擎 |
| 2 | `src/checks.rs` | 自研 | 跨环境双向蕴涵聚合四分类（`check-no-new-access`）与整文件 / 内联 `--when` 不相交校验（`check-access-not-granted`） |
| 2 | `src/validate.rs` | 自研 | 短路严格类型错误（不启动 `cvc5`），再串联 6 类 SMT 语义缺陷检测并附带 `@id` 注解与非致命警告 |
| 3 | `cedar-policy = 4.15.0`、`cedar-policy-core = 4.15.0` | AWS 官方 | 策略与 Schema 解析、`ValidationMode::Strict` 校验、核心 AST 遍历与 `Authorizer::is_authorized` 反例强制重放（含实体 `tags`） |
| 3 | `cedar-policy-symcc = 0.9.1` | AWS 官方 | 经 Lean 4 证明正确性的符号编译器（`CompiledSchema`、`CompiledPolicySet`、`_opt` 验证原语），封装于 `src/solver.rs` |
| 4 | `cvc5` | cvc5 官方 | 本地长驻 SMT 求解器，通过 `--tlimit-per` 对单次查询限时并配合 `kill_on_drop(true)` 防止进程泄漏 |

> **版本约束说明**：`cedar-policy-symcc 0.9.1` 以 `=` 锁定 `cedar-policy` 与 `cedar-policy-core` 为 `4.15.0`，升级时需三者成对升级。

---

## 环境准备与快速构建

### 依赖要求

1. **Rust >= 1.85**（项目采用 `edition = "2024"`）。
2. **本地 `cvc5` 可执行文件（`>= 1.0.5`，实测 `1.4.2`）**。
   Homebrew 目前未收录 `cvc5` formula，请从 [cvc5 GitHub Releases](https://github.com/cvc5/cvc5/releases) 下载对应平台的静态包（如 `cvc5-macOS-arm64-static.zip` 或 `cvc5-Linux-x86_64-static.zip`），解压后把 `cvc5` 放入 `PATH`：

   ```bash
   mkdir -p "$HOME/.local/bin"
   install -m 0755 cvc5-dist/*/bin/cvc5 "$HOME/.local/bin/cvc5"
   export PATH="$HOME/.local/bin:$PATH"
   cvc5 --version
   ```

   程序按严格四级优先级定位 `cvc5`：配置文件 `cvc5_path` -> 非空环境变量 `CVC5` -> `PATH` 查找 -> 固定回退路径 `/opt/homebrew/bin/cvc5`。

### 构建与测试

```bash
cargo build --release
cargo test --all-targets
```

---

## 快速上手（Quick Start）

几秒内跑通 CAV 2020 Fig. 1 经典分析闭环：

```bash
# 1. 静态摸底，同时导出 Cedar 红线策略与 SA 执行轨迹 JSON
cedar-owl findings \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --export-ceiling ceiling.cedar \
  --export-trace trace.json

# 2. 对过近似子集 {vpc-b, o-2} 做定点排雷 -> EXIT=0 (PASS：确认实际被拒)
cedar-owl check-access-not-granted \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --when 'context.src_vpc == "vpc-b" && principal.org_id == "o-2"'

# 3. 以导出红线作为基线检验策略未扩权 -> EXIT=0 (PASS)
cedar-owl check-no-new-access \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --existing ceiling.cedar \
  --new tests/fixtures/cav2020_fig1/policies.cedar
```

或直接一键运行仓库内置的三套企业级高复杂度案例：

```bash
bash examples/run_all.sh
```

---

## CLI 子命令参考

### 全局参数与退出码契约

以下参数适用于全部四个子命令：

| 参数 | 说明 |
| :--- | :--- |
| `--schema <FILE>` | Cedar Schema 文件路径（`.cedarschema` 或 `.json`），必填 |
| `--config <FILE>` | 可选分析配置 JSON 文件（详见[配置项参考](#配置项参考--config)） |
| `--format <text\|json>` | 输出格式，默认 `text`；`json` 输出结构化报告 |

**统一退出码（可直接接入 CI/CD 门禁）**：
- `0`：检查通过（无新增权限 / 禁用权限未授予 / 策略无缺陷 / Findings 汇总完成）
- `1`：检出风险（存在权限扩大 / 禁用访问可达 / 存在校验或语义缺陷）
- `2`：参数错误、I/O 异常、Cedar 语法错误、未链接模板（`?principal` / `?resource`）、配置非法或求解器异常

### 1. `findings` — 静态权限范围发现

执行 SA 算法，输出每个 `RequestEnv` 的极小不可约正面 Findings 清单。

- `--policy <FILE>`：目标 Cedar 策略文件（`.cedar`）。
- `--export-ceiling <FILE>`：将 Findings 固化为标准 Cedar 红线策略文件，供 `check-no-new-access --existing` 持续守护权限边界。
- `--export-trace <FILE>`：导出完整的 `SaTraceReport` JSON（维度谓词格、单亲公理、状态空间规模、逐轮 BFS `Reduce(sigma)` 剪枝轨迹与最终 Findings），可直接加载至 `visualizer/index.html`。

```bash
cedar-owl findings \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --export-ceiling ceiling.cedar \
  --export-trace trace.json \
  --format json
```

### 2. `check-no-new-access` — 无新增访问检查与红线门禁

在全量 `RequestEnv` 上比对候选策略 `--new <FILE>` 与基线 `--existing <FILE>`（可为历史版本策略或 `--export-ceiling` 导出的红线），输出四分类结论：`Equivalent`、`LessPermissive`、`MorePermissive`、`Incomparable`。只要新策略放行了任意一条基线拒绝的请求，即返回退出码 `1` 并附带经 `Authorizer` 重放验证的反例（完整保留 Cedar v4 实体 `tags`）。

```bash
cedar-owl check-no-new-access \
  --schema tests/fixtures/zelkova_s3_exam/schema.cedarschema \
  --existing tests/fixtures/zelkova_s3_exam/policy_x.cedar \
  --new tests/fixtures/zelkova_s3_exam/policy_y.cedar
```

### 3. `check-access-not-granted` — 禁用权限核验与过近似定点排雷

校验目标策略集 `--policy <FILE>` 与指定访问目标严格不相交，提供两种互斥输入模式：

- **策略文件模式（`--access <FILE>`）**：传入描述高危禁用访问的 Cedar 策略文件，验证其与 `--policy` 交集为空。
- **内联条件模式（`--when <EXPR>`，可选 `--action <ACTION_UID>`）**：直接传入 Cedar 布尔条件表达式，专门用于对 SA 过近似 Finding 内的具体子集做定点排雷；在异构 Schema 下自动过滤类型不适用的 `RequestEnv`。

```bash
# 策略文件模式（--access）
cedar-owl check-access-not-granted \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
  --access examples/01_ai_agent_mcp_gateway/forbidden_guardrails.cedar

# 内联条件模式（--when，可搭配 --action）
cedar-owl check-access-not-granted \
  --schema tests/fixtures/cav2020_fig1/schema.cedarschema \
  --policy tests/fixtures/cav2020_fig1/policies.cedar \
  --when 'context.src_vpc == "vpc-b" && principal.org_id == "o-2"'
```

存在可达通行请求时输出反例并以退出码 `1` 结束；完全隔离时返回退出码 `0`。

### 4. `validate-policy` — 单策略集语法与语义缺陷诊断

先执行 `ValidationMode::Strict` 严格类型检查（失败即以退出码 `1` 短路输出 `ValidationError` 报告，不启动 `cvc5`），通过后串联 6 类 SMT 语义检查。报告自动展示规则 `@id("...")` 注解、非致命校验警告与可重放反例。

```bash
cedar-owl validate-policy \
  --schema tests/fixtures/lint_defects/schema.cedarschema \
  --policy tests/fixtures/lint_defects/forbid_override.cedar
```

| 检出类别 | 说明 |
| :--- | :--- |
| `ValidationError` | 策略语法合法，但未通过 `ValidationMode::Strict` 校验（类型不匹配、未知实体/动作、属性拼写错误、可选属性未守卫） |
| `RuntimeError` | 静态类型合法，但运行期会触发求值错误（如 64 位 `Long` 加减乘/取反溢出、`datetime`/`duration` 溢出） |
| `AlwaysDenies` | 策略集在全请求空间恒拒绝 |
| `AlwaysAllows` | 策略集在某个环境下无条件放行全部请求 |
| `ImpossibleCondition` | 单条策略条件永假（死代码，包含在 `single_parent_types` 单亲公理下产生的矛盾） |
| `ShadowedPermit` | 净贡献为零的失效或冗余 `permit`（被 `forbid` 封死或被更宽泛/重复的 `permit` 覆盖；完全重复时保留首条代表元，仅标记副本） |
| `ForbidOverride` | 业务 `permit` 授予的访问被 `forbid` 规则局部遮蔽，给出被截断的具体反例 |

Cedar 语法解析失败或包含未链接模板（`?principal` / `?resource`）时，以退出码 `2` 直接失败。

---

## 交互式可视化器（`visualizer/index.html`）

项目内置零构建、零后端依赖的纯前端交互式可视化器 [`visualizer/index.html`](visualizer/index.html)：

1. 导出任意策略集的 SA 执行轨迹：
   ```bash
   cedar-owl findings \
     --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
     --config examples/01_ai_agent_mcp_gateway/config.json \
     --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
     --export-trace gateway_trace.json
   ```
2. 直接使用浏览器打开 [`visualizer/index.html`](visualizer/index.html)（双击或在终端执行 `open visualizer/index.html`）。
3. 浏览内置样例或载入 `gateway_trace.json`，交互查看每个 `RequestEnv` 的多维谓词格（`scalar`、`cidr`、`single_parent`、`boolean`）、单亲公理、逐步 BFS `Reduce(sigma)` 展开与剪枝过程以及最终 Findings 覆盖边界。

---

## 企业级可运行案例（`examples/`）

`examples/` 目录内置 3 套贴近真实生产工程的 Cedar v4 案例，完整说明见 [examples/README.md](examples/README.md)：

| 案例目录 | 场景看点 | 演练流程 |
| :--- | :--- | :--- |
| [`examples/01_ai_agent_mcp_gateway/`](examples/01_ai_agent_mcp_gateway/) | 双命名空间多租户 AI Agent 与 MCP 工具网关；单亲 `Tenant` + 多角色 DAG；Cedar v4 资源 `tags`（`sensitivity`、`region`）；IPv4/IPv6 三层 CIDR、`duration` 窗口、`decimal` 风控分、可选 `approval_ticket`；12 条交织规则 | `findings`（红线与轨迹导出）、`check-no-new-access`（等价重构 `EXIT=0` vs 越权 PR 含 `tags` 反例 `EXIT=1`）、`check-access-not-granted --access` 红线守卫 |
| [`examples/02_cloud_datalake_gitops/`](examples/02_cloud_datalake_gitops/) | 金融云数据湖（`FinLake::Core`）；三层 IPv4/IPv6 CIDR 包含树（`10.0.0.0/8` -> `10.32.0.0/12` -> `10.32.99.0/24`）；S3 通配路径（`like "s3://fin-prod-*/pii/*"`）；跨境 `jurisdiction` 标签；多群组重叠 | 完整 GitOps 四步闭环：`findings --export-ceiling` -> `--when` 定点排查过近似子集 -> `check-no-new-access` 校验日常合规 PR（`EXIT=0`）与拦截跨区越权 PR（`EXIT=1`） |
| [`examples/03_policy_defect_clinic/`](examples/03_policy_defect_clinic/) | 企业计费平台 Schema 下 100% 通过 `cedar validate` 但潜伏 4 类语义缺陷的策略靶场（全量带 `@id` 注解） | `validate-policy` 一次性检出 `RuntimeError`（整数溢出）、`ImpossibleCondition`（单亲 `Tenant` 矛盾）、`ShadowedPermit`（重复保留代表元 + 吞并冗余）、`ForbidOverride`（`EXIT=1`），并验证修复版 `clean_remediated.cedar`（`EXIT=0`） |

一键运行全部 14 项实测校验：

```bash
bash examples/run_all.sh
# 可选：指定输出目录，保留导出的红线策略与供 visualizer/index.html 消费的 trace JSON
CEDAR_OWL_OUT_DIR=./showcase-out bash examples/run_all.sh
```

---

## 配置项参考（`--config`）

通过 `--config config.json` 传入可选 JSON 配置。引擎启用严格字段检查（`deny_unknown_fields`）：出现未知字段、`solver_timeout_ms: 0` 或未匹配 Schema 全限定类型的 `single_parent_types` 时，均报错并以退出码 `2` 结束。

```json
{
  "single_parent_types": ["AgentPlatform::Identity::Tenant"],
  "max_dims": 8,
  "max_queries": 512,
  "solver_timeout_ms": 60000
}
```

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `focus_dims` | 全部维度 | 关注维度白名单；白名单之外的维度固定为 `TOP` 不展开 |
| `single_parent_types` | `[]` | 填写**父容器实体的全限定类型名**（例如 `["AgentPlatform::Identity::Tenant"]`）。经 Schema 核验无环且直连后注入 SMT 互斥公理，在四个子命令中全局生效 |
| `max_dims` | `8` | 单个 `RequestEnv` 允许展开的最大维度数，超出触发维度爆炸护栏 |
| `max_queries` | `512` | 单次 `AccessSummary` 的最大 SMT 查询次数；达到上限后剩余节点以粗粒度过近似 Finding 输出，保持 Coverage 不漏报 |
| `solver_timeout_ms` | `60000` | 单次 SMT 查询超时（毫秒，必须 `>= 1`），映射为 `cvc5 --tlimit-per` |
| `cvc5_path` | 自动定位 | `cvc5` 可执行文件路径，在四级定位优先级中居首 |

---

## 架构文档与社区导航

- [docs/product_decisions.md](docs/product_decisions.md)：产品边界、命令收敛、社区能力对比与关键 ADR 记录
- [docs/architecture_and_research.md](docs/architecture_and_research.md)：生态调研、Stratified Abstraction 算法规范与工程架构设计
- [docs/boolean_lattice_options_explained.md](docs/boolean_lattice_options_explained.md)：多群组 DAG 极性感知谓词格建模与 `2^N` 爆炸分析
- [docs/symcc_integration_notes.md](docs/symcc_integration_notes.md)：`cedar-policy-symcc` API 集成细节与 `cvc5 --tlimit-per` 超时实测笔记
- [examples/README.md](examples/README.md)：三套企业级可运行案例详解与 `examples/run_all.sh` 说明
- [tests/fixtures/README.md](tests/fixtures/README.md)：基准测试夹具集说明（CAV 2020 Fig. 1、Zelkova、DAG、CIDR、缺陷样例）
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)
