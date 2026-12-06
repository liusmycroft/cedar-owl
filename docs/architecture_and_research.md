# Cedar Access Analyzer 调研报告与架构规范（基于 Stratified Abstraction）

> **文档定位**：本文档沉淀 AWS Cedar 静态策略分析生态的完整调研记录、现有开源方案与 Stratified Abstraction (SA) 算法的深度对比，以及 cedar-owl 的工程架构与算法规范。项目基于 **SA 算法（CAV 2020）** 与官方 SMT 引擎 **`cedar-policy-symcc`**，构建功能对标 **AWS IAM Access Analyzer** 的开源 Cedar 分析器。

## 1. 核心结论

1. **底层 SMT 引擎已官方开源，但 SA 算法在 Cedar 生态仍属空白**：AWS Cedar 官方已开源形式化验证的符号编译器 [cedar-policy-symcc](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md)（基于 CVC5），直接支持策略等价性、包含关系、互斥性及反例生成；在本项目启动时，官方和社区**均未**将 IAM Access Analyzer 核心的 **Stratified Abstraction（分层谓词抽象）** 算法实现到 Cedar 上。
2. **现有开源方案无法替代 SA**：现有工具中，[cedar-policy](https://docs.rs/cedar-policy) 的 `tpe`（类型感知部分求值）只能针对已知具体实体筛选资源；[Cedar Analysis CLI](https://aws.amazon.com/blogs/opensource/introducing-cedar-analysis-open-source-tools-for-verifying-authorization-policies/) 只能排查策略内部死代码/冲突；`cedar-policy-symcc` 的 `check_implies` 则要求用户先人工猜出“红线（ceiling）”才能检验是否越界。它们都无法像 SA 那样，无需预设红线、直接将复杂 `permit`/`forbid` 策略总结为“到底谁有访问权限”的正面极小清单。
3. **最佳工程架构是“SA + `symcc` 组合”**：在 Cedar 上复现 SA 只需要以 `cedar-policy-symcc` 作为 `CanAccess` Oracle，前置一个**谓词格自动构造器（Predicate Lattice Builder）**解决 Cedar DAG 非树状偏序问题，再与 `check_implies` 联动形成“SA 摸底发现 → 固化为 `ceiling` 红线 → CI/CD 持续防劣化”的完整闭环，无需重写 SMT 编码器。

## 2. 调研记录：AWS Cedar 官方与社区分析生态现状

### 2.1 五大核心能力对标 IAM Access Analyzer

| 目标能力 | IAM Access Analyzer 对应功能 | Cedar 官方/社区开源现状 | 现有开源项目与参考实现 |
| :--- | :--- | :--- | :--- |
| **比较两个权限谁更大** | `CheckNoNewAccess` | **官方原生支持**（数学完备，无误报） | [cedar-policy-symcc](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md)（`check_implies`、`check_equivalent`）、[cedar-policy-cli](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-cli/CHANGELOG.md) 的 `symcc` 子命令 |
| **改完 Policy 后权限变大还是变小** | CI/CD 策略变更审查 | **官方原生支持**，可输出具体反例请求 | [Cedar Analysis CLI](https://aws.amazon.com/blogs/opensource/introducing-cedar-analysis-open-source-tools-for-verifying-authorization-policies/)（四分类：`Equivalent` / `More Permissive` / `Less Permissive` / `Incomparable`） |
| **静态分析出策略权限范围（Who has access）** | External / Resource Access Findings（SA 算法） | **开源空白**（无现成 SA 摘要器；仅有部分求值与红线校验） | 替代手段：[cedar-policy `tpe`](https://docs.rs/cedar-policy) / [k9securityio/cedar-py #107](https://github.com/k9securityio/cedar-py/issues/107)（`tpe_authorize`）、`check_implies(candidate, ceiling)` |
| **识别高危权限 / 隐式提权路径** | `CheckAccessNotGranted` + 100+ 安全规则 | **仅有底层原语与早期实验项目**，无通用业务规则库 | 原语：`check_always_allows` / `check_disjoint`；社区实验：[luxas/cedar-woodpecker](https://github.com/luxas/cedar-woodpecker)（隐式权限与提权路径推导）；托管闭源参考：[Amazon Bedrock AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html) |
| **根据审计日志生成最小权限集合** | Policy Generation（基于 CloudTrail） | **开源空白**（Cedar 无统一日志规范） | 日志参考：[OCSF 99001](https://github.com/aws-samples/sample-cedar-agentic-ai-authorization)、[`cedar_decisions.jsonl`](https://github.com/aws-samples/sample-Agentic-Ai-Data-Operations)；相近方向为验证器驱动合成：[AutoCedar](https://github.com/neselab/cedar-synthesis-engine)、[RAISE](https://arxiv.org/pdf/2609.33796) |

### 2.2 关键开源组件与能力明细

* **`cedar-policy-symcc`（官方 Rust Crate）**：[GitHub README](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-symcc/README.md) / [docs.rs](https://docs.rs/cedar-policy-symcc/latest/cedar_policy_symcc/)。将 Cedar 策略与 Schema 编译为 SMT-LIB，调用本地 `cvc5` 求解器，且翻译正确性已在 [cedar-spec/cedar-lean](https://github.com/cedar-policy/cedar-spec/blob/main/cedar-lean/README.md) 中通过 Lean 形式化证明。暴露核心 API：
  * 策略集级：`check_implies`、`check_equivalent`、`check_disjoint`、`check_always_allows`、`check_always_denies`、`check_never_errors`，以及带反例生成的 `check_*_with_counterexample`（返回合成的 `request` 与 `entities`）。0.9.1 中上述旧签名已废弃，推荐 `_opt` 变体，详见 `docs/symcc_integration_notes.md`。
  * 底层可复用对象：`CompiledPolicySet`、`CompiledSchema`、`symcc::term`、`WellFormedAsserts`（可在不重复编译策略的前提下构造自定义 SMT 断言）。
* **`Cedar Analysis CLI` & `cedar-policy-cli`**：[官方博客](https://aws.amazon.com/blogs/opensource/introducing-cedar-analysis-open-source-tools-for-verifying-authorization-policies/) 与 [CLI Changelog](https://github.com/cedar-policy/cedar/blob/main/cedar-policy-cli/CHANGELOG.md)。内置策略集四分类对比，以及单策略集四类缺陷检测（`Shadowed Permits`、`Impossible Conditions`、`Forbid Overrides`、`Complete Denials`）。官方仓库 [cedar-policy/cedar-for-agents](https://github.com/cedar-policy/cedar-for-agents) 中的 `cedar-analysis-mcp-server` 已将分析能力封装为 MCP Server。
* **`cedar-policy` 的 `tpe`（Type-Aware Partial Evaluation）**：[docs.rs/cedar-policy](https://docs.rs/cedar-policy) 明确推荐以 `tpe` 替代老版 `partial-eval`。老版 `is_authorized_partial` 将未知资源替换为非法语法节点 `unknown(...)`，无法转成标准 PST；新版 `tpe` 强制结合 Schema 保留标准 `Var(Resource)`，输出 100% 合法的残余策略（Residual Policies），供下游翻译为 SQL `WHERE` 条件或由 `PolicySet::query_resource` 在内存实体集上扫描（Python 生态见 [k9securityio/cedar-py #107](https://github.com/k9securityio/cedar-py/issues/107)）。
* **社区与托管服务参考**：
  * [luxas/cedar-woodpecker](https://github.com/luxas/cedar-woodpecker)：Cedar 维护者 Lucas Käldström 开发的实验工具，走 Symbolic Cedar Evaluator + DNF 化简路线，用于推导隐式权限与提权攻击路径，并原型化了支持 Schema `@semantics` 注解的 `cedar lint`。
  * [Amazon Bedrock AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html)（闭源托管）：在策略创建阶段用自动推理拦截 `Overly Permissive`（如无 `when` 条件的宽泛 `permit`）与 `Always Denies`（实测见 [AgentCore Memory FGAC](https://zenn.dev/fusic/articles/147127bf4b6742) 与 [AgentCore Policy GA](https://zenn.dev/taketaka1986/articles/2026-03-07-bedrock-agentcore-policy-ga?locale=en)）。
  * [neselab/cedar-synthesis-engine (AutoCedar)](https://github.com/neselab/cedar-synthesis-engine)（论文 [arXiv:2607.03656](https://arxiv.org/html/2607.03656v1)）：落地了 `cedar symcc implies --policies1 <candidate> --policies2 <ceiling>` 的 CEGIS 验证循环，证明候选策略满足 Safety 上界。

## 3. 深度对比：同一示例看清开源方案局限与 SA 价值

### 3.1 统一测试策略（改写自 CAV 2020 论文 Fig. 1）

```cedar
// 规则 1：允许来自 vpc-a 或 vpc-b 的请求
permit(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-a" || context.src_vpc == "vpc-b" };

// 规则 2：允许组织 o-2 的请求
permit(principal, action == Action::"read", resource)
when { principal.org_id == "o-2" };

// 规则 3：禁止来自 vpc-b 但组织不是 o-1 的请求
forbid(principal, action == Action::"read", resource)
when { context.src_vpc == "vpc-b" && principal.org_id != "o-1" };
```

### 3.2 四种方案在同一策略上的输出对比

| 方案 | 输入要求 | 在上述 3 条策略上的实际输出 | 核心局限 / 优势 |
| :--- | :--- | :--- | :--- |
| **`tpe` / `query_resource`** | 必须指定具体 `principal` 与内存实体集 | 若固定 `Alice (o-1)`，仅能判断 `Alice` 可读内存中的哪些资源 | **局限**：服务于运行时业务查询，无法覆盖未实例化的未知外部主体（如任意 `o-999`） |
| **Cedar Analysis 单策略冲突检查** | 策略集 `P` + Schema | 报 **0 个问题**（3 条规则均有生效场景，无死代码或全覆盖） | **局限**：无废规则不蕴含安全，无法暴露“任意组织走 `vpc-a` 均可读”的漏洞 |
| **`symcc` (`check_implies(P, ceiling)`)** | 策略集 `P` + **人工预写红线 `ceiling`** | 若用户猜红线为 `org_id in {o-1, o-2}`，返回 `false` + 单条反例 `{vpc-a, o-999}` | **局限**：高度依赖用户“问对问题”（盲人摸象），不知道还藏了多少种其他绕过路径 |
| **Stratified Abstraction (SA)** | 策略集 `P` + 抽象维度 `K = {src_vpc, org_id}` | 直接输出 **3 条正面 Findings**：1. `src_vpc == "vpc-a", org_id == 任意`；2. `src_vpc == 任意, org_id == "o-2"`；3. `src_vpc == "vpc-b", org_id == "o-1"` | **优势**：无需预猜红线、无需实体库，一眼暴露第 1 条越权漏洞，且数学保证 Sound（无隐藏入口） |

### 3.3 SA 算法的能力边界

| 问题类型 | SA 能否直接解决 | 说明 |
| :--- | :---: | :--- |
| 静态总结全局访问范围（不依赖具体实体库） | ✅ 能 | SMT 符号求解覆盖无限请求空间 |
| 消除复杂 `permit`/`forbid` 纠缠，避免“盲人摸象” | ✅ 能 | 全局联合求解，将布尔校验转为正面清单总结 |
| 判断某项允许的访问在业务上是否属于“高危/提权” | ❌ 不能单独解决 | 需叠加自定义高危规则库、人工审查或提权图分析 |
| 从运行时访问日志自动生成最小权限策略 | ❌ 不能 | SA 是纯静态策略总结算法，不消费运行日志 |

## 4. 核心算法规范：Stratified Abstraction (CAV 2020)

参考论文：Backes et al., *Stratified Abstraction of Access Control Policies* (CAV 2020, [Amazon Science](https://www.amazon.science/publications/stratified-abstraction-of-access-control-policies))。

### 4.1 形式化定义与核心前提

* **请求（Request）**：`r` 是从维度键集合 `K = {k_1, ..., k_n}` 到取值域 `V_k` 的映射。
* **策略语义（Denotation）**：`γ(p) = { r | p(r) = True }`。
* **谓词格与树状偏序前提（§3.1 强约束）**：对每个维度 `k ∈ K`，谓词集合 `Φ_k` 必须包含顶元素 `TOP`，且对任意 `φ1, φ2 ∈ Φ_k` 满足：`φ1 <= φ2 或 φ2 <= φ1 或 γ(φ1) ∩ γ(φ2) = ∅`。
  即任意两个谓词要么是上下级包含关系，要么彻底互斥（不能半重叠），从而保证 `Φ_k` 构成一棵树，可以唯一定义直接子节点集合（immediately dominates）：`idom(φ) = { φ' | φ' < φ 且不存在 φ'' 使 φ' < φ'' < φ }`。
* **Finding**：`σ: K -> Φ`，其语义为 `γ(σ) = { r | 对所有 k ∈ K，r(k) ∈ γ(σ(k)) }`。若对所有 `k` 均有 `σ(k) <= σ'(k)`，记作 `σ ⊑ σ'`。

### 4.2 三大数学保证（Theorem 1）

算法输出的 Findings 集合 `Σ = AccessSummary(p)` 同时满足：
1. **Coverage（Sound / 不漏报）**：`γ(p) ⊆ γ(Σ)`。只要审计员确认每条 Finding 都安全，整份策略就一定安全。
2. **Irreducibility（Precise / 不可约）**：每条 `σ ∈ Σ` 都至少包含一个被策略 `p` 允许、且**不被其任何更细子节点覆盖**的请求（`γ(Reduce(σ)) ∩ γ(p) != ∅`）。
3. **Minimality（Compact / 极小）**：`Σ` 中不存在任何冗余项（移除任意一条都会严格缩小覆盖范围）。

> **实现注意（过近似特性）**：论文 §2.1 Footnote 1 指出，单条 Finding 允许轻微过近似。例如上述例子中的 Finding 2（`org_id == "o-2", src_vpc == 任意`）实际上包含了被 `forbid` 拦掉的 `{vpc-b, o-2}`，但这不影响 Soundness。若需精准核查某条 Finding 下的特定子集是否真能通行，应调用 `check-access-not-granted --when` 做定点查询（底层为 `symcc` 的 `check_disjoint`）。

### 4.3 核心算法伪代码（论文 Fig. 4）

```python
# 1. Access Oracle: 判断是否存在同时满足 policy p 与 finding σ 的合法请求
def CanAccess(p: PolicySet, sigma: Finding) -> bool:
    # 返回 True 当且仅当 γ(sigma) ∩ γ(p) != ∅
    ...

# 2. Reduce: 扣掉所有直接子节点覆盖的空间，只保留当前层“独有”的剩余空间
def ReducePred(phi: Predicate) -> Formula:
    children = idom(phi)
    return phi & (~children[0]) & ... & (~children[m-1])

def Reduce(sigma: Finding) -> Formula:
    return And(ReducePred(sigma[k]) for k in K)

# 3. Refine: 逐维度向下展开一层直接子节点
def Refine(sigma: Finding) -> list[Finding]:
    return [sigma.with_updated(k, phi_child) for k in K for phi_child in idom(sigma[k])]

# 4. AccessSummary: BFS 工作队列主循环（保证从粗到细遍历）
def AccessSummary(p: PolicySet) -> list[Finding]:
    sigma_top = {k: TOP for k in K}
    wkl = Queue([sigma_top])
    visited = {sigma_top}
    res = []

    while not wkl.empty():
        sigma = wkl.dequeue()
        if any(refines(sigma, r) for r in res):
            continue
        if CanAccess(p, Reduce(sigma)):
            res.append(sigma)
        else:
            for sigma_next in Refine(sigma):
                if sigma_next not in visited and not any(refines(sigma_next, r) for r in res):
                    visited.add(sigma_next)
                    wkl.enqueue(sigma_next)
    return res
```

> **论文实测参考（§4）**：在真实复杂 IAM 策略集上，SA 算法的中位 SMT 查询数仅为总状态空间的 22%，单条 Finding 耗时中位值低于 430ms。

## 5. cedar-owl 工程架构设计

### 5.1 系统整体架构与闭环

核心引擎采用 **Rust** 实现（直接复用 `cedar-policy` 与 `cedar-policy-symcc` crate，避免跨语言序列化开销），对外提供 CLI 与 Rust Library。

```mermaid
flowchart TB
    subgraph Inputs["输入层"]
        P["Cedar PolicySet P（及可选 P_old / P_ceiling）"]
        S["Cedar Schema"]
        CFG["分析配置（关注维度 / 单亲公理 / 维度预算）"]
    end

    subgraph Pre["前置层：Predicate Lattice Builder"]
        EXT["AST/PST 常量与条件提取器"]
        CLS["维度分类器：标量→2层树；CIDR→前缀树；Group/Set→独立布尔维度"]
        BUD["维度爆炸检查与按 Action 切分"]
    end

    subgraph Core["核心分析引擎（对标 IAM Access Analyzer）"]
        SA["findings - AccessSummary（SA）静态权限范围 Findings"]
        DIFF["check-no-new-access - 策略变更对比与红线校验"]
        GUARD["check-access-not-granted - 未授予指定访问与定点核实"]
        LINT["validate-policy - 单策略集语法与语义缺陷检查"]
    end

    subgraph Oracle["底层 SMT 求解器"]
        SYM["cedar-policy-symcc（CompiledPolicySet + CVC5）"]
    end

    P & S & CFG --> EXT --> CLS --> BUD
    BUD --> SA
    P & S --> DIFF & GUARD & LINT
    SA & DIFF & GUARD & LINT --> SYM
    SA -->|"审核后固化为 ceiling"| DIFF
    SA -->|"对过近似 Finding 定点核实"| GUARD
```

### 5.2 关键工程实现细节与避坑指南

#### ① 用 `cedar-policy-symcc` 实现 `CanAccess(p, Reduce(σ))`
* **快速原型路径（零底层 SMT 代码）**：将 `Reduce(σ)` 渲染为一条仅含对应 `when` 条件的临时 Cedar `permit` 掩码策略 `P_reduce(σ)`，调用 `CedarSymCompiler::check_disjoint`（0.9.1 推荐 `check_disjoint_opt`）。当结果为 `false`（两者存在公共允许请求）时，`CanAccess` 返回 `true`。
* **高性能生产路径**：避免每轮 BFS 重复编译主策略集 `P`。利用 [cedar-policy-symcc](https://docs.rs/cedar-policy-symcc/latest/cedar_policy_symcc/) 暴露的 `CompiledPolicySet` 与 `CompiledSchema` 预先编译一次 `P`，并在求解器会话中增量追加 `Reduce(σ)` 对应的 `symcc::term` 断言（或使用 CVC5 的 `push`/`pop` 增量上下文）。
* **按 `RequestEnv` 分治**：Cedar 的 `symcc` 按 `(PrincipalType, Action, ResourceType)` 三元组（即 `schema.request_envs()`）分别求解。SA 主循环按每个 `RequestEnv` 独立运行，既天然并行化，又能大幅缩小单个 `RequestEnv` 下实际相关的策略子集和维度数。

#### ② Predicate Lattice Builder（解决 Cedar DAG 非树状偏序的核心）
用户 Schema 含有多选 `Group`（DAG）时，前置构造器按以下规则**自动将任意 Cedar Schema 归一化为合法树状谓词格**，避免直接报错拒绝：

| Cedar 策略中出现的条件形式 | 自动映射策略 | 构造出的谓词树 `Φ_k` |
| :--- | :--- | :--- |
| 单值标量等值：`x == C1`, `x == C2`（String / Long / Enum / Entity 精确 ID） | 同字段归入一个维度 | 2 层树：`TOP -> { x == C1, x == C2, ... }` |
| IP 网段：`ip.isInRange(cidr)` | 同 IP 字段归入一个维度 | 按 CIDR 包含关系构造前缀树（大网段为父，子网段为子） |
| 布尔属性：`flag == true` / `flag` | 单维度 | Option A 极性感知单子节点 2 层树：正向出现取 `TOP -> { flag }`，仅负向出现取 `TOP -> { !flag }` |
| 实体层级：`principal in Group::"G1"`、`in Group::"G2"` | **默认拆分为独立布尔维度**（每个目标 Group 一个维度） | 维度 `k_G1`：正向出现取 `TOP -> { in G1 }`，仅负向出现取 `TOP -> { !(in G1) }`；维度 `k_G2` 同理 |
| 集合/模糊匹配：`tags.contains("a")`、`s like "*foo*"` | **默认拆分为独立布尔维度** | 维度 `k_i`：正向出现取 `TOP -> { pred_i }`，仅负向出现取 `TOP -> { !pred_i }` |

> 布尔/群组/集合维度统一采用 **Option A 极性感知单子节点二层树**：每个维度只挂策略关心方向的 1 个子节点，否定侧留在 `Reduce` 扣除中，从而保证顶层测试非空、早停有效，避免双子节点完备划分导致的 `2^n` 查询爆炸（推导与示例详见 `docs/boolean_lattice_options_explained.md`）。

> **关键陷阱（单亲约束不可轻信 Schema）**：Cedar Schema 中的 `entity User in [Org]` 仅约束类型合法性，**不约束基数**（SMT 求解器默认允许同一 `User` 同时 `in Org::"o-1"` 和 `in Org::"o-2"`）。只有用户在配置文件中显式声明 `Org` 具有互斥单亲公理（`single_parent_types`，且工程上同步把互斥公理注入 SMT）后，引擎才允许把不同父实体当作互斥兄弟节点放进同一个维度。

#### ③ 维度爆炸护栏（Performance Guardrail）
* 在启动 BFS 前计算各维度分支数并估算最大状态空间 `size = ∏ |Φ_k|`。
* 当维度数 `|K|` 超过预设阈值（默认 `max_dims = 8`）或 `size` 过大时：
  1. 优先过滤掉当前 `RequestEnv` 下未在策略中出现的无关维度；
  2. 支持用户通过配置显式指定关注的维度白名单（`focus_dims`，其余维度固定为 `TOP` 不展开）；
  3. 为单次 `AccessSummary` 提供最大 SMT 查询次数（`max_queries`）与超时保护（`solver_timeout_ms`），达到预算后把剩余未展开节点标记为“粗粒度过近似 Finding”（依然保持 Soundness）。

#### ④ 策略变更对比与红线校验（对标 `CheckNoNewAccess` / `CheckAccessNotGranted`）
利用 `check_implies` 两次调用实现完整变更矩阵：

| `check_implies(P_old, P_new)` | `check_implies(P_new, P_old)` | 判定结果 | 需附带的反例动作 |
| :---: | :---: | :--- | :--- |
| `true` | `true` | **Equivalent**（等价） | 无 |
| `true` | `false` | **More Permissive**（权限变大） | 调用 `check_implies_with_counterexample(P_new, P_old)` 输出新增越权样例 |
| `false` | `true` | **Less Permissive**（权限变小） | 调用 `check_implies_with_counterexample(P_old, P_new)` 输出被收紧样例 |
| `false` | `false` | **Incomparable**（互有增减） | 双向各输出至少 1 个反例 |

* **与 SA 联动（核心工作流）**：`findings --export-ceiling` 将用户审核通过的 SA Findings 自动转换为一条标准 Cedar `ceiling` 策略文件；后续 CI/CD 直接执行 `check-no-new-access --existing ceiling.cedar --new P_new`（即 `check_implies(P_new, ceiling)`）守住权限边界。红线校验与版本对比底层同构，统一由 `check-no-new-access` 的 `--existing` 基线承载。
* **定点核实（Eliminate Over-Approximation）**：`check-access-not-granted --when '<条件表达式>'` 针对某条 SA Finding 下的特定子条件（如 `context.src_vpc == "vpc-b" && principal.org_id == "o-2"`），调用 `check_disjoint` + 反例精确确认是否真有通行路径；可选 `--action` 将检查收窄到指定动作。

#### ⑤ 范围说明：审计日志 → 最小权限合成
基于运行时访问日志生成最小权限策略（对标 IAM Access Analyzer 的 Policy Generation）超出本项目范围：Cedar 生态缺乏统一云日志标准，且 SA 算法只消费策略与 Schema。社区若沿此方向扩展，可参考 [OCSF 99001](https://github.com/aws-samples/sample-cedar-agentic-ai-authorization) 日志格式与 [AutoCedar](https://github.com/neselab/cedar-synthesis-engine) 的“日志泛化 + `symcc` 验证 + 历史回放”思路。

## 6. 命令收敛与验收标准

### 6.1 早期草案命令与最终子命令的对应关系

早期设计稿曾拆分出 `summarize`、`diff`、`check-ceiling`、`check-disjoint`、`lint`、`probe` 等自拟命令。最终实现将命令严格收敛为 4 个标准子命令，与 AWS 公开 API 名称一一对应（决策记录见 `docs/product_decisions.md`）：

| 最终子命令 | 对标 AWS 能力 | 归并的早期草案命令 |
| :--- | :--- | :--- |
| `findings` | Access Findings | `summarize`（含 `--export-ceiling`） |
| `check-no-new-access` | `CheckNoNewAccess` | `diff`、`check-ceiling` |
| `check-access-not-granted` | `CheckAccessNotGranted` | `check-disjoint`、`probe`（收敛为 `--when` 模式） |
| `validate-policy` | `ValidatePolicy` | `lint` |

### 6.2 验收标准

* **SA 核心（`findings`）**：
  * 输入第 3.1 节的 3 条 Cedar 策略（论文 Fig. 1），程序在无需任何人工红线的前提下，**精确输出且仅输出**论文定义的 3 条 Findings。
  * 属性测试（Property-based Testing）：随机采样 1,000 个请求，验证 `is_authorized == Allow` 的请求 100% 落入 SA 输出的 Findings 并集中（Soundness 验证）。
  * 含多选 `Group`（同一 User 属于两个 Group）的 DAG 测试用例不漏报、不崩溃。
* **变更与守卫（`check-no-new-access` / `check-access-not-granted`）**：输出四分类结论与具体反例；红线基线与历史策略集统一走 `--existing`；`--when` 模式对过近似 Finding 的定点判定与 `Authorizer` 回放一致。
* **单策略集验证（`validate-policy`）**：覆盖 Shadowed / Impossible / ForbidOverride / AlwaysAllows / AlwaysDenies 等缺陷类别，每个失败项附带可由 `cedar-policy::Authorizer` 复现的真实反例。
* **CI/CD 门禁**：所有子命令支持统一非零退出码（`1` 检出风险、`2` 参数或运行错误），便于直接接入 GitHub Actions / GitLab CI。
* **性能护栏**：`CanAccess` 基于 `CompiledPolicySet` 预编译复用；按 `RequestEnv` 分治调度；`max_queries` 与超时降级保护输出粗粒度 Sound 节点。