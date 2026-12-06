# cedar-owl 企业级可运行案例集（Showcases）

本目录提供 3 套贴近真实生产安全工程场景的可运行 Cedar v4 案例，覆盖 `cedar-owl` 的全部四项静态分析能力（`findings`、`check-no-new-access`、`check-access-not-granted`、`validate-policy`），以及 `--export-ceiling` 红线导出与 `--export-trace` 执行轨迹导出。

## 一键运行全部案例

在仓库根目录执行：

```bash
bash examples/run_all.sh
```

脚本优先调用已构建的 `./target/debug/cedar-owl`（或 `./target/release/cedar-owl`、环境变量 `CEDAR_OWL_BIN` 指定的路径），自动串联执行 3 套案例共 14 个验证步骤，并逐项断言真实退出码与关键输出。

如需保留导出的红线策略（`.cedar`）与 SA 轨迹（`.json`，可直接拖入 `visualizer/index.html` 查看交互式谓词格与 BFS 探索过程），可指定输出目录：

```bash
CEDAR_OWL_OUT_DIR=./showcase-out bash examples/run_all.sh
```

---

## 案例一：`01_ai_agent_mcp_gateway/` — 多租户 AI Agent 与 MCP 工具网关安全治理

### 业务场景与建模看点

模拟生产级 AI Agent 工具网关的跨命名空间授权治理：

- **双命名空间**：`AgentPlatform::Identity`（身份层）与 `AgentPlatform::Prod`（资源与动作层）。
- **单亲隔离 + 多群组 DAG**：主体 `AgentSession` 同时隶属于单亲 `Tenant`（在 `config.json` 中声明 `single_parent_types: ["AgentPlatform::Identity::Tenant"]`，由引擎向 SMT 注入互斥公理）与多归属 `Role` 群组（`researcher`、`ops_responder`、`human_approved`、`sandbox_quarantined`）。
- **异构资源与 Cedar v4 标签**：覆盖 `McpTool`、`CustomerDataset`、`SecretVault` 三类资源，均声明 `tags String`，通过 `resource.hasTag(...)` 与 `resource.getTag(...)` 匹配 `sensitivity`（密级）与 `region`（区域）。
- **复杂上下文**：出口 IPv4 三层 CIDR（办公网 `10.0.0.0/8` -> 生产区 `10.40.0.0/16` -> 高危隔离区 `10.40.99.0/24`）与 IPv6 三层 CIDR（`2001:db8::/32` -> `2001:db8:40::/48` -> `2001:db8:40:99::/64`）、`session_age: duration`（时间窗口 `toMinutes() <= 30`）、`risk_score: decimal`（风控阈值）、可选嵌套记录 `approval_ticket`。
- **12 条交织策略**：混合 RBAC 群组放行、ABAC 标签密级校验、隔离网段 `forbid` 与人工审批 `unless` 豁免。

### 文件清单

| 文件 | 作用 |
| :--- | :--- |
| `schema.cedarschema` | 双命名空间企业 Schema，含 `tags`、`ipaddr`、`duration`、`decimal` 与可选嵌套记录 |
| `config.json` | 声明 `single_parent_types: ["AgentPlatform::Identity::Tenant"]` |
| `policies.cedar` | 12 条带 `@id("...")` 注解的生产基线策略 |
| `candidate_safe_refactor.cedar` | 等价重构候选策略（拆分 IPv4/IPv6 析取、德摩根展开 `unless`、改写 `decimal` 比较） |
| `candidate_leaky_pr.cedar` | 误放宽 PR（漏掉 `readSecret` 人工审批且放开 `confidential` 标签，同时在 `invokeTool` 遗漏 IPv4 `/24` 隔离网段） |
| `forbidden_guardrails.cedar` | 安全团队红线策略文件（禁止高风控分、过期会话、`restricted` 机密读取及隔离网段访问） |

### 核心命令

```bash
# 1. 静态权限摸底 + 导出红线与可视化轨迹（4 个 RequestEnv 全部零截断收敛）
cedar-owl findings \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
  --export-ceiling /tmp/gateway_ceiling.cedar \
  --export-trace /tmp/gateway_trace.json

# 2. 验证等价重构未引入新权限 -> EXIT=0 (Equivalent)
cedar-owl check-no-new-access \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --existing examples/01_ai_agent_mcp_gateway/policies.cedar \
  --new examples/01_ai_agent_mcp_gateway/candidate_safe_refactor.cedar

# 3. 拦截越权 PR -> EXIT=1 (MorePermissive)，输出含 Cedar v4 tags 的可重放反例 Witness
cedar-owl check-no-new-access \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --existing examples/01_ai_agent_mcp_gateway/policies.cedar \
  --new examples/01_ai_agent_mcp_gateway/candidate_leaky_pr.cedar

# 4. 校验生产基线满足高危红线约束 -> EXIT=0 (PASS)
cedar-owl check-access-not-granted \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
  --access examples/01_ai_agent_mcp_gateway/forbidden_guardrails.cedar
```

---

## 案例二：`02_cloud_datalake_gitops/` — 金融云数据湖跨区合规与 GitOps 红线闭环

### 业务场景与建模看点

模拟金融云 Lakehouse（`FinLake::Core`）的跨区数据驻留治理与 GitOps 变更门禁闭环：

- **三层 CIDR 包含树**：IPv4 办公网 `10.0.0.0/8` -> 生产分析区 `10.32.0.0/12` -> DMZ 隔离段 `10.32.99.0/24`，叠加 IPv6 网段 `2001:db8::/32` -> `2001:db8:32::/48` -> `2001:db8:32:99::/64`。
- **对象存储路径通配符**：通过 `resource.path like "s3://fin-prod-*/pii/*"` 与 `s3://fin-prod-*/analytics/*` 区分敏感表与普通分析表。
- **跨境数据驻留标签**：利用 `resource.getTag("jurisdiction")` 隔离 `us`、`eu`、`apac` 管辖区数据，并对 EU 快照导出附加 TLS 校验要求。
- **多群组重叠（非单亲 DAG）**：`Analyst` 可同时属于 `quant_team`、`external_auditor`、`compliance_signed`。策略强制要求任何身兼 `external_auditor` 的分析师（哪怕同时在 `quant_team` 中）都必须持有 `compliance_signed` 才能访问。

### GitOps 四步闭环

```mermaid
flowchart LR
    S1["1. findings --export-ceiling: 静态提炼清单并固化红线"] --> S2["2. check-access-not-granted --when: 过近似子集定点排雷"]
    S2 --> S3["3. check-no-new-access (合规 PR): 落在红线内 EXIT=0"]
    S2 --> S4["4. check-no-new-access (越界 PR): 跨区放权拦截 EXIT=1"]
```

```bash
# 步骤 1：静态提炼权限范围，导出 Cedar 红线策略与 SA 轨迹
cedar-owl findings \
  --schema examples/02_cloud_datalake_gitops/schema.cedarschema \
  --config examples/02_cloud_datalake_gitops/config.json \
  --policy examples/02_cloud_datalake_gitops/policies.cedar \
  --export-ceiling /tmp/datalake_ceiling.cedar \
  --export-trace /tmp/datalake_trace.json

# 步骤 2a：对 F1（10.0.0.0/8 && quant_team）内的隔离网段 /24 子集定点排雷 -> EXIT=0 (PASS)
cedar-owl check-access-not-granted \
  --schema examples/02_cloud_datalake_gitops/schema.cedarschema \
  --config examples/02_cloud_datalake_gitops/config.json \
  --policy examples/02_cloud_datalake_gitops/policies.cedar \
  --action 'FinLake::Core::Action::"queryTable"' \
  --when 'context.src_ip.isInRange(ip("10.32.99.42/32")) && principal in FinLake::Core::Group::"quant_team"'

# 步骤 2b：对 F1 内的多群组重叠子集（quant_team + external_auditor 且无 compliance_signed）定点排雷 -> EXIT=0 (PASS)
cedar-owl check-access-not-granted \
  --schema examples/02_cloud_datalake_gitops/schema.cedarschema \
  --config examples/02_cloud_datalake_gitops/config.json \
  --policy examples/02_cloud_datalake_gitops/policies.cedar \
  --action 'FinLake::Core::Action::"queryTable"' \
  --when 'principal in FinLake::Core::Group::"quant_team" && principal in FinLake::Core::Group::"external_auditor" && !(principal in FinLake::Core::Group::"compliance_signed")'

# 步骤 3：校验日常收紧 PR 未突破导出红线 -> EXIT=0 (PASS / LessPermissive)
cedar-owl check-no-new-access \
  --schema examples/02_cloud_datalake_gitops/schema.cedarschema \
  --config examples/02_cloud_datalake_gitops/config.json \
  --existing /tmp/datalake_ceiling.cedar \
  --new examples/02_cloud_datalake_gitops/pr_safe_tightening.cedar

# 步骤 4：拦截私自放开 APAC 跨区导出的 PR -> EXIT=1 (FAIL)，给出含 jurisdiction="apac" 标签的反例
cedar-owl check-no-new-access \
  --schema examples/02_cloud_datalake_gitops/schema.cedarschema \
  --config examples/02_cloud_datalake_gitops/config.json \
  --existing /tmp/datalake_ceiling.cedar \
  --new examples/02_cloud_datalake_gitops/pr_crossborder_leak.cedar
```

---

## 案例三：`03_policy_defect_clinic/` — 复杂策略语义缺陷靶场

### 业务场景与建模看点

本案例中的 `defects_showcase.cedar` **100% 通过官方 `cedar validate`（`ValidationMode::Strict`）静态类型校验**，但暗藏 4 类会导致生产事故或策略腐化的语义缺陷。`cedar-owl validate-policy` 结合单亲公理、SMT 符号推理与 `Authorizer` 反例重放，一次性精准定位所有缺陷并输出 `@id("...")` 业务规则名：

| 检出类别 | 触发规则 `@id` | 缺陷成因与看点 |
| :--- | :--- | :--- |
| `RuntimeError` | `quota-adjustment-overflow-risk` | `monthly_quota + quota_delta` 与 `event_ts + 86400` 存在 64 位有符号整数溢出风险，给出真实 `i64::MIN + (-1)` 溢出反例 |
| `ImpossibleCondition` | `cross-tenant-migration-dead-rule` | 在单亲 `CloudClinic::Tenant` 公理下，主体无法同时归属 `tenant-prod` 与 `tenant-sandbox`，死代码永远无法匹配 |
| `ShadowedPermit` | `billing-read-duplicate-leftover`、`billing-read-legacy-subsumed` | 展示两类冗余：重复规则自动保留首条代表元 `billing-read-primary` 且仅标记副本；更窄的旧规则被完全吞并 |
| `ForbidOverride` | `partner-vpc-finance-view` | 业务侧放行规则被全局安全 `forbid`（冻结工作区或缺失 MFA）局部遮蔽，附带 `policy5=Allow, policies=Deny` 反例 |

### 核心命令

```bash
# 1. 诊出全部 4 类语义缺陷（5 条精确 Finding，带 @id 与反例）-> EXIT=1
cedar-owl validate-policy \
  --schema examples/03_policy_defect_clinic/schema.cedarschema \
  --config examples/03_policy_defect_clinic/config.json \
  --policy examples/03_policy_defect_clinic/defects_showcase.cedar

# 2. 验证修复后的洁净策略集 -> EXIT=0 (ValidatePolicy: PASS (0 findings))
cedar-owl validate-policy \
  --schema examples/03_policy_defect_clinic/schema.cedarschema \
  --config examples/03_policy_defect_clinic/config.json \
  --policy examples/03_policy_defect_clinic/clean_remediated.cedar
```
