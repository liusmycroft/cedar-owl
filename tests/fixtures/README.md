# cedar-owl — 基准测试夹具集

所有 `.cedarschema` / `.cedar` 均为 Cedar v4 语法（每条 `permit`/`forbid` 以 `;` 结尾），
已通过 cedar-policy 4.15（cedar-wasm）的解析、严格 Schema 校验（零警告）与 52 项
`isAuthorized` 语义探针验证。每组 `expected.json` 记录预期分析结果与可复现探针，
供 SA 引擎（AccessSummary）、`check-no-new-access` / `check-access-not-granted` 校验与
`validate-policy` 的自动化测试直接消费。

## 1. `cav2020_fig1/` — SA 核心验收（论文 Fig. 1）

来源：*Stratified Abstraction of Access Control Policies* (CAV 2020) Fig. 1 / §2.1；架构文档（`docs/architecture_and_research.md`）§3.1。

| 文件 | 说明 |
| :--- | :--- |
| `schema.cedarschema` | `User{org_id}`、`Resource`、`action "read"`（context 含 `src_vpc`） |
| `policies.cedar` | 2 条 permit + 1 条 forbid，精确对应论文 Fig. 1 |
| `expected.json` | 恰好 3 条极小不可约 Findings（vpc-a×⊤ / ⊤×o-2 / vpc-b×o-1）、过近似点 `{vpc-b, o-2}` 的 Deny 探针、维度格与基线方案对比 |

测试目的：`findings` 核心验收——无需人工红线精确输出且仅输出 3 条 Findings；验证 Coverage / Irreducibility / Minimality 与 `check-access-not-granted --when` 定点核实。

## 2. `zelkova_s3_exam/` — 变更对比四分类与红线基线（Zelkova Fig. 2 / Fig. 9）

来源：*Semantic-Based Automated Reasoning for AWS Access Policies using SMT* (Zelkova) Fig. 2、Fig. 3、Fig. 9、§V-A。

| 文件 | 说明 |
| :--- | :--- |
| `schema.cedarschema` | `User`、`Object{key}`、`getObject`/`putObject`/`listBucket`（context 含 `src_vpc`） |
| `policy_x.cedar` | Fig. 2a：students 读 Exam.pdf；tas 读 Exam.pdf 与 Answer.pdf |
| `policy_y.cedar` | Fig. 2b：`like "cs240/*"` 通配 permit + students 禁读 Answer.pdf 的 forbid |
| `ceiling_vpc.cedar` | Fig. 9：getObject 仅允许来自 `vpc-111bbb222`，其余动作不限 |
| `expected.json` | Y 相对 X 为 `MorePermissive`（X⇒Y 成立、Y⇒X 不成立）+ 新增越权反例；Y（及 X）违反 ceiling 的反例；forbid 优先探针 |

测试目的：`check-no-new-access` 的 `check_implies` 变更矩阵、红线基线门禁（`--existing ceiling_vpc.cedar`）与反例生成；通配符与 forbid 纠缠语义。

## 3. `dag_multi_group/` — 多重继承 DAG（单亲公理陷阱）

来源：架构文档 §5.2 ②、§6.2 验收标准。

| 文件 | 说明 |
| :--- | :--- |
| `schema.cedarschema` | `entity Group; entity User in [Group]; entity Doc;` |
| `policies.cedar` | 允许 `in eng` / `in partner`；forbid `in partner` unless `in nda_signed` |
| `expected.json` | 6 个用户成员组合探针（关键：eng+partner 双成员 carol 仍被 Deny）、Group 必须拆为独立布尔维度的格归一化规则 |

测试目的：同一 User 属于多个 Group 时不漏报、不崩溃；严禁把不同 Group 当互斥兄弟节点。

## 4. `cidr_hierarchy/` — CIDR 前缀树与 forbid 优先

来源：架构文档 §5.2 ②（CIDR→前缀树）、§4.1；Cedar `ipaddr` 扩展类型。

| 文件 | 说明 |
| :--- | :--- |
| `schema.cedarschema` | context 含 `src_ip: ipaddr` |
| `policies.cedar` | `isInRange(ip("10.0.0.0/8"))` permit + `isInRange(ip("10.1.0.0/16"))` forbid |
| `expected.json` | 9 个边界 IP 探针（含 /16 网络地址与广播地址）、唯一 Finding 挂在 /8 节点且 Reduce 扣除 /16、禁止输出的粗/细节点 |

测试目的：嵌套网段构成父子链而非互斥兄弟；forbid 优先于 permit；Reduce 语义正确。

## 5. `lint_defects/` — 单策略集缺陷样例

来源：架构文档 §5.1、§6.2（`validate-policy` 缺陷类别）。

| 文件 | 预期缺陷类别 |
| :--- | :--- |
| `schema.cedarschema` | 共享 Schema（`User{org_id, active}`、read/delete 动作） |
| `shadowed_permit.cedar` | `Shadowed`：permit 被无条件 forbid 完全遮蔽（死代码） |
| `impossible_condition.cedar` | `Impossible`：`src_vpc == "vpc-a" && src_vpc == "vpc-b"` 不可满足 |
| `forbid_override.cedar` | `ForbidOverride`：permit 表面授予 vpc-b，实际大部分被 forbid 削减 |
| `overly_permissive.cedar` | `AlwaysAllows` / PublicAccess：无限制 permit |
| `always_denies.cedar` | `AlwaysDenies`：仅含无条件 forbid，全空间拒绝 |
| `expected.json` | 每文件的主类别、可接受别名类别、违规策略下标与可复现 witness |

测试目的：`validate-policy` 各类缺陷检出，每个检出项附带可由 `Authorizer` 复现的真实反例。

## 使用约定

- `expected.json` 中 `TOP` / `⊤` 表示维度不约束（谓词格顶元素）；`*` 同义。
- `expected.json` 中探针里的实体（含 attrs/parents）与 `ipaddr` 取值（如 `"10.2.3.4"` 字符串）
  是**面向测试驱动器的可读描述格式**，需由测试辅助函数解析并构造
  `cedar_policy::Entities` 与 `Context`（例如将 IP 字符串转为 `ipaddr` 扩展值，
  或渲染为 `{"__extn": {"fn": "ip", "arg": "<addr>"}}` escape），
  该格式不能直接裸传给 `Entities::from_json_value`。
- SA Findings 断言均为“正面清单”语义：所有 Allow 请求必须落入 Findings 并集（Soundness），
  单条 Finding 允许轻微过近似（如 cav2020_fig1 F2），精确判定以 `probes` 为准。