# cedar-owl 交互式静态分析可视化工作台

`visualizer/index.html` 是一个单文件、零外部依赖、支持中英双语实时切换的静态分析可视化页面。页面内嵌的全部执行轨迹、极小 Findings、导出红线策略 `ceiling.cedar`、越权反例（含 Cedar v4 `tags`）与语义缺陷诊断报告均由真实 `cedar-owl` 引擎配合本地 `cvc5` 求解器执行生成。

## 快速打开

双击 `visualizer/index.html`（直接通过浏览器 `file://` 协议打开）即可离线运行，无需启动后端服务或连接外网 CDN。

也可在命令行中直接打开：

```bash
open visualizer/index.html
```

## 内置三大真实场景

1. **场景 1：多租户 AI Agent 与 MCP 工具安全网关（`Corp::Agent::Prod`）**
   - 包含多层命名空间（`Corp::Id` / `Corp::Agent::Prod`）、单亲租户 `Tenant` 互斥公理、多选角色 `Role` DAG（`researcher` / `fin_analyst` / `breakglass_oncall` / `dlp_cleared`）、Cedar v4 实体标签 `classification`、3 层 CIDR 包含树（`10.0.0.0/8 → 10.40.0.0/16 → 10.40.99.0/24`）与 15 分钟会话时效。
   - 支持在 8 个 `RequestEnv` 间切换，既包含静态预检 0 次查询直接跳过的 `(Agent, adminPurge, SecretVault)`，也包含 192 种状态经 SA 剪枝后仅用 39 次 CVC5 查询即收敛的核心环境 `(Agent, invokeTool, McpTool)`（节省 79.7%）。

2. **场景 2：金融云数据湖跨区合规与 GitOps 红线闭环（`FinLake::Data`）**
   - 突出展示 4 层深度 CIDR 包含树（`10.0.0.0/8 → 10.120.0.0/16 → 10.120.8.0/22 → 10.120.8.64/26`）、3 常量 `jurisdiction` 标量树与 S3 路径通配符 `like "s3://fin-prod-*/pii/*"` 的协同剪枝（160 状态 → 27 次查询，节省 83.1%）。
   - 贯通 `findings` 摸底 → `--export-ceiling` 导出红线 → `check-no-new-access` 的 `Incomparable` 双向反例门禁 → `validate-policy` 语义体检。

3. **场景 3：非树状多群组 DAG 算法对比实验室**
   - 围绕 4 个可重叠群组（`eng`、`partner`、`nda_signed`、`prod_approver`）与交织的 `permit` / `forbid unless` 策略，提供双模式逐步切换对比：
     - **模式 A**：`cedar-owl` 将每个群组拆为独立二层小树（状态空间 2<sup>4</sup> = 16，10 次查询精确收敛 2 条 Findings）；
     - **模式 B**：将重叠群组强塞进单棵多分支树的错误推演，直观展示缺少兄弟取反与无法表达 `&&` 交集如何丢掉 `nda_signed` 和 `prod_approver` 并捏造假权限。

## 四大交互页签

| 页签 | 对应 CLI 子命令 | 核心交互功能 |
| :--- | :--- | :--- |
| 权限范围发现 | `findings` | SA 分层抽象播放器（倍速播放、键盘 `←` / `→` / `Space` 控制、时间轴跳转）、同步高亮的维度谓词树、分色 `Reduce` 查询显微镜、实时待查队列 `wkl`、可点击跳转的 SVG 状态空间搜索图、实时 Findings 清单与导出 `ceiling.cedar` |
| 无新增访问校验 | `check-no-new-access` | 跨环境双向蕴含矩阵（覆盖 `Equivalent` / `LessPermissive` / `MorePermissive` / `Incomparable`）、新旧策略逐行差异、带 Cedar v4 `tags` 与 `Authorizer` 重放判决的反例透视镜 |
| 红线与过近似排雷 | `check-access-not-granted` | 支持从 `findings` 页签一键跳转，对过近似 Finding 内部子条件执行 `--when` 定点核实，同时覆盖 `--access` 红线策略校验与真实越权缺口反例 |
| 策略缺陷语义诊所 | `validate-policy` | 完整覆盖 7 类诊断类别（`ValidationError`、`RuntimeError`、`AlwaysDenies`、`AlwaysAllows`、`ImpossibleCondition`、`ShadowedPermit`、`ForbidOverride`），点击诊断卡片联动高亮源码中的 `@id` 规则并展示真实触发反例 |

## 使用 CLI 导出并导入自己的执行轨迹

可通过 `cedar-owl findings` 的 `--export-trace` 参数对任意 Cedar 策略集导出真实 SA 执行轨迹 JSON：

```bash
cedar-owl findings \
  --schema examples/01_ai_agent_mcp_gateway/schema.cedarschema \
  --policy examples/01_ai_agent_mcp_gateway/policies.cedar \
  --config examples/01_ai_agent_mcp_gateway/config.json \
  --export-trace trace.json \
  --export-ceiling ceiling.cedar \
  --format json
```

在浏览器打开 `visualizer/index.html` 后，支持两种方式加载本地 `trace.json`：

1. **一键点击导入**：点击页面顶部工具栏的 **「导入 Trace JSON / Import Trace JSON」** 按钮，选择本地 `.json` 轨迹文件。
2. **全页面拖拽加载**：将 `.json` 轨迹文件直接拖入浏览器窗口任意区域，释放后自动校验并解析加载（遇到非 JSON 或结构不合法的文件会弹出非阻塞错误提示条）。

导入成功后，页面会在顶部场景栏新增并切换至 `[已导入] <文件名>`（英文模式下为 `[Imported] <文件名>`），自动进入 **权限范围发现（`findings`）** 页签还原全部 `RequestEnv`、维度谓词树、单亲互斥公理、BFS 搜索步骤、状态空间搜索图、极小 Findings 与自动推导的 `ceiling.cedar` 预览；切换到其余三个页签时，页面会展示对应的 `check-no-new-access`、`check-access-not-granted`、`validate-policy` CLI 命令模板供一键复制。
