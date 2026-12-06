# 安全策略

## 支持版本

| 版本 | 支持状态 |
| :--- | :--- |
| 0.1.x | 接受安全修复 |

## 漏洞披露流程

如果你发现 cedar-owl 自身的安全漏洞（例如输出结论错误导致 CI 门禁放行越权策略、反例伪造、求解器进程处理缺陷），请按以下流程私密披露：

1. 优先使用 GitHub 仓库的 **Private Vulnerability Reporting**（Security 页 → Report a vulnerability）提交报告；该渠道对维护者之外的人不可见。
2. 报告请包含：受影响版本与平台、复现用的 Schema / 策略文件、期望结论与实际结论、影响评估。
3. 维护者确认后会协调修复与发布，并在发布说明中致谢报告者（除非报告者要求匿名）。

请在修复版本发布前避免公开漏洞细节。禁止在公开 Issue、Discussion 或 Pull Request 中直接披露可利用的漏洞信息。

依赖组件（`cedar-policy`、`cedar-policy-symcc`、`cvc5`）自身的漏洞请同时向对应上游项目报告；cedar-owl 会跟进升级受影响依赖。

## 静态分析的已知设计边界

以下行为属于设计内的能力边界，通常按普通 Issue 处理；如果你发现实际行为偏离本节描述（尤其是漏报），请按上文漏洞流程报告。

### 1. SA 单条 Finding 的安全过近似

`findings` 输出的 Findings 集合满足 Coverage（所有 Allow 请求都落入 Findings 并集，不漏报）、Irreducibility 与 Minimality（CAV 2020 论文 Theorem 1）。单条 Finding 允许轻微过近似：它可能把个别实际被 forbid 拒绝的请求也圈进覆盖范围（论文 §2.1）。因此"某条 Finding 覆盖了请求 r"不能推出"r 一定被允许"。对过近似 Finding 的精确判定请使用 `check-access-not-granted --when '<条件>'` 做定点核实，该命令基于 `check_disjoint`，结论精确。

### 2. `single_parent_types` 配置前提

Cedar Schema 的 `entity User in [Org]` 只约束类型合法性，求解器默认允许同一实体同时属于多个父实体。只有当业务保证"每个子实体至多属于一个该类型父实体"时，才应在配置文件的 `single_parent_types` 中声明该父类型；引擎核验后把单亲互斥公理注入 SMT，才允许把同类型父实体建模为互斥兄弟节点。在业务允许多亲的 Schema 上错误声明 `single_parent_types`，会使分析结果漏报，属于配置错误。未声明时引擎按独立布尔维度保守建模，保持不漏报。

### 3. 静态分析范围之外的能力

- **未链接模板**：含 `?principal` / `?resource` 占位符的未链接模板超出静态分析范围，程序按输入解析错误以退出码 `2` 失败。请先链接模板再分析。
- **基于运行时日志的策略生成**：cedar-owl 只消费策略与 Schema，全部结论在静态符号层面得出。IAM Access Analyzer 的 Policy Generation（基于 CloudTrail 审计日志生成最小权限策略）超出本项目范围。
- **业务高危语义**：`findings` 总结"谁有访问权限"，判断某项访问在业务上是否高危需要审计员结合规则库或人工审查完成。

### 4. 求解器超时与预算护栏

单次 SMT 查询超时（`solver_timeout_ms`，映射为 cvc5 `--tlimit-per`）返回 unknown，两类子命令的处理策略不同：

- **`findings`（安全降级）**：捕获求解器 unknown/超时后，把当前节点以标记 `approximate: true` 与 `truncated: true` 的粗粒度过近似 Finding 输出，正常退出（退出码 `0`）。达到 `max_queries` 上限后，剩余未展开节点同样以粗粒度过近似 Finding 输出。覆盖范围只增不减，仍保持不漏报；此时清单的精细度下降，审计员应对粗粒度项用 `check-access-not-granted --when` 做定点核实。
- **`check-no-new-access` / `check-access-not-granted` / `validate-policy`（失败关闭）**：这三个精确验证子命令不输出近似结论，unknown/超时按运行错误处理并以退出码 `2` 退出，避免在求解不完整时给出可能不可靠的精确判定。