# Changelog

本项目的所有显著变更记录于此文件。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.0] - 2026-12-04

首个公开版本。cedar-owl 基于 CAV 2020 论文的 Stratified Abstraction（SA）算法与官方形式化验证符号编译器 `cedar-policy-symcc 0.9.1`（cvc5 后端），1:1 对标 AWS IAM Access Analyzer 的四项静态分析能力。

### Added

- **`findings`**（对标 Access Findings）：执行 SA 算法，无需预设红线，静态总结策略的权限范围，输出满足 Coverage / Irreducibility / Minimality 的极小不可约正面 Findings 清单。
  - `--export-ceiling`：将 Findings 固化为一条 Cedar 红线策略，供 `check-no-new-access` 作为基线持续守护权限边界。
  - `--export-trace`：导出 SA 分析过程轨迹，供审计与调试回放。
- **`check-no-new-access`**（对标 `CheckNoNewAccess`）：比较新旧策略集，检出权限扩大并输出可由 `Authorizer` 复现的反例；`--existing` 同时接受历史策略集与红线策略两种基线。
- **`check-access-not-granted`**（对标 `CheckAccessNotGranted`）：验证策略集未授予指定访问，支持 `--access <FILE>` 策略文件模式与 `--when <EXPR>` 条件表达式模式（可搭配 `--action` 收窄动作），后者用于对 SA 过近似 Finding 做定点核实。
- **`validate-policy`**（对标 `ValidatePolicy`）：单策略集语法与语义缺陷检查，覆盖 `ValidationError`、`RuntimeError`、`AlwaysDenies`、`AlwaysAllows`、`ImpossibleCondition`、`ShadowedPermit`、`ForbidOverride` 七类检出项，均附带可复现反例。
- **交互式可视化器**：以交互页面展示谓词格、Findings 覆盖范围与分析轨迹。
- 统一 CLI 约定：`--schema` / `--config` / `--format <text|json>` 全局参数；退出码 `0` 通过、`1` 检出风险、`2` 参数或运行错误，可直接接入 CI/CD 门禁。
- 分析配置文件：`focus_dims`、`single_parent_types`（单亲互斥公理，四个子命令全局生效）、`max_dims`、`max_queries`、`solver_timeout_ms`、`cvc5_path`，启用严格字段检查。
- 谓词格自动构造器：标量等值树、CIDR 前缀树、实体层级与集合匹配自动拆分为独立布尔维度，极性感知单子节点建模支持早停。
- cvc5 四级定位（配置 `cvc5_path` → 环境变量 `CVC5` → `PATH` → 固定回退路径），长驻求解器采用 `--tlimit-per` 单查询限时。
- 基准测试夹具集：CAV 2020 Fig. 1、Zelkova S3 考试场景、多重继承 DAG、CIDR 层级、Linter 缺陷样例（见 `tests/fixtures/README.md`）。
- 社区标准文件：Apache-2.0 许可证、GitHub Actions CI（Linux / macOS 矩阵）、贡献指南、安全策略。
- 参考文档：架构与调研记录（`docs/architecture_and_research.md`）、symcc 集成技术笔记（`docs/symcc_integration_notes.md`）、布尔维度建模选项分析（`docs/boolean_lattice_options_explained.md`）、产品与架构决策记录（`docs/product_decisions.md`）。