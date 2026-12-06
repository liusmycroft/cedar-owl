# 贡献指南

感谢你对 cedar-owl 的关注。本文说明环境准备、本地验证流程与提交规范。

## 环境前置要求

- **Rust >= 1.85**（项目使用 `edition = "2024"`）。推荐通过 [rustup](https://rustup.rs) 安装稳定版工具链，并附带 `rustfmt` 与 `clippy` 组件。
- **本地 cvc5 可执行文件（>= 1.0.5，实测 1.4.2）**。Homebrew 没有 cvc5 formula，请从 [cvc5 GitHub releases](https://github.com/cvc5/cvc5/releases) 下载对应平台的静态二进制（Linux 选 `cvc5-Linux-x86_64-static.zip`，Apple Silicon macOS 选 `cvc5-macOS-arm64-static.zip`），解压后把 `bin/cvc5` 放入 `PATH`，例如：

  ```bash
  mkdir -p "$HOME/.local/bin"
  install -m 0755 cvc5-dist/*/bin/cvc5 "$HOME/.local/bin/cvc5"
  export PATH="$HOME/.local/bin:$PATH"
  cvc5 --version
  ```

  程序定位 cvc5 的优先级为：配置文件 `cvc5_path` 字段 → 环境变量 `CVC5`（非空）→ `PATH` 查找 → 固定回退路径 `/opt/homebrew/bin/cvc5`。

版本约束：`cedar-policy-symcc 0.9.1` 以 `=` 精确锁定 `cedar-policy` 与 `cedar-policy-core` 为 `4.15.0`。升级这三个依赖时必须成对升级，详见 `docs/symcc_integration_notes.md`。

## 本地开发验证

提交 Pull Request 前，请在本地依次执行以下四条命令，全部通过后再提交：

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings -D deprecated
cargo test --all-targets
cargo test --doc
```

CI 在 `ubuntu-latest` 与 `macos-latest` 上执行同样的检查，并额外执行 `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`。

## 新增测试用例规范

- 集成测试夹具放在 `tests/fixtures/<场景名>/` 目录下，包含 `schema.cedarschema`、一个或多个 `.cedar` 策略文件与 `expected.json`。格式约定见 `tests/fixtures/README.md`。
- 所有策略文件使用 Cedar v4 语法，每条 `permit` / `forbid` 以 `;` 结尾，并通过 `ValidationMode::Strict` 校验（零警告）。
- `expected.json` 记录预期分析结果与可复现探针：Findings 断言采用正面清单语义（所有 Allow 请求落入 Findings 并集），每个检出项附带可由 `cedar_policy::Authorizer` 复现的反例。
- 修复缺陷时先补一个能复现该缺陷的测试，再提交修复。涉及 SA 算法的改动需要同时验证 Soundness（随机采样请求全部落入 Findings 并集）。

## 代码风格约束

- 遵循 `rustfmt` 默认格式；`clippy` 在 `-D warnings -D deprecated` 下必须零告警。
- 新代码调用 symcc 时一律使用 `_opt` 系列 API 配合 `CompiledSchema` / `CompiledPolicySet` 预编译；`WellTypedPolicy` / `WellTypedPolicies` 及非 `_opt` 方法已废弃，禁止引入。
- 长驻求解器实例使用 `--tlimit-per` 限制单次查询耗时，禁止依赖 `LocalSolver::cvc5()` 默认的进程累计时限（原因见 `docs/symcc_integration_notes.md`）。
- 公开 API 补充文档注释；`cargo doc` 在 `-D warnings` 下必须通过。
- 中文文档使用清晰的主谓宾表达；Mermaid 图节点标签含括号或特殊字符时加英文双引号，标签内禁止 HTML 标签。

## 提交流程

1. Fork 仓库并创建特性分支。
2. 完成改动并通过上述本地验证。
3. 提交 Pull Request，描述改动动机、行为变化与测试覆盖；涉及 CLI 行为变化时同步更新 `README.md` 与 `CHANGELOG.md`。
4. 安全问题请走 `SECURITY.md` 中的私密披露流程，禁止在公开 Issue 中披露漏洞细节。

## 许可证

本项目采用 Apache License 2.0。你提交的贡献默认按同一许可证授权。