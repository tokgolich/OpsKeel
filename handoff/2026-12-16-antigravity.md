# 2026-12-16｜antigravity 交接日志

## 16:18 会话 1
- **任务**：按用户（Lead）指令将项目 AI 协作规范从 `2026-12-07` 增量升级至 `2026-12-13`（RepoKeel v2.10.0，治理等级：`Parallel`，OSS 模式：`tracked`）
- **改动文件**：`AGENTS.md`、`docs/AGENT-PROTOCOL.md`、`.gitignore`、`HANDOFF.md`、`tmp/`（本地忽略目录，未入库）
- **具体内容**：
  - 升级 `AGENTS.md` 文首为 `框架版本：2026-12-13｜治理等级：Parallel｜OSS 模式：tracked`，来源更新为 `RepoKeel`；保留项目全部既有定制规则，增量补齐 `claim.py` / `task.py new`、防死锁回退、Conventional Commits、A 档 `spec.py` 规格驱动与设计确认门禁、测试与 CI 合并门禁、运维类文档按需启用、以及 `Parallel` 档 DoD 权限边界。
  - 升级 `docs/AGENT-PROTOCOL.md` 至 `2026-12-13`，增量补齐防死锁回退、并发多实例身份格式（`#<id>`）、`claim.py` / `task.py new`、禁止 `git commit-tree` 绕过与冲突处理、审查 3 轮收口及既有问题不阻断规则。
  - 补建缺失的 `tmp/` 目录并按 `tracked` 模式增量追加 `.gitignore` 规则；同步更新 `HANDOFF.md` 最后更新与交接索引（共 9 条，未触动已敲定决策与在途任务）。
- **已验证**：运行 `validate.py` 核验：`AGENTS.md` 132 行（≤ 200）、`docs/AGENT-PROTOCOL.md` 55 行（≤ 80）、`CLAUDE.md`/`GEMINI.md` 软链正常、`tracked` 模式未忽略规范与源码、日志无删除行、无遗留已合并 worktree、无告警。
- **未验证 / 风险**：`validate.py` 仍报告既有的在途任务 `write_scope` 重叠（`T005`/`T006` 共享 `Cargo.lock`；`T006` 与依赖其的 `T007` 共享 `crates/opskeel-audit/`），属既有状态，待 `T005`/`T006` 合并后自然消除；发版前置检查 `release.json` 待首次发版前按需补充。
- **下一步**：由用户确认是否将本次规范升级改动提交至 `main`，随后继续推进 `T005`/`T006`/`T010` 复查与合并。
- **需 Lead 决策**：无

## 16:24 会话 1 补充（Claude 独立审查与修订）
- **独立审查**：由 Claude Code（Anthropic，跨厂商只读副本）完成审核，结论为**通过（可合并）**，0 高风险、4 中风险、4 低风险，另列 3 条既有问题（不阻断）。
- **表述更正（补充说明前段）**：
  - 前段“无告警”仅指 `validate.py` 的 `warnings: []`；因存在既有在途任务卡 `write_scope` 重叠错误，`validate.py` 整体 `ok` 为 `false`。
  - `T010` 在 `main` 上当前状态为 `claimed`（尚在设计/待推进阶段），并非已交复查。
- **本轮采纳修订**：
  - `AGENTS.md`：A 档门禁补齐无脚本手动回退（写 `docs/` 并由用户在文档或任务卡记录确认）并注明已启动的 T010 沿用旧流程；测试门禁明确 CI 建成前以 3.1 节本地全量命令通过并留存记录为准；明确 `Reviewer ≠ Worker` 按去掉 `#<id>` 后的主体名比较。
  - `docs/AGENT-PROTOCOL.md`：复查退回标准修正为「验收条件未满足或存在高风险项时退回」，消除与第 8 节冲突；明确 `#<id>` 仅区分并发租约与归属，判定复查人时按主体名比较，且日志文件名中 `#` 改写为 `-`（避免 Markdown 链接锚点截断）。
  - `.gitignore`：清理两个空注释标题并移除会跨层匹配源码的宽泛 `build/`（保留原有根目录 `/build/`）。
  - `HANDOFF.md`：按协作协议记入 3 条既有待办（T005/T006/T010 状态与租约核对、看板 T010 补登、`README.md` 过时文案择机更新）；本次仍不动公开 `README.md`。
- **已验证**：复跑 `validate.py`（`AGENTS.md` 132 行、`docs/AGENT-PROTOCOL.md` 55 行、`CLAUDE.md`/`GEMINI.md` 软链正常、`tracked` 模式与源码防忽略正常、`warnings: []`、`log_deletions: []`、`handoff_index_count: 9`，仅保留既有在途任务卡 `write_scope` 重叠错误）及全部文档相对链接检查（0 断裂），按用户指示提交至 `main`。

## 16:59 会话 1 补充 2（收口合并 T010 / T006 / T005、清理全部遗留分支与全仓终检）
- **任务**：按用户（Lead）明确决议，依次收口合并 `T010`、`T006`、`T005` 三个历史遗留分支并清理对应 worktree/分支，经验反哺登记至 RepoKeel 待办，同步 OpsKeel 活文档/规范/看板并恢复全仓严格校验全绿。
- **RepoKeel 经验反哺**：向 `../RepoKeel/HANDOFF.md` 待办写入 4 条符合其边界冻结决策 #5 的底座待办（`validate.py` 依赖下游卡与锁文件误报、模板与规范补漏、`bootstrap.py` `.gitignore` 瑕疵、活跃 worktree 下主干重构防护），RepoKeel `validate.py --strict` 已验证全绿且公开工作树零污染。
- **三个遗留分支收口与清理**：
  - **T010**（合并至 `main` `00157bf`）：同步 `main`、修正 `docs/frontend-shell.md` 两处 `OpsWard → OpsKeel` 标题与链接、记录用户批准第 7 节范围并置 `done`，已删 `.worktrees/T010` 与 `agent/codex/T010`。
  - **T006**（合并至 `main` `7ac3d0c`）：同步 `main` 迁至 `crates/opskeel-audit/`、按用户确认将哈希标签改 `opskeel-audit/v1`，先写失败测试复现并修复 `store.rs` 链首 `seq <= 0` 漏检，因 Claude 5 小时限额已满经用户授权切由 Codex CLI 独立只读复审通过（0 必改项），置 `done` 合并后已删 `.worktrees/T006` 与 `agent/claude-subagent/T006`（`T007` 已解锁）。
  - **T005**（合并至 `main` `1960f51`）：同步 `main` 迁至 `crates/opskeel-risk/`，按用户确认 5 项边界/依赖决议并先写失败测试复现修复三项退回问题（嵌套查询行锁、未知 Shell 命令升 L3、`OFFSET`/`LIMIT ALL` 限行），经 Codex CLI 独立只读复审通过并采纳其非阻断建议（`is_finite_limit_expr` 收紧为静态非负整数字面量，防范 SQLite `LIMIT (0 - 1)`，golden 扩至 147 条），置 `done` 合并后已删 `.worktrees/T005` 与 `agent/claude-subagent/T005`。
- **顺手修补**：修复全仓测试期间抓到的 `crates/opskeel-audit/tests/audit_store.rs` 1/256 偶发失败（原 `'ff' || substr(...)` 当随机哈希以 `ff` 开头时未改变原值，改为 `CASE WHEN substr(..., 1, 2) = 'ff' THEN '00' ELSE 'ff' END` 确保必改）。
- **DoD 同步**：更新 `AGENTS.md`（补风险回归集测试命令、登记 `docs/frontend-shell.md`、补活跃 worktree 下主干重构与锁文件约定）与 `HANDOFF.md`（同步当前阶段、新增决策 17～19、更新目录与任务总览、索引保持 10 条）。
- **已验证**：`main` 全仓实跑 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`（0 告警）、`cargo test --workspace`（102/102 通过，含 `opskeel-risk` 147 条 golden 用例）、`cargo run -p xtask -- check-deps`（15 成员）、`validate.py --strict`（`ok: true`，0 告警 0 错误，`task_scope_overlaps: []`、`handoff_index_count: 10`）、全部文档相对链接 0 断裂；`git worktree list` 仅剩主工作区、`git branch -a` 仅剩 `main`。（本次未改动前端源码，`app/node_modules` 未安装故未运行前端 typecheck/build。）

## 18:55 会话 1 补充 3（三方评审复盘、ADR-001 / ADR-002 终审定稿与全仓文档同步）
- **任务**：按用户（Lead）要求，在暂不写业务代码的前提下，结合三方独立评审（本机分析、`agy` Opus 5.5、Claude Code Opus 5.5）与用户拍板的方向开关，编写并经三轮跨模型只读复审定稿 `ADR-001` 与 `ADR-002`，并同步修订共享契约、开源规划、路线图、产品设计、前端框架设计、`AGENTS.md` 与 `HANDOFF.md`。
- **独立复审与用户终审拍板**：
  - **第一轮复审（Codex CLI）**：抓出 2 项高风险（`sudo` 降级误伤敏感路径读取、ADR-002 审批先于预览顺序倒置），已全部修正。
  - **第二轮复审（Claude Code，因 Codex 额度用尽至 12-19 经用户授权切换）**：抓出 9 中 + 5 低问题（理由码对齐 `privilege_escalation`、提权表覆盖全包装器、`DbSession` 内 `SAVEPOINT`、PTY 默认仅录 stdout 与故障冻结终止、alpha 与 T010 9 入口外壳对齐、契约/开源规划缺口等），已全部吸收。
  - **第三轮终审（`agy` Claude Opus 5.5 High，经用户授权 480s 超时重跑通过）**：抓出 9 中 + 7 低问题（提权表 `+1` 兜底与 `poweroff`/`stop sshd`/`kill -9 1`/`iptables -F`/`sudo -E` 非只读等 L4 锁死、精确 `golden.json` 目标用例、环境标签仅人工桌面端可改、`TunnelSession` 仅限人工与 `127.0.0.1` 默认、只追加 `session_started`/`session_closed` 审计、AI↔PTY 禁一键回车执行与截屏脱敏、沙箱快照限显式 `dev`/`test`、v0.3 MCP Client 契约前置等）。
  - **用户 3 项终审拍板**：① 生产/未标注 L4 硬拒绝仅管离散 `invoke`，人工交互终端 PTY 为受控例外；② 接受非生产自动主体 `sudo systemctl restart` 改 L3（默认需审批），并新增非生产显式「无人值守免审批模式」（限 `dev`/`test`/策略允许的 `staging`、L0–L3、全程审计标 `unattended`、可一键中止，严禁用于 `prod`/未标注或 L4）；③ 将宿主机本地终端标签移出 `v0.1-beta` 留待 `v0.4+` 另写安全 ADR 评审。
- **改动文件（零业务代码改动）**：
  - 新增：`docs/20261216-adr-001-safety-rules-and-preview.md`、`docs/20261216-adr-002-session-model-and-terminal-boundary.md`（均标 `已确认`）。
  - 同步修订：`docs/20261212-capability-policy-contract.md`、`OSS-PLAN.md`、`docs/product-roadmap.md`（v2）、`docs/design.md`（v0.3）、`docs/frontend-shell.md`、`AGENTS.md`、`HANDOFF.md`（决策 #1/#6/#7/#17/#19 同步并新增 #20，交接索引保持 10 条）。
- **已验证**：已实跑全仓 10 份核心文档相对链接检查（0 断裂、0 残留 `待终审`/`拟修订` 标记）、`git diff --check`（通过）、`git diff --numstat -- handoff/`（0 删除行）与 `validate.py --strict`（`ok: true`，0 告警 0 错误，`AGENTS.md` 132 行、`handoff_index_count: 10`）；全程零业务代码改动，准备提交至 `main`。
- **下一步**：路线与文档全面落盘，待用户决定进入编码实现——建议从已解锁的 `T007`（审计链头外部锚点）或按 `v0.1-alpha` 拆卡（`opskeel-risk` 按 ADR-001 调整 + `opskeel-vault` / `opskeel-policy` + 桌面外壳）启动。
- **需 Lead 决策**：确认下一步优先拆卡启动的代码任务范围。
