# 多 Agent 协作协议（AGENT-PROTOCOL.md）

> 框架版本：2026-12-13｜治理等级：Parallel｜来源：全局技能 `RepoKeel`。本文件随仓库分发，未安装该技能的 Agent 以本文件为准。

## 1. 角色与防死锁回退
- **Lead**：用户。独占改写 `AGENTS.md`、`HANDOFF.md`、本文件、共享契约；负责拆任务、分配、合并。
- **Worker**：只做自己认领的任务，只写任务卡 `write_scope` 内的路径。
- **Reviewer**：与 Worker 不得为同一 Agent（按去掉 `#<id>` 后的主体名比较），按任务卡验收条件逐项勾选；单 Agent 或敏感白名单仅剩 1 个合规 Agent 时，由**用户本人**担任 Reviewer，禁止死锁。

## 2. 开工流程
1. 读 `AGENTS.md` → 本文件 → `HANDOFF.md` → 目标任务卡。
2. 建卡与认领（在主工作区、`main` 上）：Lead 建卡优先用 `task.py new`（自动编号并校验写入边界重叠、依赖与规格）。认领仅当 `owner` 为空或租约已过期（`review`/`blocked`/`done` 期间租约冻结，不算过期）；优先用 `claim.py` 原子认领（互斥锁 + 独立 `GIT_INDEX_FILE` 仅提交该单张卡 + `-c user.name`/`user.email`）。手动回退时先确认该卡无未提交改动 → 写入 Agent 名、`status: claimed`、租约（ISO 8601 带时区，+24h）→ 立即单独提交该卡 → `git log -1 --format=%an -- <卡>` 确认作者是自己，否则 `git checkout -- <卡>` 放弃。遇 `index.lock` 等待重试，不删锁。不能写 `.git` 的 Agent 由 Lead 分配。
3. Lead 建好分支与 worktree 后，卡的权威版本转到任务分支；状态改为 `in-progress`，在任务卡 `workspace` 指定的分支 / worktree 工作；交付物放业务目录或 `docs/`，不放 `tmp/`。

## 3. 写入边界
- 自己任务卡的进度/状态字段与自己的日志始终可写，无需列入 `write_scope`。
- 改任何文件前确认路径在自己的 `write_scope` 内；他人 scope 只读。
- 需要改他人或公共文件：在对方任务卡留言区写诉求 → 自己任务置 `blocked` → 等 Lead 处理。
- 共享契约（`docs/design.md` 第 3 节架构原则；T001 产出的契约文档锁定后亦属此类）只能提议，不能直接改。

## 4. 日志与交接
- 会话日志写 `handoff/YYYY-MM-DD-<agent>.md`（多实例名中 `#` 改写为 `-`，如 `codex-1`，避免 Markdown 链接误作锚点），只追加，不改他人日志。
- 每次会话结束：更新自己任务卡进度并续租；状态有变化时在任务卡标明，由 Lead 汇总进 `HANDOFF.md`。
- 放弃任务：清空 `owner`，写明已完成部分与未完成部分。
- 接续被中断的任务：先列出 `write_scope` 内现存文件与 `git status`，读前任日志；前任未入库产物默认不覆盖、不删除。
- 交 `review` 时不勾验收复选框（只由 Reviewer 勾），进入 `review` 后不再续租。

## 5. 隔离与合并
- 一任务一分支 `agent/<agent>/<任务号>`；并行时一任务一 `git worktree`，放项目内 `.worktrees/<任务号>/`（已被 `.gitignore` 忽略）。
- 只在自己的 worktree 里工作；在主工作区工作的 Agent 不读写 `.worktrees/`。
- Lead 合并后立即 `git worktree remove .worktrees/<任务号>` 并删除已合并分支，收尾时 `git worktree list` 只剩主工作区。
- 标准 Git 操作被环境或沙箱拦截时，**严禁 `git commit-tree` 等底层绕过**：保留改动不提交、任务置 `blocked`，由 Lead 以你的身份代为提交（同时指定 `-c user.name=<agent> -c user.email=<agent>@agents.local`，尾注 `Agent: <agent>`，并在任务卡注明）。
- 合并前同步主干并跑受影响测试，遇冲突立即停止（解决前禁 `git add -A`）；由 Lead 逐个串行合并；commit 一律 `git -c user.name=<agent> -c user.email=<agent>@agents.local commit`，尾注 `Agent: <agent>`。
- 不能写 `.git` 的 Agent 在主工作区只读，不留未提交改动，结论通过汇报交给 Lead；不在敏感名单内的 Agent 不认领 `sensitive` 任务。
- 日志一律追加写入，不得整文件重写；Lead 代提交前查 `git diff --numstat`，只追加文件有删除行即停。

## 6. 决策保护
- `HANDOFF.md` 中已敲定的决策不得直接改写或推翻；有新证据时先写 ADR（`docs/`），经用户确认后由 Lead 更新。

## 7. 阻塞与升级
- 同一问题连续失败 3 次、需求矛盾、需要越权改动、命中 A 档门禁或涉及扣费/真实数据库与服务器：立即停止，任务置 `blocked`，写明原因、已尝试方案与所需决策。`blocked` 期间租约冻结；Reviewer 退回不算失败。
- 接管过期任务沿用前任分支；前任半成品保留原文续写并在提交说明注明来源；前任已提交内容不合规时不改写，提醒 Reviewer。

## 7.5 复查流程
- Reviewer 在同一任务 worktree 中复查，只改验收复选框、复查结论、留言区与自己的日志，不改交付物。
- 通过：勾选并写结论（复查人、独立核验了什么），`status` 保持 `review` 交 Lead 合并；不通过：验收条件未满足或存在高风险项时退回（改回 `in-progress` 并在留言区逐条写理由），其余中、低风险项列为建议不阻断。再次复查只核验上轮退回项与修复回归，追加结论不覆盖上次。
- 审查收口与既有问题：同一需求独立审查连续 3 轮退回即停下交用户决定（缩小范围 / 登记已知限制 / 继续修）；改动前已存在且本次未加重的问题单列为「既有问题（不阻断）」，由 Lead 记入 `HANDOFF.md` 待办（规格明确要求修复的除外）。
- 返工可整体修订，进度记录逐条说明处理结果，留言区只追加简短回复。
- `sensitivity: sensitive` 的任务，Worker 与 Reviewer 都须在允许处理敏感数据的名单内；否则只复查非敏感产物并注明「未核验原件」。

## 8. 完成定义
- 验收条件全部勾选 + Reviewer（或防死锁回退下的用户本人）写下复查结论 + DoD 三项（活文档正文 / 规范入口 / 交接看板）核对完毕，才可置 `done`。

## 9. 身份
- 统一 Agent 名：`claude-code` / `claude-subagent`（claude-code 派出的子代理）/ `codex` / `gemini` / `cursor` / `antigravity`（并发多实例追加 `#<id>` 如 `codex#1`，仅用于区分租约与归属，判定复查人时按主体名比较，日志文件名写作 `codex-1`；新工具按同样风格命名后登记于此）。
