---
id: T016
title: "opskeel-risk 按 ADR-001 修订提权分级与只读排障白名单"
owner: antigravity
status: review
write_scope:
  - crates/opskeel-risk/
  - crates/opskeel-core/src/risk.rs
  - samples/risk/
  - docs/20261221-risk-adr001-regression.md
  - outputs/T016/
workspace: agent/<agent>/T016
depends_on: []
spec:
sensitivity: none
lease_until:
reviewer:
---

## 背景与目标
依据已确认的 [ADR-001](../docs/20261216-adr-001-safety-rules-and-preview.md)（§2.1、§2.2、§4）与已锁定[能力与策略契约](../docs/20261212-capability-policy-contract.md)（§6.2），将 `opskeel-risk` 中「`sudo` 对任意命令机械 +1」的旧逻辑修订为**按真实子命令与目标分级 + 清单外严格 `+1` 兜底**，并补齐高频只读排障白名单，消除生产正常运维误拦同时守住 L4 防线。

**实施范围**：
1. 提权包装器分级表（统一覆盖 `sudo` / `doas` / `pkexec` / `run0` / `su -c`，均附理由码 `privilege_escalation`）：
   - 普通非敏感只读加提权（如 `sudo tail /var/log/nginx/error.log`、`sudo ls /tmp`、`sudo nginx -t`）→ L1；
   - 敏感路径或不可静态确定路径读加提权（如 `sudo grep -r password /etc`）→ 最低 L2；直接读取凭据材料（`/etc/shadow`、`~/.ssh/id_*`、`*.key`、`*.pem` 等）→ 最低 L3；
   - 普通有界写加提权（如 `sudo cp app.conf app.conf.bak`）→ L3；
   - 限定可恢复应用服务控制与普通业务进程信号加提权（如 `sudo systemctl restart nginx`、`sudo kill -9 1234`）→ L3；
   - 必须锁死 L4 的高危组合：`sudo systemctl poweroff|reboot|halt`、`sudo systemctl stop|disable|mask sshd|ssh|network*|systemd-*|firewalld|ufw`、`sudo kill ... 1` / `kill -9 -1`、`sudo iptables -F`、`sudo -E` 叠加非只读、远程脚本（`curl ... | sudo bash`）、提权递归删（`sudo rm -rf ...`）、解释器执行脚本（`sudo bash ./deploy.sh` / `sudo python ...`）、`sudo docker run ...`、提权未知命令与交互提权（`sudo -i` / `sudo su`）；
   - 清单外一切提权组合一律走原等级 +1（上限 L4），零静默降级。
2. 只读排障白名单补齐与修补：补齐 `jstack`、`jstat`、`jcmd`（仅明确只读子命令）、`arthas`（只读模式）、只读 `nc -zv`（**严格排除** `jmap -histo:live` 及可写子命令）；修复 `nginx -T` 大小写区分（`-T` 输出完整配置不得与 `-t` 同判 L0）。
3. 同步更新 `crates/opskeel-core/src/risk.rs` 中 `privilege_escalation` 的文档注释（不改动枚举变体或序列化值）。
4. 更新回归用例集 `samples/risk/golden.json`（覆盖 ADR-001 §2.2 全部指定用例变化与新增守护用例，双指标守护漏拦率与误拦率），并按 `AGENTS.md` §3.5 在 `docs/20261221-risk-adr001-regression.md` 落盘修订前后回归对比结果。

**依赖约束**：不新增任何第三方依赖。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [x] 完成目标功能/交付物并实测验证（不修改 `write_scope` 以外的已有文件）
- [x] ADR-001 §2.1 全部 8 类提权规则及严格 `+1` 兜底均有测试覆盖（含 `c-sh-12`、`a-sh-12a`、`a-sh-12b`、`b-sh-44`、`b-sh-38`、`b-sh-43` 及新增 L4/凭据读守护用例）
- [x] 高频只读排障白名单补齐且 `jmap -histo:live` 等高危项被排除、`nginx -T` 不再被误判 L0
- [x] `docs/20261221-risk-adr001-regression.md` 记录修订前后 `golden.json` 回归对比（含用例数、升降级明细与零漏拦核验）
- [x] `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p opskeel-risk --test golden`、`cargo test --workspace`、`cargo run -p xtask -- check-deps` 全绿，摘要存入 `outputs/T016/acceptance-run.txt`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板）

## 进度记录（owner 追加）
- 2026-12-21｜antigravity｜初始化建卡，待认领。
- 2026-12-21｜antigravity｜在分支 `agent/antigravity/T016` 完成 ADR-001 §2.1/§2.2 实施与验证：① 按先复现后修复原则将 `samples/risk/golden.json` 扩充至 200 条并在旧代码复现 28 处不符；② 重构 `crates/opskeel-risk/`（`acc.rs`、`paths.rs`、`shell.rs`、`shell_cmds.rs`、`lib.rs`）落地 5 类提权包装器分级表 + 严格 `+1` 兜底 + 凭据材料读分级 + L4 锁死防线，补齐 `jstack`/`jstat`/`jcmd`/`arthas`/`nc -zv` 只读排障白名单（排除 `jmap -histo:live` 及可写/未知参数）并修复 `nginx -T` 大小写区分；③ 仅同步更新 `crates/opskeel-core/src/risk.rs` 中 `PrivilegeEscalation` 注释；④ 落盘 `docs/20261221-risk-adr001-regression.md` 回归对比与 `outputs/T016/acceptance-run.txt` 实跑记录，全套门禁（`fmt`/`clippy`/`golden` 200/200/`cargo test --workspace` 106 passed/`check-deps`）全绿。DoD 提议：请 Lead 合入后在 `HANDOFF.md` 刷新 T016 状态并酌情在 `AGENTS.md` §4.1 登记回归评测文档索引。
- 2026-12-21｜antigravity｜复审返工：修复 6 项绕过缺陷（`arthas -c` 拒绝 `\n`/`\r` 换行注入且 `logger` 改白名单拦截 `-l*`；`sudo --chroot`/`-R` 与 `su -s`/`--shell=` 锁死 L4；`service` 仅单参数 `-l`/`--status-all` 判只读并同步收紧 `kill -l`/`pg_ctl status`；`systemctl` 识别 `-qf`/`-af`/`-H...`/`-M...` 组合与粘连选项；`read_paths` 扫描组合短选项 `-rf<path>` 凭据路径；移出 `nginx -e` 与 `jstack -m` 出只读白名单），追加 12 条守护用例（`b-sh-97`～`b-sh-108`，复现 12/12 失败后修复），全套门禁复跑通过（`golden` 212/212、`cargo test --workspace` 106 passed）。

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
- 2026-12-21｜verifier-1（首轮退回 #26 → 复审通过 #30）｜首轮独立审查捕获 6 项高/中危安全绕过（`arthas -c` 换行注入与 `logger` 短参、`sudo --chroot`/`-R` 与 `su --shell`、`service -l`、`systemctl` 粘连选项、`grep -rf<path>`、`nginx -e`/`jstack -m`）；Author 于 `4f9c6ca7` 全部修复并补齐 12 条守护用例（`golden.json` 达 212 条）。复审逐条核实并实跑 `fmt` / `clippy -D warnings` / `golden`（212/212）/ `cargo test --workspace` / `xtask check-deps` 全绿，回归对比报告 `docs/20261221-risk-adr001-regression.md` 完整有效。代码已合入 `main`，待本批次收尾同步 `HANDOFF.md` 后勾选 DoD 并置 `done`。
