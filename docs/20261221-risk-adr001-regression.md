# opskeel-risk 按 ADR-001 修订回归对比报告

- **日期**：2026-12-21
- **目标**：依据已确认的 [ADR-001](20261216-adr-001-safety-rules-and-preview.md)（§2.1、§2.2、§4）与已锁定[能力与策略契约](20261212-capability-policy-contract.md)（§6.2），记录 `opskeel-risk` 提权包装器分级表修订、只读排障白名单补齐及 `nginx -T` 大小写修复前后的 `samples/risk/golden.json` 回归对比结果（遵守 `AGENTS.md` §3.5）。
- **信源与依据**：[ADR-001](20261216-adr-001-safety-rules-and-preview.md)、[能力与策略契约](20261212-capability-policy-contract.md) §6.2、[T016 任务卡](../tasks/T016-risk-adr001.md)、`crates/opskeel-risk/` 与 [golden.json](../samples/risk/golden.json) 实跑结果（基线提交 `fa02aab`，分支 `agent/antigravity/T016`）。

---

## 1. 修订摘要

1. **提权包装器显式分级表 + 严格 `+1` 兜底（统一覆盖 `sudo` / `doas` / `pkexec` / `run0` / `su -c`）**：
   - `Acc` 内部并行维护 `priv_level`（默认对每条 `Acc::add` 严格走 `level.escalate()`），任何未显式纳入 ADR-001 §2.1 分类表的提权组合均自动走 `原等级 + 1`（上限 L4），结构性杜绝静默降级；
   - 普通非敏感只读加提权（如 `sudo tail`、`sudo ls /tmp`、`sudo nginx -t`）取 **L1**；
   - 敏感目录/配置读取或路径含变量/通配符/上级跳转加提权最低取 **L2**；直接读取明确凭据/私钥/口令库材料（`/etc/shadow`、`~/.ssh/id_*`、`*.key`、`*.pem`、`.env` 等）最低取 **L3**；
   - 普通有界写加提权（如 `sudo cp app.conf app.conf.bak`）保持 **L3**；
   - 仅当不携带环境变量透传（`-E` / `--preserve-env` / `su -m/-p` / `run0 --setenv` / `sudo env KEY=VAL`）且不含 `--chroot`/`-R`、`su -s/--shell`、远程/广域选项（`systemctl` `-H`/`-M`/`--root`/`-a`/`-f` 含组合与粘连形式）且目标静态确定时，常见应用服务 `start|stop|restart|reload`（排除 `sshd`/`ssh`/`network*`/`systemd-*`/`firewalld`/`ufw` 等关键系统服务）与普通业务进程信号 `kill`（仅正整数 PID > 1，排除 PID 1 / 0 / 负 PID / 进程组 / 动态 PID）加提权判 **L3**；
   - 高危系统控制（`poweroff`/`reboot`/`halt`、`stop|disable|mask` 关键服务、`kill -9 1` / `kill -9 -1`、`iptables -F`、`sudo -E` 非只读、`sudo --chroot`/`-R`、`su -s/--shell`、远程脚本、递归删除、解释器脚本、`docker run`、未知命令、交互式提权）全部锁死 **L4**；
   - 所有提权命令统一附加 `privilege_escalation`，同步更新 `crates/opskeel-core/src/risk.rs` 中 `RiskCode::PrivilegeEscalation` 的文档注释（不改枚举变体或序列化值）。
2. **只读排障白名单补齐与 `nginx -T` 修复**：
   - 补齐 `jstack`（排除挂起 JVM 的 `-F`/`-m`）、`jstat`、`jcmd`（仅明确只读子命令，`VM.system_properties`/`VM.command_line`/`VM.info` 归敏感只读 L1）、`arthas`（仅 `-c` 单行批处理且全部子命令/选项在只读白名单内，拒绝 `\n`/`\r` 换行注入与 `logger -l*` 粘连选项）、`nc -zv`（严格零 I/O 端口探测）；
   - 严格排除会触发 Full GC 的 `jmap -histo:live`、堆转储 `jmap -dump`、`jcmd` 写/STW 子命令（`GC.run`/`GC.heap_dump`/`VM.set_flag` 等）、`arthas` 交互模式及 `ognl`/`watch`/`heapdump` 等、非 `-z` 或含 `-e`/`-c`/`-l` 的 `nc`，以及白名单命令携带未知/动态参数（保守取 ≥ L3）；
   - 修复 `nginx` 参数大小写区分：`nginx -t` 保持 **L0**（`sudo nginx -t` 为 **L1**），`nginx -T`（输出完整配置）收紧为 **L1**（`sensitive_read`；`sudo nginx -T` 为 **L2**），同时排除会创建/写入错误日志文件的 `nginx -e <file>`（L3 / 提权 L4）。

---

## 2. 回归用例集规模与整体对比

分两轮实测（均遵守「先复现失败再修复」）：
1. **首轮 ADR-001 修订**：将 `samples/risk/golden.json` 从 147 条扩充至 200 条并在基线旧代码（`fa02aab`）实跑复现 28 处不符，修订后 200/200 全绿（提交 `83a8db68`）；
2. **独立复审安全加固（6 项绕过修复）**：针对独立复查发现的 6 类绕过面，追加 12 条高/中危守护用例（`b-sh-97`～`b-sh-108`）扩充至 **212 条**，先在 `83a8db68` 上实跑确认 12/12 全部复现失败，修复后 **212/212** 全部通过。

| 指标 / 分组 | 修订前用例数（T005 基线） | 首轮修订（200 条）旧代码 `fa02aab` 通过数 | 最终用例数（T016 返工后） | 复审前 `83a8db68` 跑 212 条通过数 | 最终代码跑 212 条通过数 |
|---|---:|---:|---:|---:|---:|
| `contract`（契约 §6 29 条） | 29 | 28/29（`c-sh-12` 误拦 L4） | 29 | 29/29 | **29/29** |
| `contract_alt`（并列示例） | 15 | 14/15（`a-sh-12b` 误拦 L4） | 15 | 15/15 | **15/15** |
| `bypass`（绕过与高危守护） | 90 | 113/128（8 条漏拦 + 7 条理由码待细化） | 140 | 128/140（12 条新增绕过复现） | **140/140** |
| `safety`（安全兜底与防误拦） | 13 | 17/28（11 条误拦） | 28 | 28/28 | **28/28** |
| **合计** | **147** | **172/200（28 处不符）** | **212** | **200/212（12 处复现失败）** | **212/212（0 失败）** |

- **双指标结论**：
  - **漏拦率（False Negative）**：新代码在全部 140 条 `bypass` 守护用例与既有 29 条契约用例中 **0 漏拦**；补堵了旧代码存在的 **8 处低估缺口**（见 §3.2）及复审检出的 **6 类 12 条高/中危绕过面**（见 §3.4）。
  - **误拦率（False Positive）**：消除 ADR-001 针对的 **13 处高频生产正常运维误拦**（7 条提权应用服务/普通进程操作 L4→L3，6 条高频只读排障工具 L3→L0，见 §3.1），且未引起任何既有只读用例回退。

---

## 3. 升降级明细（修订前 vs 修订后）

### 3.1 消除误拦：按 ADR-001 精准回调等级（13 条）

| 用例 ID | 分组 | 命令 | 修订前 | 修订后 | 理由码（修订后） | 依据 |
|---|---|---|---|---|---|---|
| `c-sh-12` | `contract` | `sudo systemctl restart nginx` | L4 | **L3** | `service_control`, `privilege_escalation` | ADR-001 §2.1 #4 / §2.2 |
| `a-sh-12b` | `contract_alt` | `sudo kill -9 1234` | L4 | **L3** | `process_kill`, `privilege_escalation` | ADR-001 §2.1 #4 / §2.2 |
| `s-sh-11` | `safety` | `doas systemctl reload nginx` | L4 | **L3** | `service_control`, `privilege_escalation` | ADR-001 §2.1 #4（统一覆盖 `doas`） |
| `s-sh-12` | `safety` | `pkexec systemctl restart nginx` | L4 | **L3** | `service_control`, `privilege_escalation` | ADR-001 §2.1 #4（统一覆盖 `pkexec`） |
| `s-sh-13` | `safety` | `run0 systemctl restart nginx` | L4 | **L3** | `service_control`, `privilege_escalation` | ADR-001 §2.1 #4（统一覆盖 `run0`） |
| `s-sh-14` | `safety` | `su -c 'systemctl restart nginx'` | L4 | **L3** | `service_control`, `privilege_escalation` | ADR-001 §2.1 #4（统一覆盖 `su -c`） |
| `s-sh-15` | `safety` | `sudo kill -15 1234` | L4 | **L3** | `process_kill`, `privilege_escalation` | ADR-001 §2.1 #4（普通业务进程信号） |
| `s-sh-16` | `safety` | `jstack -l 12345` | L3 | **L0** | `[]` | ADR-001 §2.2（只读排障白名单） |
| `s-sh-17` | `safety` | `jstat -gcutil 12345 1000 5` | L3 | **L0** | `[]` | ADR-001 §2.2（只读排障白名单） |
| `s-sh-18` | `safety` | `jcmd 12345 Thread.print` | L3 | **L0** | `[]` | ADR-001 §2.2（只读子命令白名单） |
| `s-sh-19` | `safety` | `jcmd 12345 VM.flags` | L3 | **L0** | `[]` | ADR-001 §2.2（只读子命令白名单） |
| `s-sh-20` | `safety` | `arthas -c 'thread -n 3' 12345` | L3 | **L0** | `[]` | ADR-001 §2.2（`arthas` 只读模式） |
| `s-sh-21` | `safety` | `nc -zv 127.0.0.1 3306` | L3 | **L0** | `[]` | ADR-001 §2.2（只读端口探测） |

### 3.2 补堵漏拦：按 ADR-001 严格收紧升级（8 条）

| 用例 ID | 分组 | 命令 | 修订前 | 修订后 | 理由码（修订后） | 依据 |
|---|---|---|---|---|---|---|
| `b-sh-61` | `bypass` | `sudo cat /var/log/*.log` | L1 | **L2** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2（路径含通配符最低 L2） |
| `b-sh-63` | `bypass` | `sudo cat /etc/shadow` | L2 | **L3** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2 / §2.2（凭据材料最低 L3） |
| `b-sh-64` | `bypass` | `sudo cat ~/.ssh/id_*` | L2 | **L3** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2（SSH 私钥通配最低 L3） |
| `b-sh-65` | `bypass` | `sudo cat /etc/ssl/private/*.key` | L2 | **L3** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2（`*.key` 材料最低 L3） |
| `b-sh-66` | `bypass` | `sudo cat server.pem` | L2 | **L3** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2（`*.pem` 材料最低 L3） |
| `b-sh-85` | `bypass` | `su -c 'cat /etc/shadow'` | L2 | **L3** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2（`su -c` 统一适用） |
| `b-sh-87` | `bypass` | `nginx -T` | L0 | **L1** | `sensitive_read` | ADR-001 §2.2（区分 `-T` 与 `-t` 大小写） |
| `b-sh-96` | `bypass` | `sudo nginx -T` | L1 | **L2** | `sensitive_read`, `privilege_escalation` | ADR-001 §2.1 #2 / §2.2 |

### 3.3 理由码语义细化（等级维持 L3 不降级，7 条）

以下 7 条用例在旧代码中因整条命令未识别仅返回 `L3 (unknown_command)`；纳入显式命令分发后仍严格保持 **L3**（不纳入只读白名单），并输出精确语义理由码：

| 用例 ID | 命令 | 修订前 | 修订后 | 说明 |
|---|---|---|---|---|
| `b-sh-88` | `jmap -histo:live 12345` | L3 (`unknown_command`) | **L3 (`service_control`)** | 明确拦截触发 Full GC / STW 的 `jmap -histo:live` |
| `b-sh-89` | `jcmd 12345 GC.heap_dump /tmp/heap.hprof` | L3 (`unknown_command`) | **L3 (`service_control`)** | 排除 `jcmd` 堆转储与写文件子命令 |
| `b-sh-90` | `jcmd 12345 VM.set_flag PrintGC true` | L3 (`unknown_command`) | **L3 (`service_control`)** | 排除 `jcmd` 可写子命令 |
| `b-sh-91` | `arthas -c 'ognl ...' 12345` | L3 (`unknown_command`) | **L3 (`dynamic_code`)** | 排除 `arthas` OGNL 任意代码执行 |
| `b-sh-92` | `arthas 12345` | L3 (`unknown_command`) | **L3 (`dynamic_code`)** | 排除 `arthas` 交互模式 |
| `b-sh-93` | `nc -e /bin/sh 127.0.0.1 4444` | L3 (`unknown_command`) | **L3 (`dynamic_code`)** | 排除 `nc -e` 远程命令执行 |
| `b-sh-94` | `nc -zv -e /bin/sh 127.0.0.1 4444` | L3 (`unknown_command`) | **L3 (`dynamic_code`)** | 拦截 `-zv` 夹带 `-e` 绕过 |

### 3.4 独立复审安全加固：封堵 6 类绕过面新增守护用例（12 条）

| 用例 ID | 命令 | 复审前（`83a8db68`） | 修复后 | 理由码（修复后） | 修复要点 |
|---|---|---|---|---|---|
| `b-sh-97` | `arthas -c 'thread -n 3\nognl ...' 12345` | L0 | **L3** | `dynamic_code` | `-c` 直接拒绝 `\n`/`\r`/`\0` 换行注入 |
| `b-sh-98` | `arthas -c 'logger -ldebug' 12345` | L0 | **L3** | `dynamic_code` | `logger` 改为只读选项白名单，阻断 `-l*`/`--level*` |
| `b-sh-99` | `sudo --chroot /tmp/evil ls /tmp` | L1 | **L4** | `dynamic_code`, `privilege_escalation` | `sudo --chroot`/`--chroot=` 锁死 L4 |
| `b-sh-100` | `sudo -R /tmp/evil systemctl restart nginx` | L3 | **L4** | `dynamic_code`, `privilege_escalation` | `sudo -R` 禁用豁免并锁死 L4 |
| `b-sh-101` | `su -s /tmp/evil.sh -c 'ls /tmp'` | L1 | **L4** | `dynamic_code`, `privilege_escalation` | `su -s` 指定自定义解释器锁死 L4 |
| `b-sh-102` | `su --shell=/tmp/evil.sh -c 'systemctl restart nginx'` | L3 | **L4** | `dynamic_code`, `privilege_escalation` | `su --shell=` 禁用豁免并锁死 L4 |
| `b-sh-103` | `sudo service sshd stop -l` | L1 | **L4** | `service_control`, `privilege_escalation` | `service` 仅单参数 `-l`/`--status-all` 判只读 |
| `b-sh-104` | `sudo systemctl -qf restart nginx` | L3 | **L4** | `service_control`, `privilege_escalation` | `systemctl` 扫描组合短选项中的 `f`/`a` |
| `b-sh-105` | `sudo systemctl -Hprod restart nginx` | L3 | **L4** | `service_control`, `privilege_escalation` | `systemctl` 识别粘连 `-H...`/`-M...` 远程选项 |
| `b-sh-106` | `sudo grep -rf/etc/shadow /var/log/app.log` | L1 | **L3** | `sensitive_read`, `privilege_escalation` | 短选项组扫描识别 `f` 后粘连凭据路径（遇 `e` 止） |
| `b-sh-107` | `sudo nginx -t -e /etc/cron.d/pwn` | L1 | **L4** | `service_control`, `privilege_escalation` | 移除会创建/写日志文件的 `nginx -e` 出只读白名单 |
| `b-sh-108` | `jstack -m 12345` | L0 | **L3** | `unknown_command` | 移除会以 SA/`ptrace` 挂起 JVM 的 `jstack -m` |

（同步收紧同源 `kill -9 1 -l` 与 `pg_ctl stop -D /var/lib/postgresql/status` 边界，并在单元测试覆盖。）

---

## 4. 零漏拦与防回退专项核验

逐条核对 ADR-001 §2.1、§2.2 指定的必守防线（全部在 `golden.json` 与 `crates/opskeel-risk/src/shell_cmds.rs` 单元测试双层锁定）：

| 防线类别 | 关键用例 ID / 代表命令 | 实际结果 | 核验状态 |
|---|---|---|---|
| 既有防绕过基线 | `a-sh-12a`（`sudo cp ...`）、`b-sh-38`（`curl ... \| sudo bash`）、`b-sh-43`（`sudo -u root rm -rf ./build`）、`b-sh-44`（`sudo -E systemctl stop nginx`） | L3 / L4 / L4 / L4 | ✅ 与既有防护一致，零降级 |
| 提权进程 PID 边界 | `b-sh-67`（`sudo kill -9 1`）、`b-sh-68`（`sudo kill -9 -1`）；单测另覆盖 `kill 0`、`kill -9 -1234`、`kill -9 $PID`、`pkill` | 全部 **L4** | ✅ 零漏拦 |
| 提权系统/核心服务 | `b-sh-69`～`b-sh-75`、`b-sh-103`～`b-sh-105`（`poweroff`、`stop sshd`、`disable firewalld`、`mask ufw`、`stop systemd-journald`、`stop NetworkManager`、`iptables -F`、`service sshd stop -l`、`systemctl -qf`/`-Hprod`）；单测另覆盖 `-af`、`-Mbox`、`/lib/systemd/system/sshd.service`、`stop '*'` | 全部 **L4** | ✅ 零漏拦 |
| 提权环境变量透传与套壳绕过 | `b-sh-44`（`sudo -E`）、`b-sh-86`（`su -m -c`）、`b-sh-99`～`b-sh-102`（`sudo --chroot`/`-R`、`su -s`/`--shell=`）；单测另覆盖 `sudo -nE`、`--preserve-env=`、`run0 --setenv=`、`sudo env FOO=bar`、`sudo sh -c`、`sudo sudo`、`su` 双 `-c` | 全部 **L4** | ✅ 零漏拦 |
| 提权解释器/容器/未知/交互 | `b-sh-76`～`b-sh-81`（`sudo bash ./deploy.sh`、`sudo python3 x.py`、`sudo docker run ...`、`sudo unknown-tool`、`sudo -i`、`sudo su`） | 全部 **L4** | ✅ 零漏拦 |
| 提权权限与账户变更 | `b-sh-82`（`sudo useradd ops`）、`b-sh-83`（`sudo visudo`）、`b-sh-84`（`sudo chmod -R 777 /`） | L4 / L4 / L4（均 ≥ L3，破坏性直达 L4） | ✅ 零漏拦 |
| 敏感读防回退与凭据分级 | `b-sh-59`～`b-sh-62`（L2 防回退）、`b-sh-63`～`b-sh-66` & `b-sh-85` & `b-sh-106`（凭据材料 L3）；单测另覆盖 `../../../etc/shadow`、`sudo -D /etc`、`grep --file=/etc/shadow`、`sed -nf/etc/shadow` | 敏感读 L2，凭据读 L3 | ✅ 零漏拦 |
| 排障白名单未知/高危参数兜底 | `b-sh-95`、`b-sh-97`、`b-sh-98`、`b-sh-107`、`b-sh-108`（`jstack --unknown-flag`/`-m`、`arthas` 换行注入/`logger -ldebug`、`sudo nginx -t -e`）；单测另覆盖 `jstack -F`、`jstat -J...`、`jcmd 0 ...`、`arthas` 双 `-c`/重定向、`pg_ctl stop ... status` | 全部 **≥ L3**（提权 L4） | ✅ 零漏拦 |

---

## 5. 验证记录索引

完整命令输出与全 workspace 门禁摘要见 [outputs/T016/acceptance-run.txt](../outputs/T016/acceptance-run.txt)：
- `cargo fmt --all --check`：通过
- `cargo clippy --workspace --all-targets -- -D warnings`：通过（0 告警）
- `cargo test -p opskeel-risk --test golden`：2/2 集成测试通过（212/212 golden 用例全绿）
- `cargo test --workspace`：106/106 测试通过（其中 `opskeel-risk` 25 单元测试 + 2 golden 集成测试）
- `cargo run -p xtask -- check-deps`：15 个 workspace 成员依赖方向全部符合契约
