# 桌面端签包发布与回滚运维手册（Runbook）

> 2026-12-21 · 目标：规范 OpsKeel 桌面端四平台（macOS Apple Silicon / Intel、Windows x64、Linux x64）的 Minisign 签名打包、GitHub Release 草稿核验、正式公开与紧急回滚流程。
> 依据：[发布工作流](../.github/workflows/release.yml)、[日常构建工作流](../.github/workflows/desktop.yml)、[桌面端持续集成](desktop-ci.md)、[更新器规格](specs/20261221-desktop-updater/spec.md)、[更新器技术设计](specs/20261221-desktop-updater/design.md)、[Tauri Updater 文档](https://v2.tauri.app/plugin/updater/)。

---

## 1. 发布流水线架构与安全边界

- **与日常构建彻底隔离**：日常构建 [desktop.yml](../.github/workflows/desktop.yml) 始终保持 `contents: read` 且无需签名私钥；正式签包发布独立在 [release.yml](../.github/workflows/release.yml) 中运行。
- **最小权限分级**：`release.yml` 顶层与 `preflight` 门禁 job 仅持 `contents: read`，仅在门禁全部通过后的 `release` 打包上传 job 才提升至 `contents: write`。
- **供应链锁定**：所有第三方 GitHub Action 均固定到 40 位 commit SHA（`actions/checkout`、`actions/setup-node` 与 `tauri-apps/tauri-action` `action-v1.0.1`），且所有 `actions/checkout` 均启用 `persist-credentials: false`。
- **配置分离**：[tauri.conf.json](../app/src-tauri/tauri.conf.json) 保持 `bundle.createUpdaterArtifacts: false`（保障无私钥开发与日常 CI 全绿）；发布流水线通过 `--config src-tauri/tauri.release.conf.json -- --locked` 叠加 [tauri.release.conf.json](../app/src-tauri/tauri.release.conf.json) 开启签名产物生成。
- **默认草稿发布**：`release.yml` 始终以 `releaseDraft: true` 创建草稿 Release，并阻止覆盖任何已正式公开的同名 Release，必须经维护者人工核验四平台产物与 `latest.json` 后才可点击公开。

---

## 2. 一次性初始化：生成 Minisign 密钥与离线备份

> **高危提醒**：Minisign 签名密钥对全项目只需首次生成一次。**若遗失私钥，已安装的旧版客户端将无法自动验签升级到新公钥签发的新版本**，只能引导用户手动下载覆盖安装一次过渡版。切勿将私钥文件放进仓库目录、提交到 Git 或粘贴至聊天记录与工单日志。

### 2.1 在本机生成密钥对（仓库目录之外）

先在仓库根确保已安装前端工具链（`npm --prefix app ci`），再将密钥生成到仓库外的专用目录（如 `$HOME/.tauri/`）：

```bash
mkdir -p "$HOME/.tauri"
chmod 700 "$HOME/.tauri"
npm --prefix app run tauri -- signer generate -w "$HOME/.tauri/opskeel.key"
```

执行时会提示输入并确认私钥口令（**生产发布强烈建议设置高强度口令**）。生成成功后将得到两个文件：
- `$HOME/.tauri/opskeel.key`：**私钥文件**（高度机密，仅用于离线备份与配置 GitHub Secrets）。
- `$HOME/.tauri/opskeel.key.pub`：**公钥文件**（Base64 编码单行字符串，可安全写入仓库 `tauri.conf.json`）。

生成后立即在仓库根运行 `git status`，确认无任何 `.key` 文件落入工作区。

### 2.2 离线加密备份清单

- 将 `$HOME/.tauri/opskeel.key` 与私钥口令**分开**做至少两份离线加密备份（例如团队密码管理器保管口令 + 加密离线介质保管私钥文件）。
- 为所有具有仓库发布权限的维护者 GitHub 账号强制开启双因素认证（2FA）。

---

## 3. 一次性初始化：配置 GitHub Repository Secrets

在 GitHub 仓库页面进入 **Settings → Secrets and variables → Actions → Repository secrets**，新增以下条目（下文均为占位名，严禁在任何文档或仓库文件中记录真实私钥或口令）：

| Secret 名称 | 是否必填 | 填写内容 |
| --- | --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY` | **必填** | `$HOME/.tauri/opskeel.key` 的完整原始文本内容（保留完整 Base64 文本，勿手工删改字符） |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | 设置口令时必填 | 生成密钥时输入的口令；若生成时未设口令可留空或不创建 |

> `preflight` job 仅检测 `TAURI_SIGNING_PRIVATE_KEY` 是否非空，绝不打印其值或长度；维护者在后续维护工作流时亦严禁对含 Secret 的步骤开启 `set -x` 或回显环境变量。

---

## 4. 一次性初始化：替换开发占位公钥（`pubkey`）

仓库初始态在 [app/src-tauri/tauri.conf.json](../app/src-tauri/tauri.conf.json) 中内置了一个全零 Ed25519 开发占位公钥（解码注释含 `DEV-PLACEHOLDER-REPLACE-BEFORE-RELEASE`），仅用于保障日常开发与自动化单测可运行。`release.yml` 的 `preflight` 门禁会**硬拒绝**包含占位标识或全零 Ed25519 公钥的构建。

首次正式发版前，按以下步骤替换公钥并合入 `main`：

1. 查看本机生成的单行 Base64 公钥（确认无多余空格或换行）：
   ```bash
   cat "$HOME/.tauri/opskeel.key.pub"
   ```
2. 将上述完整公钥字符串写入 [app/src-tauri/tauri.conf.json](../app/src-tauri/tauri.conf.json) 的 `plugins.updater.pubkey` 字段。
3. 确认同一配置中的 `plugins.updater.endpoints` 全部以 `https://` 开头且指向正式更新清单地址：
   ```json
   "endpoints": [
     "https://github.com/tokgolich/OpsKeel/releases/latest/download/latest.json"
   ]
   ```
4. 确认 `bundle.createUpdaterArtifacts` 在 `app/src-tauri/tauri.conf.json` 保持 `false`，在 `app/src-tauri/tauri.release.conf.json` 保持 `true`。
5. 在本地运行校验，确认 Rust 配置与验签测试全绿，然后提 PR 合入 `main`：
   ```bash
   cargo test --locked -p opskeel-app
   ```

---

## 5. 发版前核对清单与触发方式

### 5.1 版本号三处同步核对

目标发布标签去掉前缀 `v` 后（例如标签 `v0.2.0` 对应版本 `0.2.0`），必须与以下 **3 处版本号**严格一致，`preflight` 会在打包前强校验：

- [ ] 根 [Cargo.toml](../Cargo.toml) 的 `[workspace.package].version`（`app/src-tauri/Cargo.toml` 与其余工作区 crate 均通过 `version.workspace = true` 自动继承）
- [ ] [app/package.json](../app/package.json) 的 `version`
- [ ] [app/src-tauri/tauri.conf.json](../app/src-tauri/tauri.conf.json) 的 `version`

> **锁文件同步提醒**：修改根 `Cargo.toml` 的 `[workspace.package].version` 后，`Cargo.lock` 中工作区成员的版本记录也会变化。由于 `release.yml` 强制启用 `--locked`，升级版本时请运行 `cargo check --workspace`（及必要的 `npm --prefix app install --package-lock-only`，确保 `app/package-lock.json` 仍指向官方源 `https://registry.npmjs.org`）并将同步后的锁文件随版本提交一并合入 `main`。

### 5.2 本地预检（与 `preflight` 门禁保持一致）

发版提交合入 `main` 前，在仓库根执行全套检查（另建议按 `AGENTS.md` §3.6 执行 `gitleaks detect` 扫描敏感信息）：

```bash
npm --prefix app ci
npm --prefix app run typecheck
npm --prefix app run test:updater
npm --prefix app run build
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo run --locked -p xtask -- check-deps
```

### 5.3 触发发布工作流

- **方式 A（推荐，正式发版）**：在已合入版本提交的 `main` 上创建并推送 `v*.*.*` 标签：
  ```bash
  git checkout main && git pull --ff-only
  git tag -a v0.2.0 -m "Release v0.2.0"
  git push origin v0.2.0
  ```
- **方式 B（手动演练或重跑草稿）**：在 GitHub 仓库进入 **Actions → Release → Run workflow**：
  - `Use workflow from` 选择目标分支或标签；
  - `release_tag` 可选填（如 `v0.2.0`）；留空时默认取当前检出标签或 `Cargo.toml` 中的 `v<version>`。
  - 若目标标签在 GitHub 上已存在**已公开**的 Release，`preflight` 会直接报错中止，绝不覆盖历史正式版本。
- **预发布版本说明**：若标签带预发布后缀（如 `v0.2.0-rc.1`，且三处版本号同步为 `0.2.0-rc.1`），工作流自动设置 `prerelease: true`，公开后不会影响稳定通道 `/releases/latest/download/latest.json`。

---

## 6. 草稿 Release 人工核验清单（四平台产物 + `latest.json`）

等待 GitHub Actions 中 `Preflight checks` 与 4 个平台 `Release (*)` job **全部绿灯**后，前往 GitHub 仓库的 **Releases** 页面，打开对应的 **Draft** 条目逐项核验：

### 6.1 草稿唯一性检查

- [ ] 确认 Releases 列表中该版本号仅有 **1 份**草稿（无并发竞态残留的重复草稿）。若偶发多份草稿，删除全部草稿后重新触发工作流。

### 6.2 四平台产物与签名文件完整性核对

| 平台矩阵 | 运行器 | 预期用户安装包 | 预期更新归档与签名文件（`.sig`） |
| --- | --- | --- | --- |
| `macos-arm64` | `macos-15` | `*_aarch64.dmg` | `*.app.tar.gz`、`*.app.tar.gz.sig` |
| `macos-x64` | `macos-15-intel` | `*_x64.dmg` | `*.app.tar.gz`、`*.app.tar.gz.sig` |
| `windows-x64` | `windows-2022` | `*_x64-setup.exe`（NSIS）、`*_x64_*.msi`（MSI） | `*_x64-setup.exe.sig`、`*_x64_*.msi.sig` |
| `linux-x64` | `ubuntu-24.04` | `*_amd64.AppImage`、`*_amd64.deb`（及 `.rpm`） | `*_amd64.AppImage.sig` |
| 聚合更新清单 | 四平台聚合 | — | `latest.json` |

### 6.3 `latest.json` 内容核验

从草稿 Release 下载 `latest.json` 到本机临时目录，用 `jq` 核验以下全部条件：

```bash
jq '{version, pub_date, notes, platforms: (.platforms | with_entries(.value |= {url, sig_len: (.signature | length)}))}' latest.json
```

逐项核对：
- [ ] `version` 与目标版本号一致；`pub_date` 为合法 UTC ISO-8601 时间戳；
- [ ] `platforms` **同时包含全部 4 个平台键**：`darwin-aarch64`、`darwin-x86_64`、`windows-x86_64`、`linux-x86_64`（重点核查多平台并发更新 `latest.json` 未遗漏任何平台）；
- [ ] 全部 4 个平台的 `url` 均以 `https://github.com/tokgolich/OpsKeel/releases/download/v<VERSION>/` 开头且文件名与草稿附件完全对应；
- [ ] `windows-x86_64.url` 指向 NSIS 安装包（`*-setup.exe`，由 `updaterJsonPreferNsis: true` 保障）；
- [ ] `linux-x86_64.url` 指向 `.AppImage`；
- [ ] 4 个平台的 `signature` 均非空，且与对应 `.sig` 附件内容一致。

### 6.4 补齐更新说明（Release Notes）

- 编辑草稿 Release 页面正文，补充面向用户的改动摘要、升级注意事项及第 8 节中的未签名/Linux `.deb` 提示。
- **重要提示**：客户端内置更新弹窗展示的更新说明来源于 `latest.json` 中的 `notes` 字段。在 GitHub 网页直接编辑 Release 正文**不会**自动同步改写已上传的 `latest.json`。如需在应用内展示本次发版的详细中文说明，请在公开前修改草稿 `latest.json` 中的 `notes` 字段（**严禁改动 `platforms.*.url` 与 `signature`**），再重新上传替换草稿附件中的 `latest.json`。

---

## 7. 正式公开与上线后抽检

### 7.1 点击正式发布

确认第 6 节核验项全部通过后，在草稿 Release 编辑页：
- 正式稳定版：勾选 **Set as the latest release**，取消 **Set as a pre-release**；
- 预发布测试版：勾选 **Set as a pre-release**（不得设为 latest）；
- 点击 **Publish release** 完成公开。

### 7.2 公开后在线抽检

1. 验证公开静态清单地址可正常访问且结构完整（稳定版）：
   ```bash
   curl -fsSL https://github.com/tokgolich/OpsKeel/releases/latest/download/latest.json | jq '{version, pub_date, keys: (.platforms | keys)}'
   ```
2. 使用前一版本的已安装客户端实测端到端升级：
   - 启动静默检查或点击「检查更新」→ 展示新版本号与更新说明，且未点击前不下载文件；
   - 点击「下载并安装」→ 正常展示进度、通过 Minisign 验签并重启进入新版本。

---

## 8. 故障处理与回滚流程

### 8.1 草稿阶段发现异常（尚未公开）

- 直接在 GitHub Releases 页面删除该 Draft Release（若已推送了错误标签且尚未公开，经团队确认后再视情况处理），**对线上用户零影响**。
- 修复代码或配置后，按第 5 节重新触发构建并走完核验清单。

### 8.2 已公开版本发现严重缺陷（紧急回滚）

1. **立即止血**：打开缺陷版本的 GitHub Release 页面，执行以下二选一操作：
   - 将其编辑勾选为 **Set as a pre-release** 并保存（保留审计记录与问题说明，推荐）；或
   - 直接 **Delete release**。
   上述操作会立即使 GitHub 的 `/releases/latest/download/latest.json` 重定向自动回退到**前一个稳定正式版本**，尚未升级的用户将不再收到缺陷版本推送。
2. **验证回退生效**：
   ```bash
   curl -fsSL https://github.com/tokgolich/OpsKeel/releases/latest/download/latest.json | jq '.version'
   ```
   确认返回版本号已恢复为前一稳定版本。
3. **发布修复版**：**严禁复用或覆盖已公开的缺陷标签**。修复缺陷后递增补丁号（如 `0.2.0` → `0.2.1`），按第 5～7 节走完整发布流程，并在公告中提醒已升级到缺陷版本的用户升级到修复版。

### 8.3 更新器客户端回退

按 [更新器技术设计](specs/20261221-desktop-updater/design.md) §7，桌面更新器不涉及本地 SQLite Schema 变更，如遇极端客户端兼容性问题可直接回退更新器提交，无本地数据迁移包袱。

---

## 9. 平台已知限制与用户说明

在正式采购系统级代码签名证书与公证服务前，请在每次 Release 说明中向用户清晰同步以下预期行为：

### 9.1 macOS（未公证 / 未签名的 Gatekeeper 提示）

- 本期尚未接入 Apple Developer ID 签名与 Notarization 公证服务。
- 用户首次打开 `.dmg` 中的 `OpsKeel.app`，或在应用内自动更新重启后，macOS Gatekeeper 可能提示“无法验证开发者”或“Apple 无法检查其是否包含恶意软件”。
- 用户核对下载来源为官方 GitHub Releases（`https://github.com/tokgolich/OpsKeel/releases`）后，可在 **系统设置 → 隐私与安全性** 底部点击 **仍要打开** 放行（切勿要求用户关闭系统级 SIP）。
- 后续接入 Apple 签名与公证证书时，只需在 `release.yml` 的 macOS 矩阵补充对应苹果凭据 Secret，无需重构现有更新器架构。

### 9.2 Windows（未代码签名的 SmartScreen 提示）

- 本期尚未采购 Windows OV/EV 代码签名证书。
- 运行 NSIS 安装包（`*-setup.exe`）、MSI 安装包或经更新器拉起安装时，Microsoft Defender SmartScreen 可能弹出“Windows 已保护你的电脑”。
- 用户核对来源为官方 GitHub Releases 后，点击 **更多信息 → 仍要运行** 即可继续安装。

### 9.3 Linux `.deb`（与 `.rpm`）降级手动更新说明

- Tauri 2 内置自更新在 Linux 平台仅支持 **`.AppImage`**（支持就地替换应用映像）。
- 通过 **`.deb`**（或 `.rpm`）安装的用户受系统包管理器权限与目录所有权约束，桌面端不会绕过 `dpkg`/`apt` 强行覆盖系统文件；当检测到更新并触发不支持自更新的环境提示时，应用会保留当前可用版本并引导用户前往 GitHub Releases 页面下载新版 `.deb` 包，执行：
  ```bash
  sudo apt install ./OpsKeel_<version>_amd64.deb
  ```

### 9.4 网络连通性与未来镜像扩展

- 客户端更新检查内置超时与失败保护：静默检查失败时不弹窗打扰，手动检查失败时保留当前版本并给出重试入口与 GitHub Releases 手动下载链接。
- 未来如需改善特定网络环境的下载连通性，可在 `app/src-tauri/tauri.conf.json` 的 `plugins.updater.endpoints` 数组前追加官方 HTTPS 镜像源（客户端与 `preflight` 均强制要求 `https://` 且保留 Minisign 端到端验签）。
