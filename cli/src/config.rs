//! CLI 本地数据目录解析与 [`Dispatcher`] 初始化。
//!
//! 目录文件约定（与桌面端 `app/src-tauri/src/lib.rs` 及契约 §5.2 对齐）：
//! - `<data_dir>/vault.sqlite3`：连接元数据库（不含明文凭据）；
//! - `<data_dir>/audit.sqlite3`：只追加审计哈希链库；
//! - `<data_dir>/policy.toml`（可选）：存在时自动加载并执行越界校验，越界即拒绝启动。

use std::path::{Path, PathBuf};
use std::time::Duration;

use opskeel_dispatch::{Dispatcher, DispatcherConfig, PolicyConfig};

use crate::error::CliError;

/// 与桌面端对齐的连接元数据 SQLite 文件名。
pub const VAULT_DB_FILE: &str = "vault.sqlite3";
/// 与桌面端对齐的审计日志 SQLite 文件名。
pub const AUDIT_DB_FILE: &str = "audit.sqlite3";
/// 本地策略规则文件名（契约 §5.2）。
pub const POLICY_FILE: &str = "policy.toml";
/// 默认调用超时（秒）。
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// 允许设置的最大调用超时（秒，防止无界挂起）。
pub const MAX_TIMEOUT_SECS: u64 = 600;
/// 应用标识符（与 `app/src-tauri/tauri.conf.json` 一致）。
const APP_IDENTIFIER: &str = "dev.opskeel.app";

/// 解析后的 CLI 数据目录与文件路径集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataPaths {
    /// 根目录。
    pub data_dir: PathBuf,
    /// 连接元数据 SQLite 路径。
    pub vault_db: PathBuf,
    /// 审计日志 SQLite 路径。
    pub audit_db: PathBuf,
    /// 可选 `policy.toml` 路径。
    pub policy_toml: PathBuf,
}

impl DataPaths {
    /// 基于指定数据目录拼装全部标准文件路径。
    pub fn from_dir(data_dir: PathBuf) -> Self {
        Self {
            vault_db: data_dir.join(VAULT_DB_FILE),
            audit_db: data_dir.join(AUDIT_DB_FILE),
            policy_toml: data_dir.join(POLICY_FILE),
            data_dir,
        }
    }
}

/// 按优先级解析 CLI 数据目录：
/// 1. 显式 `--data-dir <目录>` 参数；
/// 2. 环境变量 `OPSKEEL_DATA_DIR`（非空时）；
/// 3. 平台标准桌面端数据目录（与 Tauri `app_local_data_dir` 对齐，回退 `~/.opskeel`）。
pub fn resolve_data_paths(explicit: Option<&Path>) -> Result<DataPaths, CliError> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(CliError::InvalidArg("--data-dir 不能为空".into()));
        }
        return Ok(DataPaths::from_dir(dir.to_path_buf()));
    }

    if let Some(env_dir) = std::env::var_os("OPSKEEL_DATA_DIR")
        && !env_dir.is_empty()
    {
        return Ok(DataPaths::from_dir(PathBuf::from(env_dir)));
    }

    let default_dir = default_platform_data_dir()?;
    Ok(DataPaths::from_dir(default_dir))
}

fn default_platform_data_dir() -> Result<PathBuf, CliError> {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_IDENTIFIER));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return Ok(PathBuf::from(local_app_data).join(APP_IDENTIFIER));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return Ok(PathBuf::from(profile).join(".opskeel"));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join(APP_IDENTIFIER));
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(APP_IDENTIFIER));
        }
    }

    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".opskeel"));
    }

    Err(CliError::InvalidArg(
        "无法推断默认数据目录，请通过 `--data-dir <目录>` 或环境变量 `OPSKEEL_DATA_DIR` 显式指定"
            .into(),
    ))
}

/// 校验并解析调用超时时长。
pub fn resolve_timeout(timeout_secs: Option<u64>) -> Result<Duration, CliError> {
    match timeout_secs {
        None => Ok(Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
        Some(0) => Err(CliError::InvalidArg("--timeout-secs 必须大于 0".into())),
        Some(secs) if secs > MAX_TIMEOUT_SECS => Err(CliError::InvalidArg(format!(
            "--timeout-secs 不能超过上限 {MAX_TIMEOUT_SECS} 秒（收到 {secs}）"
        ))),
        Some(secs) => Ok(Duration::from_secs(secs)),
    }
}

/// 依据 [`DataPaths`] 打开持久化 [`Dispatcher`]（自动加载可选 `policy.toml` 并校验）。
///
/// 安全约束：
/// - 默认绑定系统钥匙串（`Dispatcher::open`）；仅当 `OPSKEEL_MEMORY_SECRETS=1|true` 时使用内存凭据库
///   （与桌面端 `app/src-tauri/src/lib.rs` 约定一致，便于无头 CI 与沙箱测试）；
/// - CLI 进程不注册 `DesktopApproverHandle`，因此无桌面审批端在线时任何需审批调用均会直接拒绝。
pub async fn open_dispatcher(paths: &DataPaths) -> Result<Dispatcher, CliError> {
    std::fs::create_dir_all(&paths.data_dir).map_err(|source| CliError::Io {
        context: format!("创建数据目录 `{}` 失败", paths.data_dir.display()),
        source,
    })?;

    let mut config = DispatcherConfig::default();
    // 严格 fail-closed：使用 symlink_metadata 仅在明确 NotFound 时视为未配置；
    // 悬空软链、目录、权限受限（PermissionDenied）或路径循环（ELOOP）均交给 PolicyConfig::from_toml_file 报错（退出码 3）。
    let should_load_policy = match std::fs::symlink_metadata(&paths.policy_toml) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    if should_load_policy {
        let policy_cfg = PolicyConfig::from_toml_file(&paths.policy_toml)
            .map_err(opskeel_dispatch::DispatchError::from)?;
        config.policy_config = Some(policy_cfg);
    }

    let use_memory_secrets = std::env::var("OPSKEEL_MEMORY_SECRETS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if use_memory_secrets {
        Ok(Dispatcher::open_with_memory_secrets(&paths.vault_db, &paths.audit_db, config).await?)
    } else {
        Ok(Dispatcher::open(&paths.vault_db, &paths.audit_db, config).await?)
    }
}
