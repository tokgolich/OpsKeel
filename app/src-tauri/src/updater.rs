//! 桌面端自动更新配置校验与安全防线。
//!
//! 强制约束：
//! 1. 所有更新源 `endpoints` 与清单内安装包下载地址必须使用 `https://`，防止明文 HTTP 降级；
//! 2. 内置公钥必须是合法的 Base64 编码 Minisign 公钥格式，并可识别开发占位公钥；
//! 3. 任何签名缺失、公钥不匹配或字节篡改由 `tauri-plugin-updater` 在安装前硬拒绝。

use std::fmt;

use tauri::Url;
use tauri_plugin_updater::{RemoteRelease, RemoteReleaseInner};

/// 开发占位公钥注释中的明确标识；正式发布前必须替换为维护者 `tauri signer generate` 产出的线上公钥。
pub const DEV_PLACEHOLDER_PUBKEY_MARKER: &str = "DEV-PLACEHOLDER-REPLACE-BEFORE-RELEASE";

/// 默认更新清单地址（GitHub Releases 静态 `latest.json`）。
pub const DEFAULT_UPDATER_ENDPOINT: &str =
    "https://github.com/tokgolich/OpsKeel/releases/latest/download/latest.json";

/// Minisign 公钥原始字节长度：2 字节算法标识（`Ed`）+ 8 字节 Key ID + 32 字节 Ed25519 公钥。
const MINISIGN_RAW_PUBKEY_LEN: usize = 42;

/// 公钥类别：区分正式发布公钥与开发占位公钥。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubkeyKind {
    /// 正式发布公钥（不含开发占位标识）。
    Release,
    /// 开发占位公钥（全零 Ed25519 占位，不可用于正式发布）。
    DevPlaceholder,
}

/// 更新器配置或清单安全校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdaterConfigError {
    /// `tauri.conf.json` 缺少 `plugins.updater` 配置块。
    MissingUpdaterConfig,
    /// `endpoints` 为空数组。
    EmptyEndpoints,
    /// 第 `index` 个端点为空或不是字符串。
    EmptyEndpoint { index: usize },
    /// 端点无法解析为合法 URL 或含首尾空白。
    InvalidEndpointUrl {
        index: usize,
        endpoint: String,
        reason: String,
    },
    /// 端点未使用 `https` 协议。
    InsecureEndpointScheme {
        index: usize,
        endpoint: String,
        scheme: String,
    },
    /// 端点缺少主机名。
    MissingEndpointHost { index: usize, endpoint: String },
    /// URL 中包含内嵌用户名或密码。
    EmbeddedCredentials { endpoint: String },
    /// 更新清单中的下载地址非法。
    InvalidDownloadUrl { url: String, reason: String },
    /// 更新清单中的下载地址未使用 `https` 协议。
    InsecureDownloadUrl { url: String, scheme: String },
    /// 更新清单缺少平台条目。
    EmptyPlatforms,
    /// 更新清单缺少加密签名。
    MissingSignature { target: String },
    /// `pubkey` 字段为空或不符合 Base64 编码的 Minisign 公钥格式。
    InvalidPubkeyFormat { reason: String },
}

impl fmt::Display for UpdaterConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUpdaterConfig => write!(f, "缺少 plugins.updater 配置"),
            Self::EmptyEndpoints => write!(f, "更新端点列表不能为空"),
            Self::EmptyEndpoint { index } => write!(f, "第 {index} 个更新端点为空"),
            Self::InvalidEndpointUrl {
                index,
                endpoint,
                reason,
            } => write!(
                f,
                "第 {index} 个更新端点 \"{endpoint}\" 不是合法 URL：{reason}"
            ),
            Self::InsecureEndpointScheme {
                index,
                endpoint,
                scheme,
            } => write!(
                f,
                "第 {index} 个更新端点 \"{endpoint}\" 使用了不安全协议 `{scheme}`，必须使用 `https`"
            ),
            Self::MissingEndpointHost { index, endpoint } => {
                write!(f, "第 {index} 个更新端点 \"{endpoint}\" 缺少主机名")
            }
            Self::EmbeddedCredentials { endpoint } => {
                write!(f, "更新地址 \"{endpoint}\" 不允许包含内嵌用户名或密码")
            }
            Self::InvalidDownloadUrl { url, reason } => {
                write!(f, "更新包下载地址 \"{url}\" 非法：{reason}")
            }
            Self::InsecureDownloadUrl { url, scheme } => write!(
                f,
                "更新包下载地址 \"{url}\" 使用了不安全协议 `{scheme}`，必须使用 `https`"
            ),
            Self::EmptyPlatforms => write!(f, "更新清单不包含任何平台条目"),
            Self::MissingSignature { target } => {
                write!(f, "更新清单目标 `{target}` 缺少加密签名")
            }
            Self::InvalidPubkeyFormat { reason } => {
                write!(f, "更新公钥格式无效：{reason}")
            }
        }
    }
}

impl std::error::Error for UpdaterConfigError {}

/// 强制校验全部更新端点均为合法的 `https://` 地址（开发与发布构建一致生效）。
pub fn validate_updater_endpoints(endpoints: &[&str]) -> Result<(), UpdaterConfigError> {
    if endpoints.is_empty() {
        return Err(UpdaterConfigError::EmptyEndpoints);
    }

    for (index, raw) in endpoints.iter().enumerate() {
        if raw.trim().is_empty() {
            return Err(UpdaterConfigError::EmptyEndpoint { index });
        }
        if raw.trim() != *raw {
            return Err(UpdaterConfigError::InvalidEndpointUrl {
                index,
                endpoint: (*raw).to_string(),
                reason: "地址包含多余的首尾空白字符".to_string(),
            });
        }

        let parsed = Url::parse(raw).map_err(|err| UpdaterConfigError::InvalidEndpointUrl {
            index,
            endpoint: (*raw).to_string(),
            reason: err.to_string(),
        })?;

        if parsed.scheme() != "https" {
            return Err(UpdaterConfigError::InsecureEndpointScheme {
                index,
                endpoint: (*raw).to_string(),
                scheme: parsed.scheme().to_string(),
            });
        }

        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(UpdaterConfigError::MissingEndpointHost {
                index,
                endpoint: (*raw).to_string(),
            });
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(UpdaterConfigError::EmbeddedCredentials {
                endpoint: (*raw).to_string(),
            });
        }
    }

    Ok(())
}

/// 强制校验更新清单中的安装包下载地址为 `https://` 且不含内嵌凭据。
pub fn validate_download_url(raw: &str) -> Result<(), UpdaterConfigError> {
    if raw.trim().is_empty() || raw.trim() != raw {
        return Err(UpdaterConfigError::InvalidDownloadUrl {
            url: raw.to_string(),
            reason: "下载地址为空或含首尾空白".to_string(),
        });
    }

    let parsed = Url::parse(raw).map_err(|err| UpdaterConfigError::InvalidDownloadUrl {
        url: raw.to_string(),
        reason: err.to_string(),
    })?;

    if parsed.scheme() != "https" {
        return Err(UpdaterConfigError::InsecureDownloadUrl {
            url: raw.to_string(),
            scheme: parsed.scheme().to_string(),
        });
    }

    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(UpdaterConfigError::InvalidDownloadUrl {
            url: raw.to_string(),
            reason: "缺少主机名".to_string(),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdaterConfigError::EmbeddedCredentials {
            endpoint: raw.to_string(),
        });
    }

    Ok(())
}

/// 校验远端更新清单中的所有下载地址与签名字段均符合安全约束。
pub fn validate_remote_release_security(release: &RemoteRelease) -> Result<(), UpdaterConfigError> {
    match &release.data {
        RemoteReleaseInner::Dynamic(platform) => {
            validate_download_url(platform.url.as_str())?;
            if platform.signature.trim().is_empty() {
                return Err(UpdaterConfigError::MissingSignature {
                    target: "dynamic".to_string(),
                });
            }
            Ok(())
        }
        RemoteReleaseInner::Static { platforms } => {
            if platforms.is_empty() {
                return Err(UpdaterConfigError::EmptyPlatforms);
            }
            for (target, platform) in platforms {
                validate_download_url(platform.url.as_str())?;
                if platform.signature.trim().is_empty() {
                    return Err(UpdaterConfigError::MissingSignature {
                        target: target.clone(),
                    });
                }
            }
            Ok(())
        }
    }
}

/// 校验 Tauri 配置中的 `pubkey` 是否为合法的 Base64 编码 Minisign 公钥，并区分开发占位公钥。
pub fn validate_pubkey_format(pubkey_b64: &str) -> Result<PubkeyKind, UpdaterConfigError> {
    let trimmed = pubkey_b64.trim();
    if trimmed.is_empty() {
        return Err(UpdaterConfigError::InvalidPubkeyFormat {
            reason: "公钥不能为空".to_string(),
        });
    }

    let decoded_bytes = decode_standard_base64(trimmed).map_err(|reason| {
        UpdaterConfigError::InvalidPubkeyFormat {
            reason: format!("外层 Base64 解码失败：{reason}"),
        }
    })?;

    let decoded_text = String::from_utf8(decoded_bytes).map_err(|err| {
        UpdaterConfigError::InvalidPubkeyFormat {
            reason: format!("解码结果不是合法 UTF-8：{err}"),
        }
    })?;

    let mut lines = decoded_text.lines();
    let comment_line = lines
        .next()
        .ok_or_else(|| UpdaterConfigError::InvalidPubkeyFormat {
            reason: "缺少 Minisign 注释行".to_string(),
        })?;
    let key_line = lines
        .next()
        .ok_or_else(|| UpdaterConfigError::InvalidPubkeyFormat {
            reason: "缺少 Minisign 公钥载荷行".to_string(),
        })?;

    if !comment_line.starts_with("untrusted comment:") {
        return Err(UpdaterConfigError::InvalidPubkeyFormat {
            reason: "首行必须以 `untrusted comment:` 开头".to_string(),
        });
    }

    let raw_key = decode_standard_base64(key_line.trim()).map_err(|reason| {
        UpdaterConfigError::InvalidPubkeyFormat {
            reason: format!("Minisign 公钥载荷 Base64 解码失败：{reason}"),
        }
    })?;

    if raw_key.len() != MINISIGN_RAW_PUBKEY_LEN {
        return Err(UpdaterConfigError::InvalidPubkeyFormat {
            reason: format!(
                "Minisign 公钥字节长度应为 {MINISIGN_RAW_PUBKEY_LEN}，实际为 {}",
                raw_key.len()
            ),
        });
    }

    if &raw_key[..2] != b"Ed" {
        return Err(UpdaterConfigError::InvalidPubkeyFormat {
            reason: "Minisign 公钥算法标识必须为 `Ed`".to_string(),
        });
    }

    if comment_line.contains(DEV_PLACEHOLDER_PUBKEY_MARKER) {
        Ok(PubkeyKind::DevPlaceholder)
    } else {
        Ok(PubkeyKind::Release)
    }
}

/// 启动期校验 `tauri.conf.json` 中的 `plugins.updater` 配置。
pub fn validate_app_updater_config<R: tauri::Runtime>(
    app: &tauri::App<R>,
) -> Result<(), UpdaterConfigError> {
    let updater_cfg = app
        .config()
        .plugins
        .0
        .get("updater")
        .ok_or(UpdaterConfigError::MissingUpdaterConfig)?;

    let endpoints_val = updater_cfg
        .get("endpoints")
        .and_then(|v| v.as_array())
        .ok_or(UpdaterConfigError::EmptyEndpoints)?;

    let mut endpoints = Vec::with_capacity(endpoints_val.len());
    for (index, item) in endpoints_val.iter().enumerate() {
        let Some(url) = item.as_str() else {
            return Err(UpdaterConfigError::EmptyEndpoint { index });
        };
        endpoints.push(url);
    }
    validate_updater_endpoints(&endpoints)?;

    let pubkey = updater_cfg
        .get("pubkey")
        .and_then(|v| v.as_str())
        .ok_or_else(|| UpdaterConfigError::InvalidPubkeyFormat {
            reason: "缺少 pubkey 字段".to_string(),
        })?;
    let _ = validate_pubkey_format(pubkey)?;

    Ok(())
}

/// 纯标准库实现的标准 Base64 解码器，避免为校验公钥引入额外第三方依赖。
fn decode_standard_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("长度必须是 4 的非零倍数".to_string());
    }

    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err("长度必须是 4 的非零倍数".to_string());
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let is_last = chunk_idx + 1 == chunks.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;

        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err("填充符 `=` 只能出现在末尾".to_string());
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_byte, b'=') => {
                if !is_last {
                    return Err("填充符 `=` 只能出现在末尾".to_string());
                }
                let c = b64_val(c_byte)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) => return Err("非法的 Base64 填充位置".to_string()),
            (c_byte, d_byte) => {
                let c = b64_val(c_byte)?;
                let d = b64_val(d_byte)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }

    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(format!("包含非法字符 0x{other:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use tauri::Url;
    use tauri_plugin_updater::{
        ReleaseManifestPlatform, RemoteRelease, RemoteReleaseInner, UpdaterExt,
    };

    use super::*;

    /// 一次性临时测试密钥对产出的公开公钥（对应私钥在生成测试向量后已彻底销毁，不入库）。
    const TEST_SIGNER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEY4NjI4MjFGOUM2NkI1QkMKUldTOHRXYWNINEppK0Z3anBCdThlTUN5SU1rS2JJdUhTbHVicU11VVBqcHJlMFNKSTdrMHJ1TXQK";
    /// 使用上方测试密钥对为 `TEST_UPDATE_PAYLOAD`（`--app-version 0.2.0`）签发的公开签名。
    const TEST_VALID_SIGNATURE: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVTOHRXYWNINEppK0RTUjF2UXJFUVo5NzZkMUJYY1crQmhvK2s5ejRtTFp4RXdVMnNwZWdUN0VkVGxIRDNBSXgrSFBjdjlTL1hpMVVoNmVGYlIwc3o0MVhZeXpIUzlQTUFZPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk3ODYyMzMxCWZpbGU6cGF5bG9hZC5iaW4JdmVyc2lvbjowLjIuMApOUitqL1VSWEpialN5RzlZbWV0azlIYXcwT0NGMVRXVjl6QzF0RTljYjdmbTJvWHJZUFM5S0Q2ODJzb1ptNGpHZzhockc1SFJKTjVtSitRZTFZQk5EQT09Cg==";
    const TEST_UPDATE_PAYLOAD: &[u8] = b"opskeel-updater-test-payload-v0.2.0";

    /// 开发占位公钥（与 tauri.conf.json 中一致，全零 Ed25519 占位，无对应私钥）。
    const DEV_PLACEHOLDER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IERFVi1QTEFDRUhPTERFUi1SRVBMQUNFLUJFRk9SRS1SRUxFQVNFIChtaW5pc2lnbiBwdWJsaWMga2V5OiAwMDAwMDAwMDAwMDAwMDAwKQpSV1FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQo=";

    #[test]
    fn accepts_valid_https_endpoints() {
        assert_eq!(
            validate_updater_endpoints(&[
                DEFAULT_UPDATER_ENDPOINT,
                "https://mirror.example.com/opskeel/latest.json",
            ]),
            Ok(())
        );
    }

    #[test]
    fn rejects_empty_and_non_https_endpoints() {
        assert_eq!(
            validate_updater_endpoints(&[]),
            Err(UpdaterConfigError::EmptyEndpoints)
        );
        assert_eq!(
            validate_updater_endpoints(&["   "]),
            Err(UpdaterConfigError::EmptyEndpoint { index: 0 })
        );
        assert!(matches!(
            validate_updater_endpoints(&["http://github.com/tokgolich/OpsKeel/releases/latest.json"]),
            Err(UpdaterConfigError::InsecureEndpointScheme { index: 0, scheme, .. }) if scheme == "http"
        ));
        assert!(matches!(
            validate_updater_endpoints(&["file:///tmp/latest.json"]),
            Err(UpdaterConfigError::InsecureEndpointScheme { index: 0, scheme, .. }) if scheme == "file"
        ));
        assert!(matches!(
            validate_updater_endpoints(&["ftp://example.com/latest.json"]),
            Err(UpdaterConfigError::InsecureEndpointScheme { index: 0, scheme, .. }) if scheme == "ftp"
        ));
        assert!(matches!(
            validate_updater_endpoints(&["not a url"]),
            Err(UpdaterConfigError::InvalidEndpointUrl { index: 0, .. })
        ));
        assert!(matches!(
            validate_updater_endpoints(&[" https://example.com/latest.json"]),
            Err(UpdaterConfigError::InvalidEndpointUrl { index: 0, .. })
        ));
        assert!(matches!(
            validate_updater_endpoints(&["https://user:pass@example.com/latest.json"]),
            Err(UpdaterConfigError::EmbeddedCredentials { .. })
        ));
    }

    #[test]
    fn rejects_plaintext_http_download_url_and_missing_signature() {
        assert_eq!(
            validate_download_url(
                "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/OpsKeel.tar.gz"
            ),
            Ok(())
        );
        assert!(matches!(
            validate_download_url("http://evil.example.com/OpsKeel.tar.gz"),
            Err(UpdaterConfigError::InsecureDownloadUrl { scheme, .. }) if scheme == "http"
        ));

        let http_release = RemoteRelease {
            version: "0.2.0".parse().expect("valid semver"),
            notes: None,
            pub_date: None,
            data: RemoteReleaseInner::Static {
                platforms: HashMap::from([(
                    "darwin-aarch64".to_string(),
                    ReleaseManifestPlatform {
                        url: Url::parse("http://evil.example.com/OpsKeel.tar.gz")
                            .expect("valid url"),
                        signature: TEST_VALID_SIGNATURE.to_string(),
                    },
                )]),
            },
        };
        assert!(matches!(
            validate_remote_release_security(&http_release),
            Err(UpdaterConfigError::InsecureDownloadUrl { scheme, .. }) if scheme == "http"
        ));

        let unsigned_release = RemoteRelease {
            version: "0.2.0".parse().expect("valid semver"),
            notes: None,
            pub_date: None,
            data: RemoteReleaseInner::Dynamic(ReleaseManifestPlatform {
                url: Url::parse(
                    "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/OpsKeel.tar.gz",
                )
                .expect("valid url"),
                signature: "   ".to_string(),
            }),
        };
        assert_eq!(
            validate_remote_release_security(&unsigned_release),
            Err(UpdaterConfigError::MissingSignature {
                target: "dynamic".to_string()
            })
        );
    }

    #[test]
    fn validates_pubkey_format_and_distinguishes_dev_placeholder() {
        assert_eq!(
            validate_pubkey_format(DEV_PLACEHOLDER_PUBKEY),
            Ok(PubkeyKind::DevPlaceholder)
        );
        assert_eq!(
            validate_pubkey_format(TEST_SIGNER_PUBKEY),
            Ok(PubkeyKind::Release)
        );
        assert!(validate_pubkey_format("").is_err());
        assert!(validate_pubkey_format("not-valid-base64!!!").is_err());
    }

    fn mock_app_from_repo_config() -> tauri::App<tauri::test::MockRuntime> {
        let mut ctx = tauri::test::mock_context(tauri::test::noop_assets());
        *ctx.config_mut() = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("反序列化仓库 tauri.conf.json 失败");
        tauri::test::mock_builder()
            .plugin(tauri_plugin_process::init())
            .plugin(tauri_plugin_updater::Builder::new().build())
            .build(ctx)
            .expect("构建测试 Tauri 应用失败")
    }

    #[test]
    fn repo_tauri_configs_satisfy_security_and_separation_invariants() {
        let base_conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).expect("解析 tauri.conf.json");
        let release_conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.release.conf.json"))
                .expect("解析 tauri.release.conf.json");
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json"))
                .expect("解析 capabilities/default.json");

        assert_eq!(
            base_conf["bundle"]["createUpdaterArtifacts"].as_bool(),
            Some(false),
            "基础 tauri.conf.json 必须保持 createUpdaterArtifacts: false 以兼容无私钥开发/CI 构建"
        );
        assert_eq!(
            release_conf["bundle"]["createUpdaterArtifacts"].as_bool(),
            Some(true),
            "发布覆盖配置 tauri.release.conf.json 必须开启 createUpdaterArtifacts: true"
        );
        assert_eq!(
            base_conf["bundle"]["macOS"]["signingIdentity"].as_str(),
            Some("-"),
            "macOS 免费分发必须启用整包 ad-hoc 签名（signingIdentity: \"-\"），避免 Apple Silicon 仅留 linker-signed 导致 Gatekeeper 报已损坏"
        );

        let permissions: Vec<&str> = capability["permissions"]
            .as_array()
            .expect("permissions 必须是数组")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();

        // 最小权限核查：仅允许更新与重启权限，不开放文件系统/Shell/任意 HTTP/直接退出。
        assert_eq!(
            permissions,
            vec![
                "core:default",
                "updater:allow-check",
                "updater:allow-download",
                "updater:allow-install",
                "updater:allow-download-and-install",
                "process:allow-restart",
            ],
            "capabilities/default.json 必须严格收敛在最小权限集合"
        );
        assert_eq!(
            capability["windows"]
                .as_array()
                .expect("windows 必须是数组")
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>(),
            vec!["main"],
            "权限必须仅授予主窗口 main"
        );

        // 通过 mock Tauri 应用实测读取并校验仓库内真实 tauri.conf.json 配置。
        let app = mock_app_from_repo_config();
        assert_eq!(validate_app_updater_config(&app), Ok(()));
    }

    #[test]
    fn tauri_updater_verifies_valid_signature_and_hard_rejects_tampering_and_wrong_pubkey() {
        let app = mock_app_from_repo_config();

        let unique_name = format!(
            "opskeel-t014-target-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let fake_target = std::env::temp_dir().join(unique_name);
        let original_bytes = b"original-opskeel-binary-v0.1.0";
        std::fs::write(&fake_target, original_bytes).expect("写入模拟本地目标文件失败");

        let manifest_json = format!(
            r#"{{
                "version": "0.2.0",
                "notes": "测试更新说明",
                "pub_date": "2026-12-21T12:00:00Z",
                "platforms": {{
                    "darwin-aarch64": {{
                        "url": "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/OpsKeel.app.tar.gz",
                        "signature": "{TEST_VALID_SIGNATURE}"
                    }}
                }}
            }}"#
        );

        // 1. 合法签名 + 匹配公钥 + 未篡改包 -> verify 通过
        let valid_updater = app
            .updater_builder()
            .pubkey(TEST_SIGNER_PUBKEY)
            .target("darwin-aarch64")
            .executable_path(&fake_target)
            .build()
            .expect("创建测试 updater 失败");
        let valid_update = valid_updater
            .restore_update(manifest_json.parse().expect("合法测试清单 JSON"))
            .expect("解析合法清单失败")
            .expect("应识别出 0.2.0 新版本");
        assert!(
            valid_update.verify(TEST_UPDATE_PAYLOAD).is_ok(),
            "合法签名与未篡改载荷应通过验签"
        );

        // 2. 篡改包中 1 字节 -> verify 与 install 均硬拒绝，且不得修改本地目标文件
        let mut tampered_payload = TEST_UPDATE_PAYLOAD.to_vec();
        tampered_payload[0] ^= 0x01;
        assert!(
            valid_update.verify(&tampered_payload).is_err(),
            "篡改 1 字节后必须拒绝验签"
        );
        assert!(
            valid_update.install(&tampered_payload).is_err(),
            "篡改包在 install 阶段必须在覆盖前硬拒绝"
        );
        assert_eq!(
            std::fs::read(&fake_target).expect("回读模拟本地文件失败"),
            original_bytes,
            "验签失败后严禁改动本地应用文件"
        );

        // 3. 公钥不匹配（使用开发占位公钥校验合法签名包）-> verify 与 install 均硬拒绝且本地文件完好
        let wrong_key_updater = app
            .updater_builder()
            .pubkey(DEV_PLACEHOLDER_PUBKEY)
            .target("darwin-aarch64")
            .executable_path(&fake_target)
            .build()
            .expect("创建错误公钥 updater 失败");
        let wrong_key_update = wrong_key_updater
            .restore_update(manifest_json.parse().expect("合法测试清单 JSON"))
            .expect("解析清单失败")
            .expect("应识别出新版本");
        assert!(
            wrong_key_update.verify(TEST_UPDATE_PAYLOAD).is_err(),
            "公钥不匹配时必须拒绝验签"
        );
        assert!(
            wrong_key_update.install(TEST_UPDATE_PAYLOAD).is_err(),
            "公钥不匹配时 install 必须硬拒绝"
        );
        assert_eq!(
            std::fs::read(&fake_target).expect("回读模拟本地文件失败"),
            original_bytes
        );

        // 4. 缺失 signature 字段的清单 -> 反序列化直接硬拒绝
        let missing_sig_manifest = r#"{
            "version": "0.2.0",
            "platforms": {
                "darwin-aarch64": {
                    "url": "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/OpsKeel.app.tar.gz"
                }
            }
        }"#;
        assert!(
            valid_updater
                .restore_update(missing_sig_manifest.parse().expect("JSON"))
                .is_err(),
            "缺失 signature 字段的清单必须被拒绝"
        );

        // 5. 版本号替换攻击（声称 0.3.0 但复用 0.2.0 的签名包）-> SignedVersionMismatch 硬拒绝
        let spoofed_version_manifest = format!(
            r#"{{
                "version": "0.3.0",
                "platforms": {{
                    "darwin-aarch64": {{
                        "url": "https://github.com/tokgolich/OpsKeel/releases/download/v0.3.0/OpsKeel.app.tar.gz",
                        "signature": "{TEST_VALID_SIGNATURE}"
                    }}
                }}
            }}"#
        );
        let spoofed_update = valid_updater
            .restore_update(spoofed_version_manifest.parse().expect("JSON"))
            .expect("解析清单")
            .expect("识别高版本");
        assert!(
            spoofed_update.verify(TEST_UPDATE_PAYLOAD).is_err(),
            "声称版本与签名受信任注释版本不一致时必须硬拒绝"
        );

        let _ = std::fs::remove_file(&fake_target);
    }
}
