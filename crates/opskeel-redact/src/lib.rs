//! 结果集与载荷脱敏及体量裁剪层（契约 `docs/20261212-capability-policy-contract.md` §6.4、§10、§17）。
//!
//! 公开能力：
//! - [`redact_output`] / [`Redactor::redact_output`]：按主体分流——[`opskeel_core::Principal::Human`]
//!   保持原始数据，非人工主体（内置 Agent / ACP / MCP / CLI）依次执行连接级列覆盖、默认列名掩码、
//!   值内容正则与高熵脱敏、以及体量裁剪（默认 200 行 / 64 KB）；
//! - [`redact_payload`] / [`redact_payload_value`]：无论人工或自动主体，写入审计 `payload_redacted`
//!   前均清除 SQL / Shell / Redis / JSON 中内嵌的口令、私钥、JWT、AK 与高熵密钥；
//! - [`Redactor::redact_preview`]：向非人工主体展示预览前的脱敏过滤；
//! - [`is_sensitive_column`]：默认敏感列名判定。
//!
//! # 安全边界（[ADR-001](../../docs/20261216-adr-001-safety-rules-and-preview.md) §2.4）
//! 本层为「第二道防线」：列名与值正则脱敏无法防范刻意改列别名（如 `SELECT phone AS x`）或非结构化正文中的隐性 PII，
//! 须配合数据库只读账号与最小权限服务器账号作为第一道硬防线，并可按连接配置 [`ConnectionColumnRule`] 显式隐藏或掩码业务敏感列。

mod engine;
mod error;
mod limits;
mod rules;
mod values;

pub use engine::{RedactedOutput, RedactionStats, Redactor, redact_output};
pub use error::RedactError;
pub use limits::{
    DEFAULT_MAX_BYTES, DEFAULT_MAX_ROWS, HARD_MAX_BYTES, HARD_MAX_ROWS, OutputLimits,
    TruncationReason, TruncationSummary, floor_char_boundary,
};
pub use rules::{
    ColumnAction, ConnectionColumnRule, ConnectionRules, MASK_PLACEHOLDER, OutputContext,
    is_sensitive_column,
};
pub use values::{redact_payload, redact_payload_value};

/// 本 crate 的包名，用于骨架冒烟测试与诊断输出。
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// 本 crate 直接依赖的内部 crate（与 Cargo.toml 一致，方向见契约第 2 节）。
pub const INTERNAL_DEPS: &[&str] = &[opskeel_core::CRATE_NAME];

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_crate_identity() {
        assert_eq!(super::CRATE_NAME, "opskeel-redact");
        let expected: &[&str] = &["opskeel-core"];
        assert_eq!(super::INTERNAL_DEPS, expected);
    }
}
