//! 哈希链：规范化编码与哈希计算。
//!
//! # 规范化方式（v1，确定且无歧义）
//!
//! 每行的哈希为：
//!
//! ```text
//! hash = lower_hex( sha256( prev_hash_ascii || canonical ) )
//! ```
//!
//! - `prev_hash_ascii`：上一行 `hash` 列的 64 个小写十六进制 ASCII 字节；首行使用固定创世值
//!   [`GENESIS_HASH`]（64 个 `0`）。
//! - `canonical`：按**固定顺序**对以下字段逐个编码后拼接：
//!   1. 版本标签 `"opskeel-audit/v1"`（文本）；
//!   2. `seq`（整数）；
//!   3. 内容列，顺序见 [`CONTENT_COLUMNS`]（与迁移中表的列顺序一致，不含 `seq`、`prev_hash`、`hash`）。
//!      每列先编码列名（文本），再编码列值。
//! - 单个值的编码（类型标签 + 长度前缀，杜绝 `("ab","c")` 与 `("a","bc")`、`NULL` 与空串之类的歧义）：
//!   - `NULL`    → `0x4E`（`'N'`）
//!   - 整数      → `0x49`（`'I'`）+ 8 字节大端 `i64`
//!   - 文本      → `0x54`（`'T'`）+ 8 字节大端 `u64` 字节长度 + UTF-8 字节
//!
//! 写入与校验都从“数据库里实际存的列值”（NULL / INTEGER / TEXT）计算，二者共用本模块，
//! 不经过任何结构体序列化，因此与 Rust 字段顺序、serde 行为无关。
//!
//! 局限：哈希链只能发现“链中间”的改动、删除与插入；整段截掉末尾若干行后剩余部分仍自洽，
//! 需要外部锚点（如定期把链头哈希导出或展示给用户）才能发现，留待后续任务。

use sha2::{Digest, Sha256};

/// 首行 `prev_hash` 的固定创世值：64 个 `0`。
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// 规范化格式版本标签，格式变化时必须换新标签并新增迁移。
pub const CANONICAL_VERSION: &str = "opskeel-audit/v1";

/// 参与哈希的内容列，按固定顺序（契约第 9 节列顺序，去掉 `seq`、`prev_hash`、`hash`；
/// `grant_id` 为 T006 返工按用户确认新增，紧随 `session_id`）。
pub const CONTENT_COLUMNS: [&str; 19] = [
    "invocation_id",
    "ts",
    "principal_kind",
    "principal_label",
    "session_id",
    "grant_id",
    "capability",
    "connection_id",
    "environment",
    "payload_redacted",
    "params_hash",
    "risk_level",
    "risk_reasons",
    "decision",
    "approver",
    "outcome",
    "rows_affected",
    "duration_ms",
    "error",
];

/// 数据库中一个单元格的原始值（只会出现这三种存储类型；其他类型视为损坏）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cell {
    Null,
    Int(i64),
    Text(String),
}

fn encode_text(buf: &mut Vec<u8>, s: &str) {
    buf.push(b'T');
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn encode_cell(buf: &mut Vec<u8>, cell: &Cell) {
    match cell {
        Cell::Null => buf.push(b'N'),
        Cell::Int(v) => {
            buf.push(b'I');
            buf.extend_from_slice(&v.to_be_bytes());
        }
        Cell::Text(s) => encode_text(buf, s),
    }
}

/// 生成某行的规范化内容（不含 prev_hash 前缀）。
pub(crate) fn canonical(seq: i64, cells: &[Cell; 19]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    encode_text(&mut buf, CANONICAL_VERSION);
    encode_cell(&mut buf, &Cell::Int(seq));
    for (name, cell) in CONTENT_COLUMNS.iter().zip(cells.iter()) {
        encode_text(&mut buf, name);
        encode_cell(&mut buf, cell);
    }
    buf
}

/// 计算行哈希：`sha256(prev_hash || canonical)`，返回 64 位小写十六进制。
pub(crate) fn row_hash(prev_hash: &str, seq: i64, cells: &[Cell; 19]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical(seq, cells));
    to_hex(&hasher.finalize())
}

/// 小写十六进制编码。
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 解析 64 位十六进制为 32 字节；格式不对返回 `None`。
pub(crate) fn from_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> [Cell; 19] {
        std::array::from_fn(|i| match i % 3 {
            0 => Cell::Null,
            1 => Cell::Int(i as i64),
            _ => Cell::Text(format!("v{i}")),
        })
    }

    #[test]
    fn genesis_is_64_zero_hex() {
        assert_eq!(GENESIS_HASH.len(), 64);
        assert_eq!(from_hex32(GENESIS_HASH), Some([0u8; 32]));
    }

    #[test]
    fn hash_is_deterministic_and_hex() {
        let cells = sample();
        let a = row_hash(GENESIS_HASH, 1, &cells);
        let b = row_hash(GENESIS_HASH, 1, &cells);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert!(from_hex32(&a).is_some());
    }

    #[test]
    fn hash_depends_on_prev_seq_and_every_cell() {
        let cells = sample();
        let base = row_hash(GENESIS_HASH, 1, &cells);
        assert_ne!(base, row_hash(&"1".repeat(64), 1, &cells));
        assert_ne!(base, row_hash(GENESIS_HASH, 2, &cells));
        for i in 0..19 {
            let mut changed = cells.clone();
            changed[i] = Cell::Text("changed".into());
            assert_ne!(
                base,
                row_hash(GENESIS_HASH, 1, &changed),
                "列 {i} 未参与哈希"
            );
        }
    }

    #[test]
    fn encoding_has_no_boundary_or_type_ambiguity() {
        let mut a: [Cell; 19] = std::array::from_fn(|_| Cell::Null);
        let mut b = a.clone();
        a[0] = Cell::Text("ab".into());
        a[1] = Cell::Text("c".into());
        b[0] = Cell::Text("a".into());
        b[1] = Cell::Text("bc".into());
        assert_ne!(canonical(1, &a), canonical(1, &b));

        // NULL、空串、整数 0、文本 "0" 互不相同
        let variants = [
            Cell::Null,
            Cell::Text(String::new()),
            Cell::Int(0),
            Cell::Text("0".into()),
        ];
        let encoded: Vec<Vec<u8>> = variants
            .iter()
            .map(|v| {
                let mut c: [Cell; 19] = std::array::from_fn(|_| Cell::Null);
                c[5] = v.clone();
                canonical(1, &c)
            })
            .collect();
        for i in 0..encoded.len() {
            for j in (i + 1)..encoded.len() {
                assert_ne!(encoded[i], encoded[j]);
            }
        }
    }

    #[test]
    fn hex_roundtrip_and_rejects_bad_input() {
        let bytes: [u8; 32] = std::array::from_fn(|i| (i * 7) as u8);
        assert_eq!(from_hex32(&to_hex(&bytes)), Some(bytes));
        assert_eq!(from_hex32("zz"), None);
        assert_eq!(from_hex32(&"G".repeat(64)), None);
        assert_eq!(from_hex32(&"A".repeat(64)), None, "只接受小写");
    }
}
