//! 零额外依赖的标准 Base64（RFC 4648）编解码，用于 PTY 原始字节块在 Tauri IPC 中无损传递。

const ENCODE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 将原始字节切片编码为标准 Base64 字符串。
pub(crate) fn encode_base64(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(ENCODE_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(ENCODE_TABLE[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(ENCODE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(ENCODE_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(ENCODE_TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// 将标准 Base64 字符串解码为原始字节向量。
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("Base64 长度必须是 4 的倍数".to_owned());
    }
    let decode_val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = decode_val(chunk[0]).ok_or_else(|| "Base64 包含非法字符".to_owned())?;
        let b = decode_val(chunk[1]).ok_or_else(|| "Base64 包含非法字符".to_owned())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("Base64 填充位非法".to_owned());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = decode_val(chunk[2]).ok_or_else(|| "Base64 包含非法字符".to_owned())?;
            out.push((a << 2) | (b >> 4));
            if chunk[3] == b'=' {
                if !is_last {
                    return Err("Base64 填充位非法".to_owned());
                }
                out.push((b << 4) | (c >> 2));
            } else {
                let d = decode_val(chunk[3]).ok_or_else(|| "Base64 包含非法字符".to_owned())?;
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
