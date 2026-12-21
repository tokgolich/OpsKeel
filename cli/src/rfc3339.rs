//! 零额外依赖的 RFC 3339 时间戳解析器（仅产出 `opskeel_dispatch::OffsetDateTime`）。
//!
//! 供 `opskeel audit search --since / --until` 使用，避免向 `opskeel-cli` 额外引入 `time` 直接依赖。

use opskeel_dispatch::OffsetDateTime;

/// 解析 RFC 3339 时间戳文本（支持 `Z`/`z` 或 `±HH:MM` 偏移量，以及可选小数秒）并归一化为 UTC [`OffsetDateTime`]。
pub fn parse_rfc3339(input: &str) -> Result<OffsetDateTime, String> {
    let s = input.trim();
    if !s.is_ascii() {
        return Err(format!("时间戳 `{input}` 包含非法非 ASCII 字符"));
    }
    let bytes = s.as_bytes();
    // 最短合法形式：`YYYY-MM-DDTHH:MM:SSZ`（20 字节）
    if bytes.len() < 20 {
        return Err(format!("时间戳 `{input}` 不是合法 RFC 3339 格式"));
    }

    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!("时间戳 `{input}` 日期或时间分隔符不符合 RFC 3339"));
    }

    let year = parse_u32_exact(&s[0..4], "年份")? as i64;
    let month = parse_u32_exact(&s[5..7], "月份")?;
    let day = parse_u32_exact(&s[8..10], "日期")?;
    let hour = parse_u32_exact(&s[11..13], "小时")?;
    let minute = parse_u32_exact(&s[14..16], "分钟")?;
    let second = parse_u32_exact(&s[17..19], "秒")?;

    if !(1..=12).contains(&month) {
        return Err(format!("时间戳 `{input}` 月份越界：{month}"));
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(format!(
            "时间戳 `{input}` 日期越界：{year}-{month:02}-{day:02}"
        ));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(format!(
            "时间戳 `{input}` 时分秒越界：{hour:02}:{minute:02}:{second:02}"
        ));
    }

    let mut pos = 19;
    let mut nanos: i128 = 0;
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac = &s[frac_start..pos];
        if frac.is_empty() {
            return Err(format!("时间戳 `{input}` 小数秒为空"));
        }
        let mut scale: i128 = 100_000_000;
        for ch in frac.bytes().take(9) {
            nanos += i128::from(ch - b'0') * scale;
            scale /= 10;
        }
    }

    let tz = &s[pos..];
    let offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6 && matches!(tz.as_bytes()[0], b'+' | b'-') && tz.as_bytes()[3] == b':' {
        let sign: i64 = if tz.as_bytes()[0] == b'-' { -1 } else { 1 };
        let tz_hour = parse_u32_exact(&tz[1..3], "时区小时")?;
        let tz_min = parse_u32_exact(&tz[4..6], "时区分钟")?;
        if tz_hour > 23 || tz_min > 59 {
            return Err(format!("时间戳 `{input}` 时区偏移越界：{tz}"));
        }
        sign * (i64::from(tz_hour) * 3600 + i64::from(tz_min) * 60)
    } else {
        return Err(format!("时间戳 `{input}` 缺少合法时区后缀（Z 或 ±HH:MM）"));
    };

    let days = days_from_civil(year, month, day);
    let secs_local =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let secs_utc = secs_local - offset_secs;
    let total_nanos = i128::from(secs_utc) * 1_000_000_000 + nanos;

    OffsetDateTime::from_unix_timestamp_nanos(total_nanos)
        .map_err(|e| format!("时间戳 `{input}` 超出有效范围：{e}"))
}

fn parse_u32_exact(slice: &str, label: &str) -> Result<u32, String> {
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{label}包含非数字字符：`{slice}`"));
    }
    slice
        .parse::<u32>()
        .map_err(|e| format!("解析{label} `{slice}` 失败：{e}"))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant 公历转 Unix 纪元天数算法（精确处理公元前/闰年）。
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use opskeel_dispatch::format_ts;

    use super::parse_rfc3339;

    #[test]
    fn parses_utc_and_offset_timestamps() {
        let ts = parse_rfc3339("2026-12-22T08:30:45.123456Z").expect("UTC 应合法");
        assert_eq!(format_ts(ts).unwrap(), "2026-12-22T08:30:45.123456Z");

        let with_offset = parse_rfc3339("2026-12-22T16:30:45+08:00").expect("+08:00 应合法");
        assert_eq!(
            format_ts(with_offset).unwrap(),
            "2026-12-22T08:30:45.000000Z"
        );

        let leap = parse_rfc3339("2024-02-29T23:59:59Z").expect("闰年 2 月 29 日应合法");
        assert_eq!(format_ts(leap).unwrap(), "2024-02-29T23:59:59.000000Z");
    }

    #[test]
    fn rejects_invalid_timestamps() {
        for bad in [
            "",
            "2026-12-22",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-22T24:00:00Z",
            "2026-12-22T10:00:00",
            "2026-12-22T10:00:00.Z",
            "2026-12-22T10:00:00+25:00",
            "2026-12-22T10:00:1中",
            "2026-12-22T10:00:00中",
            "中文2026-12-22T10:00:00Z",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }
}
