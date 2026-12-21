//! SQLite / MySQL / PostgreSQL 行数据到 `serde_json::Value` 与列元数据的通用安全解码器。

use serde_json::{Number, Value};
use sqlx::mysql::MySqlRow;
use sqlx::postgres::{PgRow, PgValueFormat};
use sqlx::sqlite::SqliteRow;
use sqlx::{Column, Row, TypeInfo, ValueRef};
use time::{Date, OffsetDateTime, PrimitiveDateTime, Time};
use uuid::Uuid;

use crate::error::{ConnError, sanitize_message};
use crate::types::{DbEngine, QueryColumn};

/// 从任意 SQLite 行提取列元数据。
pub(crate) fn sqlite_columns(row: &SqliteRow) -> Vec<QueryColumn> {
    row.columns()
        .iter()
        .map(|col| QueryColumn {
            name: col.name().to_owned(),
            type_name: col.type_info().name().to_owned(),
        })
        .collect()
}

/// 从任意 MySQL 行提取列元数据。
pub(crate) fn mysql_columns(row: &MySqlRow) -> Vec<QueryColumn> {
    row.columns()
        .iter()
        .map(|col| QueryColumn {
            name: col.name().to_owned(),
            type_name: col.type_info().name().to_owned(),
        })
        .collect()
}

/// 从任意 PostgreSQL 行提取列元数据。
pub(crate) fn pg_columns(row: &PgRow) -> Vec<QueryColumn> {
    row.columns()
        .iter()
        .map(|col| QueryColumn {
            name: col.name().to_owned(),
            type_name: col.type_info().name().to_owned(),
        })
        .collect()
}

/// 将 `SqliteRow` 安全解码为一行 JSON 值。
pub(crate) fn decode_sqlite_row(row: &SqliteRow) -> Result<Vec<Value>, ConnError> {
    let mut values = Vec::with_capacity(row.len());
    for idx in 0..row.len() {
        let col_name = row.column(idx).name();
        let raw = row.try_get_raw(idx).map_err(|e| ConnError::DecodeFailed {
            engine: DbEngine::Sqlite,
            column: col_name.to_owned(),
            detail: sanitize_message(&e.to_string(), &[]),
        })?;
        if raw.is_null() {
            values.push(Value::Null);
            continue;
        }

        // SQLite 是动态类型系统：`ValueRef::type_info().name()` 反映实际单元格存储类型，
        // 而 `Column::type_info().name()` 反映表声明类型（例如 BOOLEAN 列的存储类为 INTEGER）。
        let decl_type = row.column(idx).type_info().name().to_ascii_uppercase();
        let val_type = raw.type_info().name().to_ascii_uppercase();
        let cell = match val_type.as_str() {
            "NULL" => Value::Null,
            "BOOLEAN" => {
                if let Ok(b) = row.try_get::<bool, _>(idx) {
                    Value::Bool(b)
                } else if let Ok(v) = row.try_get::<i64, _>(idx) {
                    Value::Number(v.into())
                } else {
                    decode_sqlite_fallback(row, idx, col_name)?
                }
            }
            "INTEGER" => {
                if let Ok(v) = row.try_get::<i64, _>(idx) {
                    if matches!(decl_type.as_str(), "BOOLEAN" | "BOOL") && (v == 0 || v == 1) {
                        Value::Bool(v != 0)
                    } else {
                        Value::Number(v.into())
                    }
                } else {
                    decode_sqlite_fallback(row, idx, col_name)?
                }
            }
            "REAL" => {
                if let Ok(v) = row.try_get::<f64, _>(idx) {
                    f64_to_json(v)
                } else {
                    decode_sqlite_fallback(row, idx, col_name)?
                }
            }
            "TEXT" | "DATE" | "TIME" | "DATETIME" => {
                if let Ok(s) = row.try_get::<String, _>(idx) {
                    Value::String(s)
                } else {
                    decode_sqlite_fallback(row, idx, col_name)?
                }
            }
            "BLOB" => {
                if let Ok(bytes) = row.try_get::<Vec<u8>, _>(idx) {
                    Value::String(bytes_to_hex(&bytes))
                } else {
                    decode_sqlite_fallback(row, idx, col_name)?
                }
            }
            _ => decode_sqlite_fallback(row, idx, col_name)?,
        };
        values.push(cell);
    }
    Ok(values)
}

fn decode_sqlite_fallback(row: &SqliteRow, idx: usize, col_name: &str) -> Result<Value, ConnError> {
    if let Ok(v) = row.try_get::<i64, _>(idx) {
        return Ok(Value::Number(v.into()));
    }
    if let Ok(v) = row.try_get::<f64, _>(idx) {
        return Ok(f64_to_json(v));
    }
    if let Ok(s) = row.try_get::<String, _>(idx) {
        return Ok(Value::String(s));
    }
    if let Ok(bytes) = row.try_get::<Vec<u8>, _>(idx) {
        return Ok(Value::String(bytes_to_hex(&bytes)));
    }
    Err(ConnError::DecodeFailed {
        engine: DbEngine::Sqlite,
        column: col_name.to_owned(),
        detail: "无法解码 SQLite 单元格值".into(),
    })
}

/// 将 `MySqlRow` 安全解码为一行 JSON 值。
pub(crate) fn decode_mysql_row(row: &MySqlRow) -> Result<Vec<Value>, ConnError> {
    let mut values = Vec::with_capacity(row.len());
    for idx in 0..row.len() {
        let col = row.column(idx);
        let col_name = col.name();
        let raw = row.try_get_raw(idx).map_err(|e| ConnError::DecodeFailed {
            engine: DbEngine::Mysql,
            column: col_name.to_owned(),
            detail: sanitize_message(&e.to_string(), &[]),
        })?;
        if raw.is_null() {
            values.push(Value::Null);
            continue;
        }

        let ty = col.type_info().name().to_ascii_uppercase();
        let cell = match ty.as_str() {
            "BOOLEAN" | "BOOL" => row
                .try_get::<bool, _>(idx)
                .map(Value::Bool)
                .or_else(|_| row.try_get::<i64, _>(idx).map(|v| Value::Number(v.into())))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => row
                .try_get::<i64, _>(idx)
                .map(|v| Value::Number(v.into()))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED" | "INT UNSIGNED"
            | "BIGINT UNSIGNED" | "YEAR" => row
                .try_get::<u64, _>(idx)
                .map(|v| Value::Number(v.into()))
                .or_else(|_| row.try_get::<i64, _>(idx).map(|v| Value::Number(v.into())))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "FLOAT" => row
                .try_get::<f32, _>(idx)
                .map(|v| f64_to_json(f64::from(v)))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "DOUBLE" => row
                .try_get::<f64, _>(idx)
                .map(f64_to_json)
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "JSON" => row
                .try_get::<Value, _>(idx)
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "DATE" => row
                .try_get::<Date, _>(idx)
                .map(|d| Value::String(d.to_string()))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "TIME" => row
                .try_get::<Time, _>(idx)
                .map(|t| Value::String(t.to_string()))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "DATETIME" => row
                .try_get::<PrimitiveDateTime, _>(idx)
                .map(|dt| Value::String(dt.to_string()))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "TIMESTAMP" => row
                .try_get::<OffsetDateTime, _>(idx)
                .map(|ts| {
                    Value::String(
                        ts.format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_else(|_| ts.to_string()),
                    )
                })
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "BINARY" | "VARBINARY" | "TINYBLOB" | "BLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BIT" => row
                .try_get::<Vec<u8>, _>(idx)
                .map(|b| Value::String(bytes_to_hex(&b)))
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
            "DECIMAL" | "NUMERIC" | "NEWDECIMAL" => decode_mysql_unchecked_text_or_hex(row, idx),
            _ => row
                .try_get::<String, _>(idx)
                .map(Value::String)
                .unwrap_or_else(|_| decode_mysql_unchecked_text_or_hex(row, idx)),
        };
        values.push(cell);
    }
    Ok(values)
}

fn decode_mysql_unchecked_text_or_hex(row: &MySqlRow, idx: usize) -> Value {
    if let Ok(s) = row.try_get_unchecked::<String, _>(idx) {
        return Value::String(s);
    }
    if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(idx) {
        return match String::from_utf8(bytes) {
            Ok(s) => Value::String(s),
            Err(err) => Value::String(bytes_to_hex(err.as_bytes())),
        };
    }
    Value::Null
}

/// 将 `PgRow` 安全解码为一行 JSON 值。
pub(crate) fn decode_pg_row(row: &PgRow) -> Result<Vec<Value>, ConnError> {
    let mut values = Vec::with_capacity(row.len());
    for idx in 0..row.len() {
        let col = row.column(idx);
        let col_name = col.name();
        let raw = row.try_get_raw(idx).map_err(|e| ConnError::DecodeFailed {
            engine: DbEngine::Postgres,
            column: col_name.to_owned(),
            detail: sanitize_message(&e.to_string(), &[]),
        })?;
        if raw.is_null() {
            values.push(Value::Null);
            continue;
        }

        let ty = col.type_info().name().to_ascii_uppercase();
        let cell = match ty.as_str() {
            "BOOL" => row
                .try_get::<bool, _>(idx)
                .map(Value::Bool)
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "INT2" => row
                .try_get::<i16, _>(idx)
                .map(|v| Value::Number(v.into()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "INT4" => row
                .try_get::<i32, _>(idx)
                .map(|v| Value::Number(v.into()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "INT8" => row
                .try_get::<i64, _>(idx)
                .map(|v| Value::Number(v.into()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "FLOAT4" => row
                .try_get::<f32, _>(idx)
                .map(|v| f64_to_json(f64::from(v)))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "FLOAT8" => row
                .try_get::<f64, _>(idx)
                .map(f64_to_json)
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "JSON" | "JSONB" => row
                .try_get::<Value, _>(idx)
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "UUID" => row
                .try_get::<Uuid, _>(idx)
                .map(|u| Value::String(u.to_string()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "DATE" => row
                .try_get::<Date, _>(idx)
                .map(|d| Value::String(d.to_string()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "TIME" => row
                .try_get::<Time, _>(idx)
                .map(|t| Value::String(t.to_string()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "TIMESTAMP" => row
                .try_get::<PrimitiveDateTime, _>(idx)
                .map(|dt| Value::String(dt.to_string()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "TIMESTAMPTZ" => row
                .try_get::<OffsetDateTime, _>(idx)
                .map(|ts| {
                    Value::String(
                        ts.format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_else(|_| ts.to_string()),
                    )
                })
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "BYTEA" => row
                .try_get::<Vec<u8>, _>(idx)
                .map(|b| Value::String(bytes_to_hex(&b)))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "TEXT[]" | "VARCHAR[]" | "NAME[]" => row
                .try_get::<Vec<String>, _>(idx)
                .map(|arr| Value::Array(arr.into_iter().map(Value::String).collect()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "INT4[]" => row
                .try_get::<Vec<i32>, _>(idx)
                .map(|arr| Value::Array(arr.into_iter().map(|v| Value::Number(v.into())).collect()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            "INT8[]" => row
                .try_get::<Vec<i64>, _>(idx)
                .map(|arr| Value::Array(arr.into_iter().map(|v| Value::Number(v.into())).collect()))
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
            _ => row
                .try_get::<String, _>(idx)
                .map(Value::String)
                .unwrap_or_else(|_| decode_pg_fallback(row, idx)),
        };
        values.push(cell);
    }
    Ok(values)
}

fn decode_pg_fallback(row: &PgRow, idx: usize) -> Value {
    if let Ok(raw) = row.try_get_raw(idx) {
        if raw.is_null() {
            return Value::Null;
        }
        if matches!(raw.format(), PgValueFormat::Text)
            && let Ok(s) = raw.as_str()
        {
            return Value::String(s.to_owned());
        }
        if let Ok(bytes) = raw.as_bytes() {
            return match std::str::from_utf8(bytes) {
                Ok(s) if s.chars().all(|c| !c.is_control() || c.is_whitespace()) => {
                    Value::String(s.to_owned())
                }
                _ => Value::String(bytes_to_hex(bytes)),
            };
        }
    }
    if let Ok(s) = row.try_get_unchecked::<String, _>(idx) {
        return Value::String(s);
    }
    Value::Null
}

fn f64_to_json(v: f64) -> Value {
    Number::from_f64(v)
        .map(Value::Number)
        .unwrap_or_else(|| Value::String(v.to_string()))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_to_hex_and_non_finite_floats_are_valid_json() {
        assert_eq!(
            bytes_to_hex(&[0x00, 0xde, 0xad, 0xbe, 0xef]),
            "0x00deadbeef"
        );
        assert_eq!(f64_to_json(f64::NAN), Value::String("NaN".into()));
        assert_eq!(f64_to_json(f64::INFINITY), Value::String("inf".into()));
        assert_eq!(f64_to_json(3.5), serde_json::json!(3.5));
    }
}
