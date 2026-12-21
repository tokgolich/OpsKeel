//! SQLite / MySQL / PostgreSQL 三引擎数据库结构（Schema）元数据探测。
//!
//! 覆盖库/Schema、表/视图、列类型、可空性、默认值、主键顺序与索引元数据；
//! MySQL 与 PostgreSQL 均通过参数化 `information_schema` / `pg_catalog` 查询，零拼接注入风险；
//! SQLite 对 `PRAGMA` 所需的库名与表名统一走双引号严格转义，并安装受超时约束的 `progress_handler`，
//! 强超时时立即销毁脏连接，绝不污染连接池。

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use sqlx::mysql::MySqlPool;
use sqlx::postgres::PgPool;
use sqlx::sqlite::SqlitePool;
use sqlx::{AssertSqlSafe, Row};

use crate::error::{ConnError, duration_to_ms, map_sqlx_error};
use crate::manager::{CLOSE_GRACE, ENGINE_CANCEL_GRACE};
use crate::types::{
    ColumnSchema, DatabaseSchema, DbEngine, IndexSchema, SchemaFilter, SchemaSnapshot, TableKind,
    TableSchema,
};

const MYSQL_SYSTEM_SCHEMAS: &[&str] = &["information_schema", "mysql", "performance_schema", "sys"];

struct IndexAccumulator {
    unique: bool,
    is_primary: bool,
    columns: Vec<String>,
}

/// 探测 SQLite 数据库结构（含 `progress_handler` 超时硬中断与脏连接销毁保护）。
pub(crate) async fn inspect_sqlite_schema(
    pool: &SqlitePool,
    filter: &SchemaFilter,
    timeout: Duration,
) -> Result<SchemaSnapshot, ConnError> {
    let started = Instant::now();
    let deadline = started + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Sqlite,
                "inspect_schema",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation: "inspect_schema",
            timeout_ms: duration_to_ms(timeout),
        });
    }

    // 安装受本次 deadline 约束的 progress_handler（同时覆盖任何潜在旧 handler）。
    let install_res = tokio::time::timeout(remaining, async {
        let mut handle = conn.lock_handle().await?;
        handle.set_progress_handler(1_000, move || Instant::now() < deadline);
        Ok::<(), sqlx::Error>(())
    })
    .await;
    match install_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            return Err(map_sqlx_error(
                DbEngine::Sqlite,
                "inspect_schema",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            return Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let body_res = tokio::time::timeout(outer_limit, async {
        let db_rows = sqlx::query("PRAGMA database_list")
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Sqlite,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

        let mut db_names: Vec<String> = Vec::new();
        for row in db_rows {
            let name: String = row.try_get("name").unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            if let Some(target_db) = filter.database.as_deref() {
                if !name.eq_ignore_ascii_case(target_db) {
                    continue;
                }
            } else if !filter.include_system_schemas && name.eq_ignore_ascii_case("temp") {
                continue;
            }
            db_names.push(name);
        }

        let mut databases = Vec::with_capacity(db_names.len());
        for db_name in db_names {
            let q_db = quote_sqlite_ident(&db_name);
            let master_sql = if filter.include_views {
                format!(
                    "SELECT name, type FROM {q_db}.sqlite_master \
                     WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
                     ORDER BY name"
                )
            } else {
                format!(
                    "SELECT name, type FROM {q_db}.sqlite_master \
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
                     ORDER BY name"
                )
            };

            let tbl_rows = sqlx::query(AssertSqlSafe(master_sql))
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Sqlite,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;

            let mut tables = Vec::new();
            for row in tbl_rows {
                let table_name: String = row.try_get("name").unwrap_or_default();
                let obj_type: String = row.try_get("type").unwrap_or_default();
                if !matches_table_pattern(&table_name, filter.table_pattern.as_deref()) {
                    continue;
                }
                let kind = if obj_type.eq_ignore_ascii_case("view") {
                    TableKind::View
                } else {
                    TableKind::Table
                };

                let q_tbl = quote_sqlite_ident(&table_name);
                let col_sql = format!("PRAGMA {q_db}.table_info({q_tbl})");
                let col_rows = sqlx::query(AssertSqlSafe(col_sql))
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| {
                        map_sqlx_error(
                            DbEngine::Sqlite,
                            "inspect_schema",
                            timeout,
                            Instant::now() >= deadline,
                            &e,
                            &[],
                        )
                    })?;

                let mut columns = Vec::with_capacity(col_rows.len());
                let mut pk_pairs: Vec<(i64, String)> = Vec::new();
                for (pos, c_row) in col_rows.iter().enumerate() {
                    let name: String = c_row.try_get("name").unwrap_or_default();
                    let data_type: String = c_row.try_get("type").unwrap_or_default();
                    let notnull: i64 = c_row.try_get("notnull").unwrap_or(0);
                    let default_value: Option<String> = c_row.try_get("dflt_value").ok().flatten();
                    let pk: i64 = c_row.try_get("pk").unwrap_or(0);
                    let is_primary_key = pk > 0;
                    if is_primary_key {
                        pk_pairs.push((pk, name.clone()));
                    }
                    columns.push(ColumnSchema {
                        name,
                        data_type,
                        nullable: notnull == 0,
                        default_value,
                        is_primary_key,
                        ordinal_position: u32::try_from(pos + 1).unwrap_or(u32::MAX),
                    });
                }
                pk_pairs.sort_by_key(|(seq, _)| *seq);
                let primary_key: Vec<String> = pk_pairs.into_iter().map(|(_, n)| n).collect();

                let mut indexes = Vec::new();
                if kind == TableKind::Table {
                    let idx_list_sql = format!("PRAGMA {q_db}.index_list({q_tbl})");
                    let idx_rows = sqlx::query(AssertSqlSafe(idx_list_sql))
                        .fetch_all(&mut *conn)
                        .await
                        .map_err(|e| {
                            map_sqlx_error(
                                DbEngine::Sqlite,
                                "inspect_schema",
                                timeout,
                                Instant::now() >= deadline,
                                &e,
                                &[],
                            )
                        })?;

                    for idx_row in idx_rows {
                        let idx_name: String = idx_row.try_get("name").unwrap_or_default();
                        let unique: i64 = idx_row.try_get("unique").unwrap_or(0);
                        let origin: String = idx_row.try_get("origin").unwrap_or_default();
                        let q_idx = quote_sqlite_ident(&idx_name);
                        let idx_info_sql = format!("PRAGMA {q_db}.index_info({q_idx})");
                        let idx_col_rows = sqlx::query(AssertSqlSafe(idx_info_sql))
                            .fetch_all(&mut *conn)
                            .await
                            .map_err(|e| {
                                map_sqlx_error(
                                    DbEngine::Sqlite,
                                    "inspect_schema",
                                    timeout,
                                    Instant::now() >= deadline,
                                    &e,
                                    &[],
                                )
                            })?;

                        let mut seq_cols: Vec<(i64, String)> = idx_col_rows
                            .iter()
                            .filter_map(|r| {
                                let seqno: i64 = r.try_get("seqno").ok()?;
                                let col_name: Option<String> = r.try_get("name").ok().flatten();
                                Some((seqno, col_name.unwrap_or_else(|| "<expr>".into())))
                            })
                            .collect();
                        seq_cols.sort_by_key(|(seq, _)| *seq);

                        indexes.push(IndexSchema {
                            name: idx_name,
                            columns: seq_cols.into_iter().map(|(_, n)| n).collect(),
                            unique: unique != 0,
                            is_primary: origin.eq_ignore_ascii_case("pk"),
                        });
                    }

                    // SQLite 的 INTEGER PRIMARY KEY 是 rowid 别名，不会出现在 `index_list` 中；
                    // 若存在主键列但 `indexes` 中未列出 `is_primary`，补一条逻辑主键索引以与 MySQL/PG 语义对齐。
                    if !primary_key.is_empty() && !indexes.iter().any(|i| i.is_primary) {
                        indexes.insert(
                            0,
                            IndexSchema {
                                name: "PRIMARY".into(),
                                columns: primary_key.clone(),
                                unique: true,
                                is_primary: true,
                            },
                        );
                    }
                }

                tables.push(TableSchema {
                    name: table_name,
                    kind,
                    columns,
                    primary_key,
                    indexes,
                });
            }

            databases.push(DatabaseSchema {
                name: db_name,
                tables,
            });
        }

        Ok(SchemaSnapshot {
            engine: DbEngine::Sqlite,
            databases,
            duration_ms: duration_to_ms(started.elapsed()),
        })
    })
    .await;

    match body_res {
        Ok(inner) => {
            // 正常或引擎级报错返回时彻底卸载 progress_handler；若清理失败则销毁连接避免污染池。
            let cleared = tokio::time::timeout(CLOSE_GRACE, async {
                let mut handle = conn.lock_handle().await?;
                handle.set_progress_handler(0, || true);
                Ok::<(), sqlx::Error>(())
            })
            .await;
            if !matches!(cleared, Ok(Ok(()))) {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Err(_) => {
            // 外层强超时触发：立刻销毁脏连接，绝不把残留 handler 的连接归还连接池。
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

/// 探测 MySQL 数据库结构（全部走 `information_schema` 参数化查询，附超时清理与脏连接销毁）。
pub(crate) async fn inspect_mysql_schema(
    pool: &MySqlPool,
    default_database: Option<&str>,
    filter: &SchemaFilter,
    timeout: Duration,
) -> Result<SchemaSnapshot, ConnError> {
    let started = Instant::now();
    let deadline = started + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Mysql,
                "inspect_schema",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation: "inspect_schema",
            timeout_ms: duration_to_ms(timeout),
        });
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let body_res = tokio::time::timeout(outer_limit, async {
        let timeout_ms = duration_to_ms(remaining).max(1);
        let set_timeout_sql = format!("SET SESSION max_execution_time = {timeout_ms}");
        let set_timeout_ok = sqlx::query(AssertSqlSafe(set_timeout_sql))
            .execute(&mut *conn)
            .await
            .is_ok();

        let target_db = filter.database.as_deref().or(default_database);
        let run_inner: Result<SchemaSnapshot, ConnError> = async {
            let schema_rows = sqlx::query(
                "SELECT CAST(SCHEMA_NAME AS CHAR) AS schema_name \
                 FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Mysql,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

            let mut schemas: Vec<String> = Vec::new();
            for row in schema_rows {
                let name: String = row.try_get("schema_name").unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                if let Some(expected) = target_db {
                    if !name.eq_ignore_ascii_case(expected) {
                        continue;
                    }
                } else if !filter.include_system_schemas
                    && MYSQL_SYSTEM_SCHEMAS
                        .iter()
                        .any(|sys| sys.eq_ignore_ascii_case(&name))
                {
                    continue;
                }
                schemas.push(name);
            }

            let mut databases = Vec::with_capacity(schemas.len());
            for schema_name in schemas {
                let tbl_rows = sqlx::query(
                    "SELECT CAST(TABLE_NAME AS CHAR) AS table_name, \
                            CAST(TABLE_TYPE AS CHAR) AS table_type \
                     FROM information_schema.TABLES \
                     WHERE TABLE_SCHEMA = ? \
                     ORDER BY TABLE_NAME",
                )
                .bind(&schema_name)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Mysql,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;

                let mut table_order: Vec<(String, TableKind)> = Vec::new();
                let mut matched_names: BTreeSet<String> = BTreeSet::new();
                for row in tbl_rows {
                    let table_name: String = row.try_get("table_name").unwrap_or_default();
                    let table_type: String = row.try_get("table_type").unwrap_or_default();
                    let kind = if table_type.to_ascii_uppercase().contains("VIEW") {
                        if !filter.include_views {
                            continue;
                        }
                        TableKind::View
                    } else {
                        TableKind::Table
                    };
                    if !matches_table_pattern(&table_name, filter.table_pattern.as_deref()) {
                        continue;
                    }
                    matched_names.insert(table_name.clone());
                    table_order.push((table_name, kind));
                }

                let col_rows = sqlx::query(
                    "SELECT CAST(TABLE_NAME AS CHAR) AS table_name, \
                            CAST(COLUMN_NAME AS CHAR) AS column_name, \
                            CAST(COLUMN_TYPE AS CHAR) AS column_type, \
                            CAST(IS_NULLABLE AS CHAR) AS is_nullable, \
                            CAST(COLUMN_DEFAULT AS CHAR) AS column_default, \
                            CAST(COLUMN_KEY AS CHAR) AS column_key, \
                            CAST(ORDINAL_POSITION AS UNSIGNED) AS ordinal_position \
                     FROM information_schema.COLUMNS \
                     WHERE TABLE_SCHEMA = ? \
                     ORDER BY TABLE_NAME, ORDINAL_POSITION",
                )
                .bind(&schema_name)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Mysql,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;

                let mut cols_by_table: BTreeMap<String, Vec<ColumnSchema>> = BTreeMap::new();
                for row in col_rows {
                    let table_name: String = row.try_get("table_name").unwrap_or_default();
                    if !matched_names.contains(&table_name) {
                        continue;
                    }
                    let name: String = row.try_get("column_name").unwrap_or_default();
                    let data_type: String = row.try_get("column_type").unwrap_or_default();
                    let is_nullable: String = row.try_get("is_nullable").unwrap_or_default();
                    let default_value: Option<String> =
                        row.try_get("column_default").ok().flatten();
                    let column_key: String = row.try_get("column_key").unwrap_or_default();
                    let ordinal: u64 = row.try_get("ordinal_position").unwrap_or(0);

                    cols_by_table
                        .entry(table_name)
                        .or_default()
                        .push(ColumnSchema {
                            name,
                            data_type,
                            nullable: is_nullable.eq_ignore_ascii_case("YES"),
                            default_value,
                            is_primary_key: column_key.eq_ignore_ascii_case("PRI"),
                            ordinal_position: u32::try_from(ordinal).unwrap_or(u32::MAX),
                        });
                }

                let idx_rows = sqlx::query(
                    "SELECT CAST(TABLE_NAME AS CHAR) AS table_name, \
                            CAST(INDEX_NAME AS CHAR) AS index_name, \
                            NON_UNIQUE AS non_unique, \
                            SEQ_IN_INDEX AS seq_in_index, \
                            CAST(COLUMN_NAME AS CHAR) AS column_name \
                     FROM information_schema.STATISTICS \
                     WHERE TABLE_SCHEMA = ? \
                     ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX",
                )
                .bind(&schema_name)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Mysql,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;

                let mut idx_map: BTreeMap<(String, String), IndexAccumulator> = BTreeMap::new();
                for row in idx_rows {
                    let table_name: String = row.try_get("table_name").unwrap_or_default();
                    if !matched_names.contains(&table_name) {
                        continue;
                    }
                    let index_name: String = row.try_get("index_name").unwrap_or_default();
                    let non_unique: i64 = row.try_get("non_unique").unwrap_or(1);
                    let col_name: String = row
                        .try_get::<Option<String>, _>("column_name")
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "<expr>".into());
                    let is_primary = index_name.eq_ignore_ascii_case("PRIMARY");
                    let unique = non_unique == 0 || is_primary;
                    let entry = idx_map.entry((table_name, index_name)).or_insert_with(|| {
                        IndexAccumulator {
                            unique,
                            is_primary,
                            columns: Vec::new(),
                        }
                    });
                    entry.columns.push(col_name);
                }

                let mut idx_by_table: BTreeMap<String, Vec<IndexSchema>> = BTreeMap::new();
                for ((table_name, index_name), acc) in idx_map {
                    idx_by_table
                        .entry(table_name)
                        .or_default()
                        .push(IndexSchema {
                            name: index_name,
                            columns: acc.columns,
                            unique: acc.unique,
                            is_primary: acc.is_primary,
                        });
                }

                let mut tables = Vec::with_capacity(table_order.len());
                for (table_name, kind) in table_order {
                    let indexes = idx_by_table.remove(&table_name).unwrap_or_default();
                    let primary_key = indexes
                        .iter()
                        .find(|i| i.is_primary)
                        .map(|i| i.columns.clone())
                        .unwrap_or_default();
                    let pk_set: BTreeSet<&str> = primary_key.iter().map(String::as_str).collect();
                    let mut columns = cols_by_table.remove(&table_name).unwrap_or_default();
                    for col in &mut columns {
                        if pk_set.contains(col.name.as_str()) {
                            col.is_primary_key = true;
                        }
                    }
                    tables.push(TableSchema {
                        name: table_name,
                        kind,
                        columns,
                        primary_key,
                        indexes,
                    });
                }

                databases.push(DatabaseSchema {
                    name: schema_name,
                    tables,
                });
            }

            Ok(SchemaSnapshot {
                engine: DbEngine::Mysql,
                databases,
                duration_ms: duration_to_ms(started.elapsed()),
            })
        }
        .await;

        let reset_ok = if set_timeout_ok {
            sqlx::query("SET SESSION max_execution_time = 0")
                .execute(&mut *conn)
                .await
                .is_ok()
        } else {
            true
        };

        (run_inner, reset_ok)
    })
    .await;

    match body_res {
        Ok((inner, reset_ok)) => {
            if !reset_ok {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

/// 探测 PostgreSQL 数据库结构（只读事务 + `SET LOCAL statement_timeout` + 强超时脏连接销毁）。
pub(crate) async fn inspect_pg_schema(
    pool: &PgPool,
    filter: &SchemaFilter,
    timeout: Duration,
) -> Result<SchemaSnapshot, ConnError> {
    let started = Instant::now();
    let deadline = started + timeout;

    let mut conn = match tokio::time::timeout(timeout, pool.acquire()).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return Err(map_sqlx_error(
                DbEngine::Postgres,
                "inspect_schema",
                timeout,
                Instant::now() >= deadline,
                &e,
                &[],
            ));
        }
        Err(_) => {
            return Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            });
        }
    };

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConnError::Timeout {
            operation: "inspect_schema",
            timeout_ms: duration_to_ms(timeout),
        });
    }

    let outer_limit = remaining.saturating_add(ENGINE_CANCEL_GRACE);
    let body_res = tokio::time::timeout(outer_limit, async {
        let mut tx_opened = false;
        let run_inner: Result<SchemaSnapshot, ConnError> = async {
            sqlx::query("BEGIN TRANSACTION READ ONLY")
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Postgres,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;
            tx_opened = true;

            let timeout_ms = duration_to_ms(remaining).max(1);
            let set_timeout_sql = format!("SET LOCAL statement_timeout = '{timeout_ms}ms'");
            sqlx::query(AssertSqlSafe(set_timeout_sql))
                .execute(&mut *conn)
                .await
                .map_err(|e| {
                    map_sqlx_error(
                        DbEngine::Postgres,
                        "inspect_schema",
                        timeout,
                        Instant::now() >= deadline,
                        &e,
                        &[],
                    )
                })?;

            let schema_rows = sqlx::query(
                "SELECT schema_name FROM information_schema.schemata ORDER BY schema_name",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

            let mut schemas: Vec<String> = Vec::new();
            for row in schema_rows {
                let name: String = row.try_get("schema_name").unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                if let Some(target_schema) = filter.database.as_deref() {
                    if !name.eq_ignore_ascii_case(target_schema) {
                        continue;
                    }
                } else if !filter.include_system_schemas && is_pg_system_schema(&name) {
                    continue;
                }
                schemas.push(name);
            }

            if schemas.is_empty() {
                return Ok(SchemaSnapshot {
                    engine: DbEngine::Postgres,
                    databases: Vec::new(),
                    duration_ms: duration_to_ms(started.elapsed()),
                });
            }

            let tbl_rows = sqlx::query(
                "SELECT table_schema, table_name, table_type \
                 FROM information_schema.tables \
                 WHERE table_schema = ANY($1) \
                 ORDER BY table_schema, table_name",
            )
            .bind(&schemas)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

            let mut tables_by_schema: BTreeMap<String, Vec<(String, TableKind)>> = BTreeMap::new();
            let mut matched_tables: BTreeSet<(String, String)> = BTreeSet::new();
            for row in tbl_rows {
                let schema_name: String = row.try_get("table_schema").unwrap_or_default();
                let table_name: String = row.try_get("table_name").unwrap_or_default();
                let table_type: String = row.try_get("table_type").unwrap_or_default();
                let kind = if table_type.to_ascii_uppercase().contains("VIEW") {
                    if !filter.include_views {
                        continue;
                    }
                    TableKind::View
                } else {
                    TableKind::Table
                };
                if !matches_table_pattern(&table_name, filter.table_pattern.as_deref()) {
                    continue;
                }
                matched_tables.insert((schema_name.clone(), table_name.clone()));
                tables_by_schema
                    .entry(schema_name)
                    .or_default()
                    .push((table_name, kind));
            }

            let col_rows = sqlx::query(
                "SELECT table_schema, table_name, column_name, data_type, udt_name, \
                        is_nullable, column_default, ordinal_position \
                 FROM information_schema.columns \
                 WHERE table_schema = ANY($1) \
                 ORDER BY table_schema, table_name, ordinal_position",
            )
            .bind(&schemas)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

            let mut cols_by_table: BTreeMap<(String, String), Vec<ColumnSchema>> = BTreeMap::new();
            for row in col_rows {
                let schema_name: String = row.try_get("table_schema").unwrap_or_default();
                let table_name: String = row.try_get("table_name").unwrap_or_default();
                let key = (schema_name, table_name);
                if !matched_tables.contains(&key) {
                    continue;
                }
                let name: String = row.try_get("column_name").unwrap_or_default();
                let data_type: String = row.try_get("data_type").unwrap_or_default();
                let udt_name: String = row.try_get("udt_name").unwrap_or_default();
                let effective_type = if data_type.eq_ignore_ascii_case("USER-DEFINED")
                    || data_type.eq_ignore_ascii_case("ARRAY")
                {
                    udt_name
                } else {
                    data_type
                };
                let is_nullable: String = row.try_get("is_nullable").unwrap_or_default();
                let default_value: Option<String> = row.try_get("column_default").ok().flatten();
                let ordinal: i32 = row.try_get("ordinal_position").unwrap_or(0);

                cols_by_table.entry(key).or_default().push(ColumnSchema {
                    name,
                    data_type: effective_type,
                    nullable: is_nullable.eq_ignore_ascii_case("YES"),
                    default_value,
                    is_primary_key: false,
                    ordinal_position: u32::try_from(ordinal.max(0)).unwrap_or(u32::MAX),
                });
            }

            let idx_rows = sqlx::query(
                "SELECT ns.nspname AS table_schema, \
                        tbl.relname AS table_name, \
                        idx_cls.relname AS index_name, \
                        ix.indisunique AS is_unique, \
                        ix.indisprimary AS is_primary, \
                        COALESCE(att.attname, pg_get_indexdef(ix.indexrelid, ord.pos::int, true)) AS column_name \
                 FROM pg_index ix \
                 JOIN pg_class tbl ON tbl.oid = ix.indrelid \
                 JOIN pg_namespace ns ON ns.oid = tbl.relnamespace \
                 JOIN pg_class idx_cls ON idx_cls.oid = ix.indexrelid \
                 JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS ord(attnum, pos) ON true \
                 LEFT JOIN pg_attribute att ON att.attrelid = tbl.oid AND att.attnum = ord.attnum \
                 WHERE ns.nspname = ANY($1) \
                 ORDER BY ns.nspname, tbl.relname, idx_cls.relname, ord.pos",
            )
            .bind(&schemas)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                map_sqlx_error(
                    DbEngine::Postgres,
                    "inspect_schema",
                    timeout,
                    Instant::now() >= deadline,
                    &e,
                    &[],
                )
            })?;

            let mut idx_map: BTreeMap<(String, String, String), IndexAccumulator> = BTreeMap::new();
            for row in idx_rows {
                let schema_name: String = row.try_get("table_schema").unwrap_or_default();
                let table_name: String = row.try_get("table_name").unwrap_or_default();
                if !matched_tables.contains(&(schema_name.clone(), table_name.clone())) {
                    continue;
                }
                let index_name: String = row.try_get("index_name").unwrap_or_default();
                let is_unique: bool = row.try_get("is_unique").unwrap_or(false);
                let is_primary: bool = row.try_get("is_primary").unwrap_or(false);
                let col_name: String = row.try_get("column_name").unwrap_or_default();
                let entry = idx_map
                    .entry((schema_name, table_name, index_name))
                    .or_insert_with(|| IndexAccumulator {
                        unique: is_unique || is_primary,
                        is_primary,
                        columns: Vec::new(),
                    });
                entry.columns.push(col_name);
            }

            let mut idx_by_table: BTreeMap<(String, String), Vec<IndexSchema>> = BTreeMap::new();
            for ((schema_name, table_name, index_name), acc) in idx_map {
                idx_by_table
                    .entry((schema_name, table_name))
                    .or_default()
                    .push(IndexSchema {
                        name: index_name,
                        columns: acc.columns,
                        unique: acc.unique,
                        is_primary: acc.is_primary,
                    });
            }

            let mut databases = Vec::with_capacity(schemas.len());
            for schema_name in schemas {
                let table_list = tables_by_schema.remove(&schema_name).unwrap_or_default();
                let mut tables = Vec::with_capacity(table_list.len());
                for (table_name, kind) in table_list {
                    let key = (schema_name.clone(), table_name.clone());
                    let indexes = idx_by_table.remove(&key).unwrap_or_default();
                    let primary_key = indexes
                        .iter()
                        .find(|i| i.is_primary)
                        .map(|i| i.columns.clone())
                        .unwrap_or_default();
                    let pk_set: BTreeSet<&str> = primary_key.iter().map(String::as_str).collect();
                    let mut columns = cols_by_table.remove(&key).unwrap_or_default();
                    for col in &mut columns {
                        if pk_set.contains(col.name.as_str()) {
                            col.is_primary_key = true;
                        }
                    }
                    tables.push(TableSchema {
                        name: table_name,
                        kind,
                        columns,
                        primary_key,
                        indexes,
                    });
                }
                databases.push(DatabaseSchema {
                    name: schema_name,
                    tables,
                });
            }

            Ok(SchemaSnapshot {
                engine: DbEngine::Postgres,
                databases,
                duration_ms: duration_to_ms(started.elapsed()),
            })
        }
        .await;

        let rollback_ok = if tx_opened {
            sqlx::query("ROLLBACK").execute(&mut *conn).await.is_ok()
        } else {
            true
        };

        (run_inner, rollback_ok)
    })
    .await;

    match body_res {
        Ok((inner, rollback_ok)) => {
            if !rollback_ok {
                conn.close_on_drop();
                let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            }
            inner
        }
        Err(_) => {
            conn.close_on_drop();
            let _ = tokio::time::timeout(CLOSE_GRACE, conn.close()).await;
            Err(ConnError::Timeout {
                operation: "inspect_schema",
                timeout_ms: duration_to_ms(timeout),
            })
        }
    }
}

fn is_pg_system_schema(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "pg_catalog"
        || lower == "information_schema"
        || lower.starts_with("pg_toast")
        || lower.starts_with("pg_temp_")
}

/// 将 SQLite 标识符用双引号严格转义（用于不支持参数绑定的 `PRAGMA` 语句）。
fn quote_sqlite_ident(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 2);
    out.push('"');
    for ch in ident.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

/// 按表名过滤条件匹配（支持 `*` / `%` / `?` Unicode 字符通配；无通配符时大小写不敏感子串匹配）。
pub(crate) fn matches_table_pattern(name: &str, pattern: Option<&str>) -> bool {
    let Some(raw) = pattern.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let name_l = name.to_lowercase();
    let pat_l = raw.to_lowercase();

    if !pat_l.contains('*') && !pat_l.contains('%') && !pat_l.contains('?') {
        return name_l.contains(&pat_l);
    }

    let pat_chars: Vec<char> = pat_l
        .chars()
        .map(|c| if c == '%' { '*' } else { c })
        .collect();
    let text_chars: Vec<char> = name_l.chars().collect();
    wildcard_match(&pat_chars, &text_chars)
}

fn wildcard_match(pattern: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_pattern_supports_substring_wildcards_and_unicode_chars() {
        assert!(matches_table_pattern("order_items", None));
        assert!(matches_table_pattern("order_items", Some("order")));
        assert!(matches_table_pattern("order_items", Some("ORDER_*")));
        assert!(matches_table_pattern("order_items", Some("%items")));
        assert!(!matches_table_pattern("users", Some("order*")));

        // Unicode / 中文表名 `?` 单字符通配验证。
        assert!(matches_table_pattern("用户_订单", Some("用户_??")));
        assert!(!matches_table_pattern("用户_订单表", Some("用户_??")));
        assert!(matches_table_pattern("用户_订单表", Some("用户_*表")));
    }

    #[test]
    fn quote_sqlite_ident_escapes_embedded_quotes() {
        assert_eq!(quote_sqlite_ident("my\"table"), "\"my\"\"table\"");
    }
}
