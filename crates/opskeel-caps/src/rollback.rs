//! 回滚 SQL 草稿生成器（严格落实 ADR-001 §2.3）。
//!
//! 核心安全铁律：
//! 1. **适用条件**：仅对具备明确主键、单表有界且在执行前完整快照受影响行旧值的小规模 `UPDATE` / `DELETE`
//!    或 `db.edit_rows` 操作生成补偿 SQL 草稿；
//! 2. **不可生成明确标注**：多表 `JOIN`、无 `WHERE` 无界写、无主键表、超出受影响行数上限、DDL、`INSERT` 等
//!    一律明确标注「不可自动生成可靠回滚 SQL」并给出具体原因；
//! 3. **并发冲突防护**：
//!    - 对 `UPDATE` 补偿语句附带修改后各列值的 `WHERE` 并发校验条件（`pk = ... AND col = <after_val>` / `IS NULL`），
//!      若目标行已被其他事务改写，执行补偿 SQL 时影响 0 行、绝不盲目覆盖；
//!    - 对 `DELETE` 补偿语句生成 `INSERT INTO <table> (<cols>) SELECT <old_vals> WHERE NOT EXISTS (SELECT 1 FROM <table> WHERE <pk_eq>)`，
//!      若同主键已被并发重建则插入 0 行、绝不冲突或盲目覆写；
//! 4. **绝不自动执行**：本模块仅生成草稿文本，绝不直接调用写执行接口；如需补偿必须由人工核对后作为独立写操作重新审批与审计。

use std::collections::BTreeMap;

use opskeel_conn::{DbEngine, TableKind, TableSchema};
use opskeel_core::Value;
use serde::{Deserialize, Serialize};

use crate::sql_guard::{format_eq_predicate, format_sql_literal, quote_ident, quote_table_name};

/// 不可自动生成可靠回滚 SQL 的标准前缀（供测试与 UI 统一识别，遵循 ADR-001 §2.3）。
pub const ROLLBACK_UNAVAILABLE_PREFIX: &str = "不可自动生成可靠回滚 SQL";

/// 回滚 SQL 草稿固定安全警示语。
pub const ROLLBACK_DRAFT_NOTICE: &str = "以上回滚 SQL 仅为辅助草稿，绝不会自动执行；如存在触发器派生变更或级联删除请先人工核对，真正执行补偿时必须作为独立写调用重新经过风险评估、策略审批与审计。";

/// 回滚 SQL 草稿生成结论（ADR-001 §2.3）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSqlDraft {
    /// 是否成功生成可靠的回滚 SQL 草稿。
    pub available: bool,
    /// 生成摘要或不可生成的明确原因（`available == false` 时必含 [`ROLLBACK_UNAVAILABLE_PREFIX`]）。
    pub message: String,
    /// 补偿 SQL 草稿语句列表（`available == false` 时恒为空）。
    pub statements: Vec<String>,
    /// 安全警示语（明示仅作草稿、绝不自动执行、须重新审批与审计）。
    pub notice: String,
}

impl RollbackSqlDraft {
    /// 构造「不可自动生成可靠回滚 SQL」结论。
    pub fn unavailable(reason: impl AsRef<str>) -> Self {
        Self {
            available: false,
            message: format!("{ROLLBACK_UNAVAILABLE_PREFIX}：{}", reason.as_ref()),
            statements: Vec::new(),
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        }
    }

    /// 构造成功生成回滚草稿的结论。
    pub fn generated(message: impl Into<String>, statements: Vec<String>) -> Self {
        Self {
            available: true,
            message: message.into(),
            statements,
            notice: ROLLBACK_DRAFT_NOTICE.to_owned(),
        }
    }

    /// 渲染为便于在预览详情文本中展示的只读摘要块。
    pub fn format_for_preview(&self) -> String {
        if !self.available {
            return format!("【回滚 SQL 草稿】{}\n说明：{}", self.message, self.notice);
        }
        if self.statements.is_empty() {
            return format!("【回滚 SQL 草稿】{}\n说明：{}", self.message, self.notice);
        }
        format!(
            "【回滚 SQL 草稿（仅草稿，绝不自动执行）】{}\n{}\n说明：{}",
            self.message,
            self.statements.join("\n"),
            self.notice
        )
    }
}

/// 校验表元数据是否满足生成可靠回滚 SQL 草稿的最低前提（非视图 + 含主键）。
pub(crate) fn ensure_table_has_primary_key(
    table: &TableSchema,
) -> Result<&[String], RollbackSqlDraft> {
    if table.kind != TableKind::Table {
        return Err(RollbackSqlDraft::unavailable(format!(
            "目标对象 '{}' 为视图而非普通表",
            table.name
        )));
    }
    if table.primary_key.is_empty() {
        return Err(RollbackSqlDraft::unavailable(format!(
            "目标表 '{}' 无主键，无法唯一定位受影响行",
            table.name
        )));
    }
    Ok(&table.primary_key)
}

/// 为单表主键有界 `UPDATE` 生成带并发值校验条件的回滚 SQL 草稿。
///
/// - `before_rows` 与 `after_rows` 按列序与 `columns` 对应；
/// - 通过主键值元组精确配对前后行：若主键值被修改或前后行数无法按主键一对一对齐，
///   保守标注「不可自动生成可靠回滚 SQL」；
/// - 每条生成的补偿 `UPDATE` 均在 `WHERE` 中同时包含主键条件与修改后各列的当前值校验条件
///   （`col = <after_val>` 或 `col IS NULL`），防止并发修改后盲目覆盖。
pub(crate) fn build_update_rollback_draft(
    engine: DbEngine,
    schema: Option<&str>,
    table: &TableSchema,
    columns: &[String],
    before_rows: &[Vec<Value>],
    after_rows: &[Vec<Value>],
    max_rows: usize,
) -> RollbackSqlDraft {
    let pk_cols = match ensure_table_has_primary_key(table) {
        Ok(pk) => pk,
        Err(draft) => return draft,
    };

    if before_rows.len() > max_rows {
        return RollbackSqlDraft::unavailable(format!(
            "受影响行数（{} 行）超过自动回滚 SQL 草稿上限（{max_rows} 行）",
            before_rows.len()
        ));
    }

    if before_rows.is_empty() {
        return RollbackSqlDraft::generated("本次 UPDATE 预计影响 0 行，无需回滚 SQL", Vec::new());
    }

    let pk_indices = match resolve_column_indices(columns, pk_cols) {
        Ok(idx) => idx,
        Err(reason) => return RollbackSqlDraft::unavailable(reason),
    };

    // 将修改后的行按规范化主键值元组建立索引，确保与旧值行一对一精确配对。
    let mut after_by_pk: BTreeMap<String, &Vec<Value>> = BTreeMap::new();
    for row in after_rows {
        if row.len() != columns.len() {
            return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
        }
        let key = pk_tuple_key(row, &pk_indices);
        if after_by_pk.insert(key, row).is_some() {
            return RollbackSqlDraft::unavailable("检测到重复主键值，无法可靠生成回滚 SQL");
        }
    }

    let table_sql = quote_table_name(engine, schema, &table.name);
    let mut statements = Vec::new();

    for before in before_rows {
        if before.len() != columns.len() {
            return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
        }
        let key = pk_tuple_key(before, &pk_indices);
        let Some(after) = after_by_pk.get(&key) else {
            return RollbackSqlDraft::unavailable(
                "修改前后行无法按主键值一一对齐（可能修改了主键列或存在并发删除）",
            );
        };

        let mut set_clauses = Vec::new();
        let mut guard_clauses = Vec::new();

        // 1. 主键定位条件
        for &pk_idx in &pk_indices {
            let pred = match format_eq_predicate(engine, &columns[pk_idx], &after[pk_idx]) {
                Ok(p) => p,
                Err(e) => return RollbackSqlDraft::unavailable(e),
            };
            guard_clauses.push(pred);
        }

        // 2. 收集实际发生变更的非主键列：SET 恢复旧值，WHERE 附加执行后新值作并发校验条件
        for (col_idx, col_name) in columns.iter().enumerate() {
            if pk_indices.contains(&col_idx) {
                continue;
            }
            if before[col_idx] == after[col_idx] {
                continue;
            }
            let old_lit = match format_sql_literal(engine, &before[col_idx]) {
                Ok(lit) => lit,
                Err(e) => return RollbackSqlDraft::unavailable(e),
            };
            set_clauses.push(format!("{} = {old_lit}", quote_ident(engine, col_name)));

            let guard_pred = match format_eq_predicate(engine, col_name, &after[col_idx]) {
                Ok(p) => p,
                Err(e) => return RollbackSqlDraft::unavailable(e),
            };
            guard_clauses.push(guard_pred);
        }

        if set_clauses.is_empty() {
            continue;
        }

        statements.push(format!(
            "UPDATE {table_sql} SET {} WHERE {};",
            set_clauses.join(", "),
            guard_clauses.join(" AND ")
        ));
    }

    let count = statements.len();
    RollbackSqlDraft::generated(
        format!(
            "已为表 '{}' 生成 {count} 条带并发值校验条件的 UPDATE 回滚 SQL 草稿",
            table.name
        ),
        statements,
    )
}

/// 为单表主键有界 `DELETE` 生成带并发存在性校验条件的 `INSERT ... WHERE NOT EXISTS` 回滚 SQL 草稿。
pub(crate) fn build_delete_rollback_draft(
    engine: DbEngine,
    schema: Option<&str>,
    table: &TableSchema,
    columns: &[String],
    before_rows: &[Vec<Value>],
    max_rows: usize,
) -> RollbackSqlDraft {
    let pk_cols = match ensure_table_has_primary_key(table) {
        Ok(pk) => pk,
        Err(draft) => return draft,
    };

    if before_rows.len() > max_rows {
        return RollbackSqlDraft::unavailable(format!(
            "受影响行数（{} 行）超过自动回滚 SQL 草稿上限（{max_rows} 行）",
            before_rows.len()
        ));
    }

    if before_rows.is_empty() {
        return RollbackSqlDraft::generated("本次 DELETE 预计影响 0 行，无需回滚 SQL", Vec::new());
    }

    let pk_indices = match resolve_column_indices(columns, pk_cols) {
        Ok(idx) => idx,
        Err(reason) => return RollbackSqlDraft::unavailable(reason),
    };

    let table_sql = quote_table_name(engine, schema, &table.name);
    let quoted_cols: Vec<String> = columns.iter().map(|c| quote_ident(engine, c)).collect();
    let cols_sql = quoted_cols.join(", ");

    let mut statements = Vec::with_capacity(before_rows.len());
    for row in before_rows {
        if row.len() != columns.len() {
            return RollbackSqlDraft::unavailable("快照列数与行数据长度不一致");
        }
        let mut literals = Vec::with_capacity(row.len());
        for val in row {
            match format_sql_literal(engine, val) {
                Ok(lit) => literals.push(lit),
                Err(e) => return RollbackSqlDraft::unavailable(e),
            }
        }
        let mut pk_preds = Vec::with_capacity(pk_indices.len());
        for &pk_idx in &pk_indices {
            match format_eq_predicate(engine, &columns[pk_idx], &row[pk_idx]) {
                Ok(p) => pk_preds.push(p),
                Err(e) => return RollbackSqlDraft::unavailable(e),
            }
        }
        // 使用 WHERE NOT EXISTS 按主键校验并发冲突：若同主键已被并发重新插入，则插入 0 行不覆盖新数据。
        // MySQL 要求 SELECT 后跟 WHERE 前必须有 FROM DUAL（否则报 ERROR 1064）；SQLite / PostgreSQL 无需 FROM DUAL。
        let select_from = match engine {
            DbEngine::Mysql => " FROM DUAL",
            DbEngine::Sqlite | DbEngine::Postgres => "",
        };
        statements.push(format!(
            "INSERT INTO {table_sql} ({cols_sql}) SELECT {}{select_from} WHERE NOT EXISTS (SELECT 1 FROM {table_sql} WHERE {});",
            literals.join(", "),
            pk_preds.join(" AND ")
        ));
    }

    let count = statements.len();
    RollbackSqlDraft::generated(
        format!(
            "已为表 '{}' 生成 {count} 条带主键并发防覆盖校验的 DELETE 回滚 SQL 草稿",
            table.name
        ),
        statements,
    )
}

fn resolve_column_indices(
    columns: &[String],
    target_cols: &[String],
) -> Result<Vec<usize>, String> {
    let mut indices = Vec::with_capacity(target_cols.len());
    for target in target_cols {
        let Some(pos) = columns.iter().position(|c| c.eq_ignore_ascii_case(target)) else {
            return Err(format!("快照结果缺少主键列 '{target}'"));
        };
        indices.push(pos);
    }
    Ok(indices)
}

fn pk_tuple_key(row: &[Value], pk_indices: &[usize]) -> String {
    let vals: Vec<&Value> = pk_indices.iter().map(|&idx| &row[idx]).collect();
    serde_json::to_string(&vals).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use opskeel_conn::{ColumnSchema, TableKind};
    use serde_json::json;

    use super::*;

    fn sample_table(with_pk: bool) -> TableSchema {
        TableSchema {
            name: "users".into(),
            kind: TableKind::Table,
            columns: vec![
                ColumnSchema {
                    name: "id".into(),
                    data_type: "INTEGER".into(),
                    nullable: false,
                    default_value: None,
                    is_primary_key: with_pk,
                    ordinal_position: 1,
                },
                ColumnSchema {
                    name: "role".into(),
                    data_type: "TEXT".into(),
                    nullable: true,
                    default_value: None,
                    is_primary_key: false,
                    ordinal_position: 2,
                },
                ColumnSchema {
                    name: "note".into(),
                    data_type: "TEXT".into(),
                    nullable: true,
                    default_value: None,
                    is_primary_key: false,
                    ordinal_position: 3,
                },
            ],
            primary_key: if with_pk { vec!["id".into()] } else { vec![] },
            indexes: vec![],
        }
    }

    #[test]
    fn update_rollback_includes_concurrent_value_guards_and_null_handling() {
        let table = sample_table(true);
        let cols = vec!["id".into(), "role".into(), "note".into()];
        let before = vec![vec![json!(42), json!("member"), json!("old's note")]];
        let after = vec![vec![json!(42), json!("admin"), Value::Null]];

        let draft = build_update_rollback_draft(
            DbEngine::Sqlite,
            None,
            &table,
            &cols,
            &before,
            &after,
            200,
        );
        assert!(draft.available);
        assert_eq!(draft.statements.len(), 1);
        assert_eq!(
            draft.statements[0],
            "UPDATE \"users\" SET \"role\" = 'member', \"note\" = 'old''s note' WHERE \"id\" = 42 AND \"role\" = 'admin' AND \"note\" IS NULL;"
        );
    }

    #[test]
    fn delete_rollback_includes_not_exists_pk_guard() {
        let table = sample_table(true);
        let cols = vec!["id".into(), "role".into(), "note".into()];
        let before = vec![vec![json!(7), json!("admin"), Value::Null]];

        let draft =
            build_delete_rollback_draft(DbEngine::Mysql, Some("shop"), &table, &cols, &before, 200);
        assert!(draft.available);
        assert_eq!(draft.statements.len(), 1);
        assert_eq!(
            draft.statements[0],
            "INSERT INTO `shop`.`users` (`id`, `role`, `note`) SELECT 7, 'admin', NULL FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM `shop`.`users` WHERE `id` = 7);"
        );

        let pg_draft =
            build_delete_rollback_draft(DbEngine::Postgres, None, &table, &cols, &before, 200);
        assert!(pg_draft.available);
        assert_eq!(
            pg_draft.statements[0],
            "INSERT INTO \"users\" (\"id\", \"role\", \"note\") SELECT 7, 'admin', NULL WHERE NOT EXISTS (SELECT 1 FROM \"users\" WHERE \"id\" = 7);"
        );
    }

    #[test]
    fn rejects_table_without_primary_key_and_row_overflow() {
        let no_pk = sample_table(false);
        let cols = vec!["id".into(), "role".into(), "note".into()];
        let before = vec![vec![json!(1), json!("a"), json!("b")]];
        let after = vec![vec![json!(1), json!("c"), json!("b")]];

        let d1 = build_update_rollback_draft(
            DbEngine::Postgres,
            None,
            &no_pk,
            &cols,
            &before,
            &after,
            200,
        );
        assert!(!d1.available);
        assert!(d1.message.contains(ROLLBACK_UNAVAILABLE_PREFIX));
        assert!(d1.message.contains("无主键"));
        assert!(d1.statements.is_empty());

        let with_pk = sample_table(true);
        let d2 = build_update_rollback_draft(
            DbEngine::Postgres,
            None,
            &with_pk,
            &cols,
            &before,
            &after,
            0,
        );
        assert!(!d2.available);
        assert!(d2.message.contains(ROLLBACK_UNAVAILABLE_PREFIX));
        assert!(d2.message.contains("超过"));
    }
}
