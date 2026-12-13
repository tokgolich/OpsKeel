//! 能力的预览与执行结果（契约 3.1、第 7 节）。
//!
//! 契约只给出了 `Preview` / `Output` 的名字，未定义字段；本模块按第 7 节预览方式与
//! `ResultKind` 的取值做最小实现，结构细节已在任务卡留言区提交 Lead 确认。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capability::ResultKind;

/// 执行前预览：让人工在审批卡片上看到真实将发生的影响。
///
/// 安全约束：生成预览不得留下副作用（DML 必须回滚）；`summary` 与 `detail` 必须反映真实将执行的内容，
/// 不得是模型的摘要；预览中的数据会展示给人工，发给非人工主体前须经脱敏层。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Preview {
    /// 一句话概述，例如“将更新 42 行”。
    pub summary: String,
    /// 预计影响的行数 / 对象数（能统计时给出）。
    pub affected: Option<u64>,
    /// 预览详情。
    pub detail: PreviewDetail,
}

/// 预览详情，对应契约第 7 节的几种预览方式。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PreviewDetail {
    /// SQL DML：事务内试跑后回滚，抽样展示修改前 / 修改后。
    RowSample {
        /// 列名。
        columns: Vec<String>,
        /// 修改前的抽样行。
        before: Vec<Vec<Value>>,
        /// 修改后的抽样行。
        after: Vec<Vec<Value>>,
    },
    /// 文件写：统一差异（unified diff）。
    Diff {
        /// diff 文本。
        unified: String,
    },
    /// Shell 命令：展示最终将执行的完整命令与执行位置，不执行。
    Command {
        /// 完整命令原文。
        command: String,
        /// 主机（连接名或主机名，不含凭据）。
        host: String,
        /// 远端用户。
        user: String,
        /// 工作目录。
        workdir: Option<String>,
    },
    /// Redis 批量操作：SCAN 统计匹配数与样本。
    KeySample {
        /// 匹配的 key 数量。
        matched: u64,
        /// 样本 key。
        sample: Vec<String>,
    },
    /// 其他文本形式的预览（如 MySQL DDL 原文与当前表结构）。
    Text {
        /// 文本内容。
        text: String,
    },
}

/// 能力执行结果。
///
/// 安全约束：不得包含明文凭据；交给非人工主体前由 Dispatcher 经脱敏层处理（契约第 10 节）；
/// 审计只记录 `rows_affected` 与耗时，不记录完整结果集。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Output {
    /// 结果主体。
    pub body: OutputBody,
    /// 受影响行数（写操作时给出，写入审计）。
    pub rows_affected: Option<u64>,
}

impl Output {
    /// 结果对应的呈现形态。
    pub fn kind(&self) -> ResultKind {
        self.body.kind()
    }
}

/// 结果主体，与 [`ResultKind`] 对应（`Stream` 暂未提供，见任务卡留言区）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputBody {
    /// 表格结果集。
    Table {
        /// 列名。
        columns: Vec<String>,
        /// 行数据。
        rows: Vec<Vec<Value>>,
        /// 是否因行数 / 字节上限被截断（契约 6.4）。
        truncated: bool,
    },
    /// 文本输出。
    Text {
        /// 文本内容。
        text: String,
        /// 是否被截断。
        truncated: bool,
    },
    /// 任意 JSON。
    Json {
        /// JSON 值。
        value: Value,
    },
    /// 文件列表。
    FileList {
        /// 文件条目。
        entries: Vec<FileEntry>,
    },
}

impl OutputBody {
    /// 结果对应的呈现形态。
    pub fn kind(&self) -> ResultKind {
        match self {
            OutputBody::Table { .. } => ResultKind::Table,
            OutputBody::Text { .. } => ResultKind::Text,
            OutputBody::Json { .. } => ResultKind::Json,
            OutputBody::FileList { .. } => ResultKind::FileList,
        }
    }
}

/// 文件列表中的一项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// 路径（远端路径，按原样返回）。
    pub path: String,
    /// 类型。
    pub kind: FileKind,
    /// 字节数（能获取时给出）。
    pub size: Option<u64>,
}

/// 文件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// 普通文件。
    File,
    /// 目录。
    Dir,
    /// 符号链接。
    Symlink,
    /// 其他（设备、管道等）。
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn output_serde_roundtrip_and_kind() {
        let cases = [
            (
                OutputBody::Table {
                    columns: vec!["id".into(), "name".into()],
                    rows: vec![vec![json!(1), json!("a")]],
                    truncated: true,
                },
                ResultKind::Table,
            ),
            (
                OutputBody::Text {
                    text: "ok".into(),
                    truncated: false,
                },
                ResultKind::Text,
            ),
            (
                OutputBody::Json {
                    value: json!({"k": [1, 2]}),
                },
                ResultKind::Json,
            ),
            (
                OutputBody::FileList {
                    entries: vec![FileEntry {
                        path: "/var/log/app.log".into(),
                        kind: FileKind::File,
                        size: Some(10),
                    }],
                },
                ResultKind::FileList,
            ),
        ];
        for (body, kind) in cases {
            let out = Output {
                body,
                rows_affected: Some(3),
            };
            assert_eq!(out.kind(), kind);
            let json = serde_json::to_string(&out).unwrap();
            assert_eq!(serde_json::from_str::<Output>(&json).unwrap(), out);
        }
    }

    #[test]
    fn preview_serde_roundtrip() {
        let details = [
            PreviewDetail::RowSample {
                columns: vec!["status".into()],
                before: vec![vec![json!(1)]],
                after: vec![vec![json!(0)]],
            },
            PreviewDetail::Diff {
                unified: "--- a\n+++ b\n".into(),
            },
            PreviewDetail::Command {
                command: "systemctl restart nginx".into(),
                host: "local-sshd".into(),
                user: "dev".into(),
                workdir: Some("/tmp".into()),
            },
            PreviewDetail::KeySample {
                matched: 2,
                sample: vec!["k1".into(), "k2".into()],
            },
            PreviewDetail::Text {
                text: "ALTER TABLE ...".into(),
            },
        ];
        for detail in details {
            let p = Preview {
                summary: "将更新 1 行".into(),
                affected: Some(1),
                detail,
            };
            let json = serde_json::to_string(&p).unwrap();
            assert_eq!(serde_json::from_str::<Preview>(&json).unwrap(), p);
        }
    }
}
