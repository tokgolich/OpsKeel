//! `opskeel-mcp` 错误类型定义。
//!
//! 安全约束（契约 §11、用例 #11）：任何错误文本均不得携带连接密码、私钥或未脱敏敏感凭据。

use opskeel_dispatch::DispatchError;
use thiserror::Error;

/// MCP Server 构造、启动或运行期错误。
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum McpServerError {
    /// 客户端标识为空或非法。
    #[error("MCP 客户端标识不能为空")]
    EmptyClientName,

    /// 底层调度器操作失败（如颁发默认只读授权失败）。
    #[error("调度器错误：{0}")]
    Dispatch(#[from] DispatchError),

    /// MCP 协议服务端握手初始化或传输启动失败。
    #[error("MCP 服务端初始化失败：{0}")]
    Initialize(String),

    /// MCP 服务端运行期等待或终止失败。
    #[error("MCP 服务端运行失败：{0}")]
    Runtime(String),
}
