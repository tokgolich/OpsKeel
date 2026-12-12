---
id: T003
title: Tauri 2 + Rust 工程骨架与本地测试环境
owner: claude-subagent
status: claimed
write_scope:
  - Cargo.toml
  - Cargo.lock
  - crates/
  - app/
  - cli/
  - dev/
  - rust-toolchain.toml
  - outputs/T003/
workspace: agent/claude-subagent/T003
depends_on: [T001]
sensitivity: none
lease_until: 2026-12-13T12:30+08:00
reviewer: 用户
---

## 背景与目标
> 2026-12-12 Lead 补充：T001 契约已由用户确认锁定（T001 任务卡本身待用户复查），本任务可开工。crate 划分以契约第 2 节为准。

在 T001 契约经用户确认、前端框架与开源协议拍板后，搭建可运行的最小工程：cargo workspace（核心 crate 按契约划分）、Tauri 2 客户端空壳、CLI 空壳，以及 `dev/` 下用 docker compose 起本地 MySQL / PostgreSQL / Redis / sshd 的测试环境（只含占位凭据）。

## 验收条件（acceptance，Reviewer 逐项勾选）
- [ ] `cargo fmt --check`、`cargo clippy`、`cargo test` 全部通过（附实跑输出摘要）
- [ ] Tauri 客户端可在本机启动并显示空白主窗口（附截图路径）
- [ ] `dev/` 本地测试环境可一键启动，凭据均为占位值，不含任何真实地址
- [ ] 新增依赖逐个列出必要性、协议与体积，并已获用户确认
- [ ] 不修改 `write_scope` 以外的已有文件；需要更新的常用命令以留言形式交 Lead 写入 `AGENTS.md`
- [ ] 收尾 DoD 三项已核对（活文档正文 / 规范入口 / 交接看板，见项目 AGENTS.md 验收章节）

## 进度记录（owner 追加）

## 留言区（他人诉求 / 阻塞原因 / Lead 回复，只追加）

## 复查结论（Reviewer 填写）
