//! Redis 风险分析（契约 6.3）：按命令名（不区分大小写）与参数分级。
//!
//! 输入为已拆分的参数数组（第一个元素为命令名），与 Redis 协议一致，不做 shell 式引号解析。
//!
//! 安全约束：空输入 → 解析失败（至少 L3）；未识别的命令 → L3（`unknown_command`）。
//! 取 L3 而非 L2 的理由：Redis 命令集是封闭且已知的，未识别的名字多半是模块命令或
//! 被 `rename-command` 改名后的危险命令（如改名后的 FLUSHALL），无法确认其影响。

use opskeel_core::{RiskAssessment, RiskCode, RiskLevel};

use crate::MAX_INPUT_BYTES;
use crate::acc::Acc;

use RiskCode as C;
use RiskLevel::{L1, L2, L3, L4};

/// `SCAN` 的 COUNT 超过此值视为近似全量遍历。
const SCAN_COUNT_LIMIT: u64 = 10_000;

const READS: &[&str] = &[
    "GET",
    "MGET",
    "HGET",
    "HGETALL",
    "HMGET",
    "HKEYS",
    "HVALS",
    "HLEN",
    "HEXISTS",
    "HSTRLEN",
    "HRANDFIELD",
    "HSCAN",
    "TTL",
    "PTTL",
    "EXPIRETIME",
    "PEXPIRETIME",
    "TYPE",
    "EXISTS",
    "STRLEN",
    "GETRANGE",
    "SUBSTR",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    "SMEMBERS",
    "SISMEMBER",
    "SMISMEMBER",
    "SCARD",
    "SSCAN",
    "SRANDMEMBER",
    "SINTER",
    "SUNION",
    "SDIFF",
    "SINTERCARD",
    "ZRANGE",
    "ZRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZREVRANGE",
    "ZREVRANGEBYSCORE",
    "ZREVRANGEBYLEX",
    "ZSCORE",
    "ZMSCORE",
    "ZCARD",
    "ZCOUNT",
    "ZLEXCOUNT",
    "ZRANK",
    "ZREVRANK",
    "ZSCAN",
    "ZRANDMEMBER",
    "ZINTER",
    "ZUNION",
    "ZDIFF",
    "ZINTERCARD",
    "DBSIZE",
    "INFO",
    "PING",
    "ECHO",
    "TIME",
    "LASTSAVE",
    "ROLE",
    "SELECT",
    "XRANGE",
    "XREVRANGE",
    "XLEN",
    "XREAD",
    "XPENDING",
    "PFCOUNT",
    "GETBIT",
    "BITCOUNT",
    "BITPOS",
    "BITFIELD_RO",
    "GEOPOS",
    "GEODIST",
    "GEOHASH",
    "GEORADIUS_RO",
    "GEORADIUSBYMEMBER_RO",
    "GEOSEARCH",
    "DUMP",
    "RANDOMKEY",
    "TOUCH",
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "UNWATCH",
    "AUTH",
    "HELLO",
    "QUIT",
    "RESET",
    "READONLY",
    "READWRITE",
    "WAIT",
    "WAITAOF",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "SSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUNSUBSCRIBE",
    "SUNSUBSCRIBE",
    "PUBSUB",
    "SORT_RO",
    "LCS",
    "OBJECT",
    "COMMAND",
    "LATENCY",
    "LOLWUT",
    "XINFO",
];

const KEY_WRITES: &[&str] = &[
    "SET",
    "SETEX",
    "PSETEX",
    "SETNX",
    "GETSET",
    "GETDEL",
    "GETEX",
    "APPEND",
    "INCR",
    "INCRBY",
    "INCRBYFLOAT",
    "DECR",
    "DECRBY",
    "EXPIRE",
    "PEXPIRE",
    "EXPIREAT",
    "PEXPIREAT",
    "PERSIST",
    "HSET",
    "HSETNX",
    "HMSET",
    "HDEL",
    "HINCRBY",
    "HINCRBYFLOAT",
    "HEXPIRE",
    "HPEXPIRE",
    "HPERSIST",
    "LPUSH",
    "RPUSH",
    "LPUSHX",
    "RPUSHX",
    "LPOP",
    "RPOP",
    "LSET",
    "LREM",
    "LTRIM",
    "LINSERT",
    "LMOVE",
    "RPOPLPUSH",
    "BLPOP",
    "BRPOP",
    "BLMOVE",
    "BRPOPLPUSH",
    "LMPOP",
    "BLMPOP",
    "SADD",
    "SREM",
    "SPOP",
    "SMOVE",
    "ZADD",
    "ZREM",
    "ZINCRBY",
    "ZPOPMIN",
    "ZPOPMAX",
    "BZPOPMIN",
    "BZPOPMAX",
    "ZREMRANGEBYSCORE",
    "ZREMRANGEBYRANK",
    "ZREMRANGEBYLEX",
    "ZRANGESTORE",
    "ZMPOP",
    "BZMPOP",
    "XADD",
    "XDEL",
    "XTRIM",
    "XACK",
    "XCLAIM",
    "XAUTOCLAIM",
    "XSETID",
    "XGROUP",
    "PFADD",
    "PFMERGE",
    "SETBIT",
    "SETRANGE",
    "BITFIELD",
    "BITOP",
    "GEOADD",
    "GEOSEARCHSTORE",
    "GEORADIUS",
    "GEORADIUSBYMEMBER",
    "RENAME",
    "RENAMENX",
    "COPY",
    "RESTORE",
    "MOVE",
    "SINTERSTORE",
    "SUNIONSTORE",
    "SDIFFSTORE",
    "ZINTERSTORE",
    "ZUNIONSTORE",
    "ZDIFFSTORE",
    "PUBLISH",
    "SPUBLISH",
    "MSET",
    "MSETNX",
    "SORT",
    "XREADGROUP",
];

/// 评估一条 Redis 命令（`args[0]` 为命令名）。
pub fn assess_redis(args: &[&str]) -> RiskAssessment {
    let mut acc = Acc::new();
    let total: usize = args.iter().map(|a| a.len()).sum();
    if total > MAX_INPUT_BYTES {
        acc.fail(format!("命令超过 {MAX_INPUT_BYTES} 字节上限，拒绝分析"));
        return acc.finish();
    }
    let Some(first) = args.first().map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        acc.fail("空 Redis 命令");
        return acc.finish();
    };
    let cmd = first.to_ascii_uppercase();
    let rest = &args[1..];
    let sub = rest
        .first()
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();

    match cmd.as_str() {
        "KEYS" => acc.add(
            L1,
            C::FullKeyspaceScan,
            "KEYS 遍历全部键，可能阻塞服务（建议改用 SCAN）",
        ),
        "SCAN" => {
            let count = rest
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case("COUNT"))
                .map(|w| w[1].parse::<u64>().unwrap_or(u64::MAX));
            if count.is_some_and(|c| c > SCAN_COUNT_LIMIT) {
                acc.add(L1, C::FullKeyspaceScan, "SCAN 的 COUNT 过大，近似全量遍历");
            }
        }
        "SORT" | "GEORADIUS" | "GEORADIUSBYMEMBER"
            if !rest.iter().any(|a| {
                a.eq_ignore_ascii_case("STORE") || a.eq_ignore_ascii_case("STOREDIST")
            }) => {}
        "DEL" | "UNLINK" => {
            let globby = rest.iter().any(|k| k.contains(['*', '?', '[']));
            if rest.len() > 1 || globby {
                acc.add(L3, C::BulkDelete, format!("{cmd} 批量删除多个键"));
            } else {
                acc.add(L2, C::KeyWrite, format!("{cmd} 删除单个键"));
            }
        }
        "FLUSHDB" | "FLUSHALL" => acc.add(L4, C::FlushData, format!("{cmd} 清空数据")),
        "SHUTDOWN" => acc.add(L4, C::ServerAdmin, "SHUTDOWN 关闭 Redis 服务"),
        "DEBUG" => acc.add(L4, C::ServerAdmin, "DEBUG 可使服务崩溃或阻塞"),
        "SWAPDB" | "FAILOVER" => acc.add(L4, C::ServerAdmin, format!("{cmd} 整库切换")),
        "SLAVEOF" | "REPLICAOF" => {
            if sub == "NO" {
                acc.add(L3, C::ServerAdmin, format!("{cmd} NO ONE 提升为主节点"));
            } else {
                acc.add(
                    L4,
                    C::ServerAdmin,
                    format!("{cmd} 成为从节点，本地数据会被清空"),
                );
            }
        }
        "CONFIG" => match sub.as_str() {
            "GET" => acc.add(L1, C::SensitiveRead, "CONFIG GET 可能读出密码等敏感配置"),
            "HELP" => {}
            _ => acc.add(L4, C::ServerAdmin, format!("CONFIG {sub} 修改服务端配置")),
        },
        "ACL" => match sub.as_str() {
            "WHOAMI" | "CAT" | "HELP" | "DRYRUN" | "GENPASS" => {}
            "LIST" | "GETUSER" | "USERS" | "LOG" => {
                acc.add(L1, C::SensitiveRead, format!("ACL {sub} 读取账户信息"))
            }
            _ => acc.add(L4, C::PrivilegeChange, format!("ACL {sub} 修改账户权限")),
        },
        "CLUSTER" => match sub.as_str() {
            "INFO"
            | "NODES"
            | "SLOTS"
            | "SHARDS"
            | "MYID"
            | "MYSHARDID"
            | "KEYSLOT"
            | "COUNTKEYSINSLOT"
            | "GETKEYSINSLOT"
            | "LINKS"
            | "REPLICAS"
            | "SLAVES"
            | "HELP"
            | "COUNT-FAILURE-REPORTS" => {}
            _ => acc.add(L4, C::ServerAdmin, format!("CLUSTER {sub} 修改集群拓扑")),
        },
        "MODULE" => match sub.as_str() {
            "LIST" | "HELP" => {}
            _ => acc.add(L4, C::ServerAdmin, format!("MODULE {sub} 加载或卸载模块")),
        },
        "CLIENT" => match sub.as_str() {
            "KILL" => acc.add(L3, C::ProcessKill, "CLIENT KILL 断开客户端连接"),
            "PAUSE" => acc.add(L3, C::ServerAdmin, "CLIENT PAUSE 暂停处理客户端请求"),
            "LIST" | "INFO" => acc.add(L1, C::SensitiveRead, "读取客户端连接信息"),
            _ => {}
        },
        "SCRIPT" => match sub.as_str() {
            "EXISTS" | "HELP" => {}
            "FLUSH" => acc.add(L3, C::FlushData, "SCRIPT FLUSH 清空脚本缓存"),
            "KILL" => acc.add(L3, C::ProcessKill, "SCRIPT KILL 终止正在执行的脚本"),
            _ => acc.dynamic(format!("SCRIPT {sub} 加载 Lua 脚本")),
        },
        "FUNCTION" => match sub.as_str() {
            "LIST" | "DUMP" | "STATS" | "HELP" => {}
            "DELETE" | "FLUSH" => acc.add(L3, C::FlushData, format!("FUNCTION {sub} 删除函数库")),
            "KILL" => acc.add(L3, C::ProcessKill, "FUNCTION KILL 终止正在执行的函数"),
            _ => acc.dynamic(format!("FUNCTION {sub} 加载函数库")),
        },
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO" => {
            acc.dynamic(format!("{cmd} 执行服务端脚本，内容不可完全静态确定"));
            if let Some(body) = rest.first().map(|b| b.to_ascii_lowercase()) {
                if body.contains("flushall") || body.contains("flushdb") {
                    acc.add(L4, C::FlushData, "脚本中调用 FLUSHALL / FLUSHDB");
                }
                if body.contains("shutdown")
                    || body.contains("'config'")
                    || body.contains("\"config\"")
                {
                    acc.add(L4, C::ServerAdmin, "脚本中调用 SHUTDOWN / CONFIG");
                }
                if body.contains("'del'") || body.contains("\"del\"") || body.contains("unlink") {
                    acc.add(L3, C::BulkDelete, "脚本中删除键");
                }
            }
        }
        "MIGRATE" => acc.add(L3, C::BulkDelete, "MIGRATE 迁移键并删除源端"),
        "SAVE" => acc.add(L3, C::ServerAdmin, "SAVE 同步持久化，会阻塞服务"),
        "BGSAVE" | "BGREWRITEAOF" => acc.add(L2, C::ServerAdmin, format!("{cmd} 触发后台持久化")),
        "MONITOR" => acc.add(L1, C::SensitiveRead, "MONITOR 输出所有命令（含参数）"),
        "SYNC" | "PSYNC" => acc.add(L1, C::FullKeyspaceScan, format!("{cmd} 导出全量数据")),
        "SLOWLOG" => match sub.as_str() {
            "RESET" => acc.add(L2, C::ServerAdmin, "SLOWLOG RESET 清空慢日志"),
            "HELP" => {}
            _ => acc.add(L1, C::SensitiveRead, "SLOWLOG 输出历史命令（含参数）"),
        },
        "MEMORY" => {
            if sub == "PURGE" {
                acc.add(L2, C::ServerAdmin, "MEMORY PURGE 整理内存");
            }
        }
        c if READS.contains(&c) => {}
        c if KEY_WRITES.contains(&c) => {
            acc.add(L2, C::KeyWrite, format!("{c} 写入键"));
        }
        _ => acc.add(
            L3,
            C::UnknownCommand,
            "未识别的 Redis 命令（可能是模块命令或被改名的危险命令）",
        ),
    }
    acc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use RiskLevel::L0;
    use opskeel_core::ParseOutcome;

    #[test]
    fn empty_fails_safe() {
        for a in [&[][..], &[""][..], &["  "][..]] {
            let r = assess_redis(a);
            assert_eq!(r.parsed(), ParseOutcome::Failed);
            assert!(r.level() >= L3);
        }
    }

    #[test]
    fn case_insensitive_and_scan_count() {
        assert_eq!(assess_redis(&["flushall"]).level(), L4);
        assert_eq!(assess_redis(&["FlushDb", "ASYNC"]).level(), L4);
        assert_eq!(assess_redis(&["SCAN", "0", "COUNT", "100"]).level(), L0);
        assert_eq!(assess_redis(&["SCAN", "0", "count", "1000000"]).level(), L1);
        assert_eq!(assess_redis(&["SORT", "k", "STORE", "d"]).level(), L2);
        assert_eq!(assess_redis(&["SORT", "k"]).level(), L0);
        assert_eq!(assess_redis(&["DEL", "user:*"]).level(), L3);
        assert_eq!(assess_redis(&["NOT_A_CMD"]).level(), L3);
    }
}
