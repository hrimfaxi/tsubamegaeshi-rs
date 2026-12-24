use crate::domain_utils::canonical_domain;
use std::io::{self, Read};
use std::net::IpAddr;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::debug;

pub static NFT_SEM: Semaphore = Semaphore::const_new(4);

/// nft CLI 调用预算：nft 走 netlink，内核/防火墙争锁时可能长时间阻塞。
/// 一次响应要写多个 IP/表时共用这一个预算，避免总耗时随条目数放大
pub const NFT_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// 等 nft 并发许可的超时：打标是尽力而为，不应当拖住 DNS 响应
pub const NFT_SEM_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

pub const NFT_TABLE_PREFIX: &str = "tsubamegaeshi_";

/// 获取 nft 信号量许可，超时返回 None
pub async fn acquire_nft_permit<'a>(
    sem: &'a Semaphore,
    timeout: Duration,
) -> Option<SemaphorePermit<'a>> {
    tokio::time::timeout(timeout, sem.acquire())
        .await
        .ok()?
        .ok()
}

/// 执行 nft 命令并在超时后杀掉子进程；只捕获 stderr（调用方只需要它）
fn output_with_timeout(cmd: &mut Command, timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            let mut stderr = Vec::new();
            if let Some(mut pipe) = child.stderr.take() {
                pipe.read_to_end(&mut stderr)?;
            }
            return Ok(Output {
                status,
                stdout: Vec::new(),
                stderr,
            });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("nft command timed out after {timeout:?}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub struct CommandNftManager;

impl CommandNftManager {
    #[rustfmt::skip]
    pub fn ensure_table(&self, table: &str) -> io::Result<()> {
        run_nft_ignore_existing(&["add", "table", "inet", table])?;

        run_nft_ignore_existing(&[
            "add", "set", "inet", table, "spam_ips",
            "{", "type", "ipv4_addr;", "timeout", "1h;", "flags", "timeout,dynamic;", "}",
        ])?;

        run_nft_ignore_existing(&[
            "add", "set", "inet", table, "spam_ips6",
            "{", "type", "ipv6_addr;", "timeout", "1h;", "flags", "timeout,dynamic;", "}",
        ])?;

        Ok(())
    }

    pub fn add_ip_to_group(&self, table: &str, addr: IpAddr, deadline: Instant) -> io::Result<()> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "nft marking budget exhausted")
            })?;

        let set_name = match addr {
            IpAddr::V4(_) => "spam_ips",
            IpAddr::V6(_) => "spam_ips6",
        };

        let elem = format!("{{ {} }}", addr);

        let mut cmd = Command::new("/usr/sbin/nft");
        cmd.args(["add", "element", "inet", table, set_name, &elem]);
        let output = output_with_timeout(&mut cmd, remaining)?;

        if output.status.success() {
            debug!("[mark_sites] Added {addr} to {table}/{set_name}");
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);

        // 元素已经在 set 里：重复标记是常态（每次缓存未命中都会写一遍），
        // 不是错误。注意它也没有重置内核的 1 小时定时器。
        if is_already_exists(&stderr) {
            debug!("[mark_sites] {addr} already in {table}/{set_name}");
            return Ok(());
        }

        Err(io::Error::other(format!(
            "nft add element failed: table={table}, set={set_name}, addr={addr}: {stderr}"
        )))
    }
}

/// nft 报「已存在」时的标准诊断。
///
/// 必须精确匹配 `File exists`，不能只看 `exists`：nft 的错误输出会回显失败的命令，
/// 而表名本身可能就叫 `tsubamegaeshi_exists`——此时真正的错误是
/// `No such file or directory`，却会被回显的表名命中，把失败当成「已经存在」。
fn is_already_exists(stderr: &str) -> bool {
    stderr.contains("File exists")
}

fn run_nft_ignore_existing(args: &[&str]) -> io::Result<()> {
    let mut cmd = Command::new("/usr/sbin/nft");
    cmd.args(args);
    let output = output_with_timeout(&mut cmd, NFT_COMMAND_TIMEOUT)?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);

    if is_already_exists(&stderr) {
        return Ok(());
    }

    Err(io::Error::other(format!(
        "nft command failed: nft {}: {}",
        args.join(" "),
        stderr
    )))
}

#[derive(Debug)]
pub struct MarkRule {
    pub pattern: String,
}

#[derive(Debug)]
pub struct MarkGroup {
    pub nft_table: String,
    pub rules: Vec<MarkRule>,
}

#[derive(Debug)]
pub struct MarkSites {
    pub groups: Vec<MarkGroup>,
}

impl MarkSites {
    pub fn match_groups(&self, domain: &str) -> impl Iterator<Item = &MarkGroup> {
        let domain = canonical_domain(domain);

        self.groups.iter().filter(move |group| {
            // 子串匹配：domain 中包含 rule.pattern 即命中
            group
                .rules
                .iter()
                .any(|rule| domain.contains(&rule.pattern))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_mark_sites(rules: Vec<(&str, Vec<&str>)>) -> MarkSites {
        let groups = rules
            .into_iter()
            .map(|(table, patterns)| MarkGroup {
                nft_table: format!("{}{}", NFT_TABLE_PREFIX, table),
                rules: patterns
                    .into_iter()
                    .map(|p| MarkRule {
                        pattern: canonical_domain(p),
                    })
                    .collect(),
            })
            .collect();
        MarkSites { groups }
    }

    // ========== nft 子进程超时 / 信号量超时 ==========

    #[test]
    fn test_output_with_timeout_captures_status_and_stderr() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo oops >&2; exit 3"]);
        let output = output_with_timeout(&mut cmd, Duration::from_secs(2)).unwrap();
        assert!(!output.status.success());
        assert_eq!(output.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&output.stderr).contains("oops"));
    }

    #[test]
    fn test_output_with_timeout_kills_hung_command() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exec sleep 30"]);
        let started = Instant::now();
        let err = output_with_timeout(&mut cmd, Duration::from_millis(50)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "超时后应立刻杀掉子进程返回"
        );
    }

    #[test]
    fn test_add_ip_to_group_past_deadline_returns_timeout() {
        let deadline = Instant::now() - Duration::from_millis(1);
        let err = CommandNftManager
            .add_ip_to_group("tsubamegaeshi_test", "1.2.3.4".parse().unwrap(), deadline)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn test_acquire_nft_permit_times_out_when_exhausted() {
        let sem = Semaphore::new(1);
        let held = acquire_nft_permit(&sem, Duration::from_millis(50)).await;
        assert!(held.is_some());

        let denied = acquire_nft_permit(&sem, Duration::from_millis(50)).await;
        assert!(denied.is_none(), "许可耗尽时应在超时后放弃");

        drop(held);
        assert!(
            acquire_nft_permit(&sem, Duration::from_millis(50))
                .await
                .is_some()
        );
    }

    // ========== is_already_exists ==========

    #[test]
    fn test_is_already_exists_matches_eexist() {
        assert!(is_already_exists(
            "Error: Could not process rule: File exists"
        ));
    }

    /// 表名里带 exists 时，真正的错误是「表不存在」——不能当成已存在
    #[test]
    fn test_is_already_exists_ignores_echoed_table_name() {
        let stderr = "Error: No such file or directory\n\
                      add element inet tsubamegaeshi_exists spam_ips { 1.2.3.4 }";
        assert!(
            !is_already_exists(stderr),
            "回显的表名含 exists 不代表元素已存在"
        );
    }

    #[test]
    fn test_is_already_exists_other_errors() {
        assert!(!is_already_exists("Error: Permission denied"));
        assert!(!is_already_exists(""));
    }

    #[test]
    fn test_match_single_group() {
        let ms = make_mark_sites(vec![("ads", vec!["google.com"])]);
        let matched: Vec<&str> = ms
            .match_groups("www.google.com")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert_eq!(matched, vec!["tsubamegaeshi_ads"]);
    }

    #[test]
    fn test_match_multiple_groups() {
        let ms = make_mark_sites(vec![
            ("ads", vec!["google.com"]),
            ("video", vec!["youtube"]),
        ]);
        // 这个域名同时包含 "google.com" 和 "youtube" 两个子串
        let matched: Vec<&str> = ms
            .match_groups("youtube.google.com")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert_eq!(matched, vec!["tsubamegaeshi_ads", "tsubamegaeshi_video"]);
    }

    #[test]
    fn test_match_no_hit() {
        let ms = make_mark_sites(vec![("ads", vec!["google.com"])]);
        let matched: Vec<&str> = ms
            .match_groups("example.org")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert!(matched.is_empty());
    }

    #[test]
    fn test_match_case_insensitive() {
        let ms = make_mark_sites(vec![("ads", vec!["GOOGLE.COM"])]);
        let matched: Vec<&str> = ms
            .match_groups("WWW.google.COM")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert_eq!(matched, vec!["tsubamegaeshi_ads"]);
    }

    #[test]
    fn test_match_substring_behavior() {
        let ms = make_mark_sites(vec![("track", vec!["google"])]);
        let matched: Vec<&str> = ms
            .match_groups("notgoogle.com")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert_eq!(matched, vec!["tsubamegaeshi_track"]);
    }

    #[test]
    fn test_match_empty_rules_no_hit() {
        let ms = make_mark_sites(vec![("empty", vec![])]);
        let matched: Vec<&str> = ms
            .match_groups("anything.com")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert!(matched.is_empty());
    }

    #[test]
    fn test_match_multiple_rules_in_one_group() {
        let ms = make_mark_sites(vec![("mixed", vec!["google.com", "github.com"])]);
        let matched: Vec<&str> = ms
            .match_groups("api.github.com")
            .map(|g| g.nft_table.as_str())
            .collect();
        assert_eq!(matched, vec!["tsubamegaeshi_mixed"]);
    }
}
