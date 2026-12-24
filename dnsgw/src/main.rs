mod auth;
mod config;
mod dns;
mod dot;
mod forward;
mod http;
#[cfg(test)]
mod testutil;

use anyhow::Result;
use clap::Parser;
use config::Config;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "dnsgw",
    version,
    about = "DNS-over-HTTPS / DNS-over-TLS 前置网关（配合 tsubamegaeshi-rs 使用）",
    after_help = "已知偏差：RFC 8484 §6 要求 DoH 服务端忽略客户端声明的 EDNS UDP 载荷大小，\n\
                  本服务目前原样转发（不改写请求里的 OPT）。"
)]
struct Cli {
    /// TOML 配置文件路径；缺省时使用内置默认值
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// 覆盖 server.listen
    #[arg(long)]
    listen: Option<String>,

    /// 覆盖 server.path
    #[arg(long)]
    path: Option<String>,

    /// 覆盖 upstream.addr
    #[arg(long)]
    upstream: Option<String>,

    /// 覆盖 tls.cert_file（配合 systemd LoadCredential 使用）
    #[arg(long)]
    cert: Option<PathBuf>,

    /// 覆盖 tls.key_file
    #[arg(long)]
    key: Option<PathBuf>,

    /// 覆盖 log.level（error / warn / info / debug / trace）
    // clap 的 help 文本只能是字面量；config::LOG_LEVELS 改了这里不会跟着变，
    // 有 cli_help_lists_exactly_the_accepted_log_levels 守门。
    #[arg(long)]
    log_level: Option<String>,

    /// 只校验配置并打印结果，不启动服务
    #[arg(long)]
    check: bool,

    /// 向上游发一个探测查询并退出（部署检查，默认探测 example.com）
    #[arg(long, num_args = 0..=1, default_missing_value = "example.com", value_name = "DOMAIN")]
    probe: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut config = match &cli.config {
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };
    apply_overrides(&mut config, &cli);
    ensure_cli_tls_overrides_applied(&config, &cli)?;

    let settings = config.validate()?;
    init_logging(&settings.log_level);

    if cli.check {
        if let Some(tls) = &settings.tls {
            // 证书与私钥能不能配对、PEM 是否合法，只有真建一次配置才知道
            http::build_tls_config(tls).await?;
        }
        println!(
            "配置合法: listen {}, path {}, upstream {}{}{}",
            settings.listen,
            settings.path,
            settings.upstream.addr,
            if settings.tls.is_some() {
                "，TLS 证书与私钥可用"
            } else {
                ""
            },
            match settings.dot {
                Some(addr) => format!("，DoT 监听 {addr}"),
                None => String::new(),
            }
        );
        return Ok(());
    }

    if let Some(domain) = cli.probe {
        return probe_upstream(&settings, &domain).await;
    }

    http::serve(settings).await
}

/// 部署检查：确认上游能应答、耗时是否落在预算内、以及 TCP 重查是否真的可用。
async fn probe_upstream(settings: &config::Settings, domain: &str) -> Result<()> {
    let request = dns::build_query(domain).map_err(anyhow::Error::msg)?;
    let upstream = forward::Upstream::new(settings.upstream.clone());

    println!(
        "探测上游 {}（{domain} A，预算 {}ms，tcp_fallback = {}）",
        settings.upstream.addr,
        settings.upstream.timeout.as_millis(),
        settings.upstream.tcp_fallback
    );

    // 退出码只看这一行：真跑一次生产路径（UDP；应答带 TC 且开了回退时改走 TCP，
    // 两段共用同一个预算）。分开探测两条传输各用一份预算，加起来能过、合起来
    // 超预算的情况骗得过它，所以不能用那种组合当门禁。
    let started = std::time::Instant::now();
    let production = upstream.query(&request).await;
    let seconds = started.elapsed().as_secs_f64();
    let verdict = judge_production(&production);
    match &verdict {
        Ok(info) => println!(
            "  生产路径  {seconds:>6.2}s  {}  {} 条记录",
            info.rcode.unwrap_or("?"),
            info.records
        ),
        Err(reason) => println!("  生产路径  {seconds:>6.2}s  失败: {reason}"),
    }

    // 以下只是诊断：两条传输各用独立预算，用来区分「UDP 慢」和「TCP 不通」
    let (udp, tcp) = upstream.probe(&request).await;
    for (label, outcome) in [("诊断 UDP", &udp), ("诊断 TCP", &tcp)] {
        let seconds = outcome.elapsed.as_secs_f64();
        match &outcome.result {
            Ok(response) => {
                let info = dns::inspect(response);
                println!(
                    "  {label}  {seconds:>6.2}s  {}  {} 条记录",
                    info.as_ref().and_then(|info| info.rcode).unwrap_or("?"),
                    info.as_ref().map(|info| info.records).unwrap_or(0),
                );
            }
            Err(error) => println!("  {label}  {seconds:>6.2}s  失败: {error}"),
        }
    }

    if let Err(forward::UpstreamError::Io(error)) = &tcp.result
        && error.kind() == std::io::ErrorKind::ConnectionRefused
        && settings.upstream.tcp_fallback
    {
        println!("  → 上游没有监听 TCP，upstream.tcp_fallback 应设为 false（燕返 只做 UDP）");
    }
    if production
        .as_ref()
        .is_ok_and(|response| dns::is_truncated(response))
    {
        println!("  → 应答仍被截断（TC=1）：客户端拿不到完整结果，这条应答也不会被缓存");
    }

    verdict
        .map(|_| ())
        .map_err(|reason| anyhow::anyhow!("上游探测失败（生产路径）：{reason}"))
}

/// 生产探测的判定必须与 HTTP 路径一致：`Upstream::query` 只保证收到了与查询
/// 对得上的报文，解析不了的在 HTTP 侧会返回 502，所以这里也算失败。
fn judge_production(
    result: &std::result::Result<Vec<u8>, forward::UpstreamError>,
) -> std::result::Result<dns::ResponseInfo, String> {
    match result {
        Ok(response) => {
            dns::inspect(response).ok_or_else(|| "应答无法解析（HTTP 路径会返回 502）".to_string())
        }
        Err(error) => Err(error.to_string()),
    }
}

fn apply_overrides(config: &mut Config, cli: &Cli) {
    if let Some(listen) = &cli.listen {
        config.server.listen = listen.clone();
    }
    if let Some(path) = &cli.path {
        config.server.path = path.clone();
    }
    if let Some(upstream) = &cli.upstream {
        config.upstream.addr = upstream.clone();
    }
    if let Some(cert) = &cli.cert {
        config.tls.cert_file = cert.to_string_lossy().into_owned();
    }
    if let Some(key) = &cli.key {
        config.tls.key_file = key.to_string_lossy().into_owned();
    }
    if let Some(level) = &cli.log_level {
        config.log.level = level.clone();
    }
}

/// `--cert` / `--key` 只在 `[tls] enabled = true` 时生效；未启用 TLS 时
/// 证书字段会被 `validate()` 跳过，直接报错避免参数被静默忽略
fn ensure_cli_tls_overrides_applied(config: &Config, cli: &Cli) -> Result<()> {
    if (cli.cert.is_some() || cli.key.is_some()) && !config.tls.enabled {
        anyhow::bail!(
            "--cert / --key 需要先在配置中启用 [tls] enabled = true，否则证书参数会被忽略"
        );
    }
    Ok(())
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::new(format!("dnsgw={level},warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("dnsgw").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn cli_overrides_config_file_values() {
        let mut config: Config = toml::from_str(
            r#"
[server]
listen = "127.0.0.1:8053"
path = "/dns-query"

[upstream]
addr = "127.0.0.1:5353"

[log]
level = "info"
"#,
        )
        .unwrap();

        let cli = cli(&[
            "--listen",
            "127.0.0.1:8443",
            "--path",
            "/q",
            "--upstream",
            "127.0.0.1:5300",
            "--log-level",
            "debug",
        ]);
        apply_overrides(&mut config, &cli);

        let settings = config.validate().unwrap();
        assert_eq!(settings.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(settings.path, "/q");
        assert_eq!(settings.upstream.addr, "127.0.0.1:5300".parse().unwrap());
        assert_eq!(settings.log_level, "debug");
    }

    #[test]
    fn without_overrides_config_file_is_kept() {
        let mut config: Config = toml::from_str("[server]\nlisten = \"127.0.0.1:9999\"\n").unwrap();
        apply_overrides(&mut config, &cli(&[]));
        assert_eq!(config.validate().unwrap().listen.port(), 9999);
    }

    #[test]
    fn cli_cert_and_key_require_tls_enabled() {
        for flag in ["--cert", "--key"] {
            let cli = cli(&[flag, "/tmp/test.pem"]);

            let mut disabled = Config::default();
            apply_overrides(&mut disabled, &cli);
            let err = ensure_cli_tls_overrides_applied(&disabled, &cli)
                .unwrap_err()
                .to_string();
            assert!(err.contains("[tls]"), "{flag}: {err}");

            let mut enabled = Config::default();
            enabled.tls.enabled = true;
            apply_overrides(&mut enabled, &cli);
            ensure_cli_tls_overrides_applied(&enabled, &cli).unwrap();
        }
    }

    #[test]
    fn check_flag_does_not_start_server() {
        assert!(cli(&["--check"]).check);
        assert!(!cli(&[]).check);
    }

    #[test]
    fn cli_help_lists_exactly_the_accepted_log_levels() {
        // help 文本是字面量，与 config::LOG_LEVELS 是两份数据；这里锁住它们一致
        let help = Cli::command().render_long_help().to_string();
        for level in config::LOG_LEVELS {
            assert!(help.contains(level), "--help 缺少 {level}");
        }
    }

    #[test]
    fn unparsable_production_answer_fails_the_probe() {
        // 头部与问题段都对得上，但 ANCOUNT 声称有记录却没给出内容：
        // HTTP 路径返回 502，探测也必须失败，否则门禁会放行只能返 502 的上游
        let mut reply = dns::build_query("example.com").unwrap();
        reply[2] |= 0x80; // QR
        reply[6] = 0;
        reply[7] = 1; // ANCOUNT = 1，但没有记录

        let reason = judge_production(&Ok(reply)).unwrap_err();
        assert!(reason.contains("502"), "{reason}");
    }

    #[test]
    fn parseable_production_answer_passes_the_probe() {
        let mut reply = dns::build_query("example.com").unwrap();
        reply[2] |= 0x80; // QR，ANCOUNT 仍为 0
        let info = judge_production(&Ok(reply)).expect("可解析的应答应通过");
        assert_eq!(info.records, 0);

        assert!(judge_production(&Err(forward::UpstreamError::Timeout)).is_err());
    }

    #[test]
    fn probe_flag_takes_an_optional_domain() {
        assert_eq!(cli(&["--probe"]).probe.as_deref(), Some("example.com"));
        assert_eq!(
            cli(&["--probe", "dns.google"]).probe.as_deref(),
            Some("dns.google")
        );
        assert!(cli(&[]).probe.is_none());
    }
}
