use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_PATH: &str = "/dns-query";
pub const DEFAULT_MAX_BODY_BYTES: usize = 4096;

/// 合法的 `log.level`。校验与报错提示共用这一份，避免列出校验并不接受的值。
pub const LOG_LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// 未经校验的配置，直接映射 TOML。字段全部有默认值，缺省节可省略。
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: Server,
    pub tls: Tls,
    pub dot: Dot,
    pub upstream: Upstream,
    pub auth: Auth,
    pub log: Log,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub listen: String,
    pub path: String,
    /// 免鉴权的高熵备用路径，例如 `/dns-query-9f8a7b6c`
    pub secret_path: Option<String>,
    pub max_body_bytes: usize,
    /// 读取 POST 请求体的截止时间：慢速上传不能无限期占住名额与内存
    pub body_read_timeout_ms: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tls {
    pub enabled: bool,
    pub cert_file: String,
    pub key_file: String,
}

/// 同时提供 DoT（RFC 7858），Android 的「私人 DNS」用这个。需要 [tls]。
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dot {
    /// 监听地址，例如 "0.0.0.0:853"；不填则不启用 DoT
    pub listen: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upstream {
    pub addr: String,
    pub timeout_ms: u64,
    pub tcp_fallback: bool,
    /// 同时在途的上游查询上限（每次查询用独立 UDP socket，不再复用）
    pub max_inflight: usize,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Auth {
    /// `none` | `basic` | `ip_whitelist`
    pub mode: String,
    pub username: String,
    pub password: String,
    /// 非空时对**所有**路径生效，与 `mode` 叠加
    pub allowed_cidrs: Vec<String>,
    /// 401 是否附带 `WWW-Authenticate`（默认不带，避免暴露服务特征）
    pub www_authenticate: bool,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    pub level: String,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8053".to_string(),
            path: DEFAULT_PATH.to_string(),
            secret_path: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            body_read_timeout_ms: 5000,
        }
    }
}

impl Default for Upstream {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:5336".to_string(),
            // 必须大于上游分流器**整条请求**的预算：燕返 对每个请求的硬上限是
            // query_timeout_sec * 3（server.rs 的 `timeout(server.timeout * 3, ...)`，
            // 默认 10s → 30s），期间可能先耗尽国内上游的预算再回退国外。
            // 只按单次预算（10s）设会提前丢掉本可成功的回退结果。
            timeout_ms: 31000,
            // 燕返 只监听 UDP，截断后走 TCP 必然连接失败，因此默认关闭
            tcp_fallback: false,
            max_inflight: 32,
        }
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            mode: "none".to_string(),
            username: String::new(),
            password: String::new(),
            allowed_cidrs: Vec::new(),
            www_authenticate: false,
        }
    }
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    None,
    Basic,
    IpWhitelist,
}

impl AuthMode {
    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "none" => Ok(Self::None),
            "basic" => Ok(Self::Basic),
            "ip_whitelist" => Ok(Self::IpWhitelist),
            other => bail!("auth.mode 非法: {other:?}（可选 none | basic | ip_whitelist）"),
        }
    }
}

/// 校验并归一化后的运行时配置。
/// 内置 TLS 的证书与私钥路径（PEM，acme.sh 的 fullchain + key 直接用）
#[derive(Debug, Clone)]
pub struct TlsFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub listen: SocketAddr,
    pub tls: Option<TlsFiles>,
    /// 启用 DoT 时的监听地址
    pub dot: Option<SocketAddr>,
    pub path: String,
    pub secret_path: Option<String>,
    pub max_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub upstream: UpstreamSettings,
    pub auth: AuthSettings,
    pub log_level: String,
}

#[derive(Debug, Clone)]
pub struct UpstreamSettings {
    pub addr: SocketAddr,
    pub timeout: Duration,
    pub tcp_fallback: bool,
    /// 同时在途的上游查询上限（每次查询用独立 UDP socket，不再复用）
    pub max_inflight: usize,
}

#[derive(Debug, Clone)]
pub struct AuthSettings {
    pub mode: AuthMode,
    pub username: String,
    pub password: String,
    pub allowed_cidrs: Vec<IpNet>,
    pub www_authenticate: bool,
}

impl AuthSettings {
    /// Basic 凭据是否已配置（`ip_whitelist` / `none` 模式下恒为 false）。
    pub fn requires_basic(&self) -> bool {
        self.mode == AuthMode::Basic
    }

    pub fn ip_filter_enabled(&self) -> bool {
        !self.allowed_cidrs.is_empty()
    }

    /// 来源 IP 是否被放行（未启用过滤时恒为 true）
    pub fn allows(&self, ip: IpAddr) -> bool {
        !self.ip_filter_enabled() || self.allowed_cidrs.iter().any(|net| net.contains(&ip))
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
        toml::from_str(&text).map_err(|error| {
            // 配置里有 Basic 密码与 secret_path，而 toml 的错误带得出配置内容：
            // Display 会附上出错行的源码片段，message() 在类型错误里还会按 Debug
            // 形式回显值（含转义引号，按引号配对过滤挡不住）。
            // 所以只报位置，让运维自己去看那一行。
            let location = error
                .span()
                .map(|span| {
                    let (line, column) = line_column(&text, span.start);
                    format!(":{line}:{column}")
                })
                .unwrap_or_default();
            anyhow!(
                "解析配置文件失败: {}{location}（已省略错误详情，避免把配置里的凭据写进日志，请检查该行）",
                path.display()
            )
        })
    }

    pub fn validate(self) -> Result<Settings> {
        // 只校验文件存在与类型；PEM 能否解析、证书与私钥是否配对留给
        // build_tls_config（--check 与启动都会走一遍）
        let tls = if self.tls.enabled {
            if self.tls.cert_file.trim().is_empty() || self.tls.key_file.trim().is_empty() {
                bail!("tls.enabled = true 时 tls.cert_file 与 tls.key_file 不能为空");
            }
            let cert_file = PathBuf::from(self.tls.cert_file.trim());
            let key_file = PathBuf::from(self.tls.key_file.trim());
            for (field, path) in [("tls.cert_file", &cert_file), ("tls.key_file", &key_file)] {
                let metadata = std::fs::metadata(path)
                    .with_context(|| format!("{field} 无法读取: {}", path.display()))?;
                if !metadata.is_file() {
                    bail!("{field} 不是普通文件: {}", path.display());
                }
            }
            Some(TlsFiles {
                cert_file,
                key_file,
            })
        } else {
            None
        };

        let listen: SocketAddr = self
            .server
            .listen
            .parse()
            .with_context(|| format!("server.listen 非法: {:?}", self.server.listen))?;
        if listen.port() == 0 {
            bail!("server.listen 的端口不能为 0");
        }
        // 明文模式下 Basic 凭据与 DNS 查询都是明文，对外监听等于把它们交给整条链路，
        // 所以只允许回环；启用内置 TLS 后才允许绑公网地址。
        if tls.is_none() && !listen.ip().is_loopback() {
            bail!(
                "server.listen 必须是回环地址（当前 {listen}）：明文模式不对外监听。\
                 要么由 Caddy / Nginx 终止 TLS 后转发到 127.0.0.1，要么启用 [tls]"
            );
        }

        // DoT 靠同一份证书，所以必须开 TLS
        let dot = match self.dot.listen.as_deref() {
            Some(raw) => {
                if tls.is_none() {
                    bail!("dot.listen 需要先启用 [tls]：DoT 用同一份证书");
                }
                let dot: SocketAddr = raw
                    .parse()
                    .with_context(|| format!("dot.listen 非法: {raw:?}"))?;
                if dot.port() == 0 {
                    bail!("dot.listen 的端口不能为 0");
                }
                if dot == listen {
                    bail!("dot.listen 不能与 server.listen 相同");
                }
                // DoT 没有 HTTP 头：Basic 认证与 secret_path 对它都不生效，
                // 没有 IP 白名单就等于对公网开放解析——这种误解必须在启动前拦住
                if self.auth.mode == "basic" && self.auth.allowed_cidrs.is_empty() {
                    bail!(
                        "dot.listen 需要 auth.allowed_cidrs：DoT 没有 HTTP 头，\
                         Basic 认证与 secret_path 对它都不生效，没有 IP 白名单等于对公网开放解析"
                    );
                }
                Some(dot)
            }
            None => None,
        };

        let path = normalize_path(&self.server.path, "server.path", false)?;
        let secret_path = match self.server.secret_path.as_deref() {
            Some(raw) => {
                let normalized = normalize_path(raw, "server.secret_path", true)?;
                if normalized == path {
                    bail!("server.secret_path 不能与 server.path 相同");
                }
                Some(normalized)
            }
            None => None,
        };

        if self.server.max_body_bytes < 12 {
            bail!(
                "server.max_body_bytes 至少为 12（DNS 头部长度），当前 {}",
                self.server.max_body_bytes
            );
        }
        if self.server.max_body_bytes > u16::MAX as usize {
            bail!("server.max_body_bytes 不能超过 65535");
        }
        if self.server.body_read_timeout_ms == 0 {
            bail!("server.body_read_timeout_ms 必须大于 0");
        }

        let addr: SocketAddr = self
            .upstream
            .addr
            .parse()
            .with_context(|| format!("upstream.addr 非法: {:?}", self.upstream.addr))?;
        if addr.port() == 0 {
            bail!("upstream.addr 的端口不能为 0");
        }
        if self.upstream.timeout_ms == 0 {
            bail!("upstream.timeout_ms 必须大于 0");
        }
        if self.upstream.max_inflight == 0 {
            bail!("upstream.max_inflight 必须大于 0");
        }
        // 超过 Tokio 信号量的许可上限会在 Upstream::new 里 panic，
        // 必须在预检阶段拦住，否则 --check 通过、上线才崩
        if self.upstream.max_inflight > tokio::sync::Semaphore::MAX_PERMITS {
            bail!(
                "upstream.max_inflight 不能超过 {}（Tokio 信号量许可上限）",
                tokio::sync::Semaphore::MAX_PERMITS
            );
        }

        let mode = AuthMode::parse(&self.auth.mode)?;
        if mode == AuthMode::Basic
            && (self.auth.username.is_empty() || self.auth.password.is_empty())
        {
            bail!("auth.mode = \"basic\" 时 auth.username 与 auth.password 不能为空");
        }
        if mode == AuthMode::IpWhitelist && self.auth.allowed_cidrs.is_empty() {
            bail!("auth.mode = \"ip_whitelist\" 时 auth.allowed_cidrs 不能为空");
        }
        let mut allowed_cidrs = Vec::with_capacity(self.auth.allowed_cidrs.len());
        for raw in &self.auth.allowed_cidrs {
            let net: IpNet = raw
                .parse()
                .with_context(|| format!("auth.allowed_cidrs 中的 CIDR 非法: {raw:?}"))?;
            allowed_cidrs.push(net);
        }

        let log_level = self.log.level.to_ascii_lowercase();
        if !LOG_LEVELS.contains(&log_level.as_str()) {
            bail!(
                "log.level 非法: {:?}（可选 {}）",
                self.log.level,
                LOG_LEVELS.join(" | ")
            );
        }

        Ok(Settings {
            listen,
            tls,
            dot,
            path,
            secret_path,
            max_body_bytes: self.server.max_body_bytes,
            body_read_timeout: Duration::from_millis(self.server.body_read_timeout_ms),
            upstream: UpstreamSettings {
                addr,
                timeout: Duration::from_millis(self.upstream.timeout_ms),
                tcp_fallback: self.upstream.tcp_fallback,
                max_inflight: self.upstream.max_inflight,
            },
            auth: AuthSettings {
                mode,
                username: self.auth.username,
                password: self.auth.password,
                allowed_cidrs,
                www_authenticate: self.auth.www_authenticate,
            },
            log_level,
        })
    }
}

fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let mut offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let prefix = &text[..offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    (line, column)
}

/// 路径只接受字面量字符（未保留字符 + `/`）。
///
/// axum 会把 `{name}` 解释成捕获模式、`:name` / `*name` 在注册路由时直接 panic。
/// 更严重的是鉴权中间件拿配置字符串与请求路径做**字面**比较来决定是否要求 Basic，
/// 一旦配置成了模式，真实请求路径与配置不等 → `require_basic` 恒为 false，
/// 主路由的鉴权就被整条绕过。因此这里按白名单校验，不接受任何路由语法。
fn normalize_path(raw: &str, field: &str, redact: bool) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        bail!("{field} 必须以 / 开头");
    }
    if let Some(bad) = trimmed
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '/')))
    {
        // secret_path 本身就是凭据：报错既不能回显原值，也不能回显其中的字符
        if redact {
            bail!("{field} 只能由字母、数字与 - _ . ~ / 组成（不接受路由模式或转义字符）");
        }
        bail!(
            "{field} 只能由字母、数字与 - _ . ~ / 组成（不接受路由模式或转义字符），非法字符 {bad:?}"
        );
    }
    // axum 的路由要求路径不以 / 结尾（"/" 自身除外）
    let normalized = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    };
    // "//" / "///" 全是斜杠，去掉尾斜杠后是空串，axum 注册空路径会 panic
    if normalized.is_empty() {
        bail!("{field} 不能只有斜杠");
    }
    Ok(normalized.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Settings> {
        toml::from_str::<Config>(text)?.validate()
    }

    /// 独占创建临时配置文件：路径已存在（含符号链接）时报错，而不是把别人截断
    fn write_temp_config(tag: &str, content: &str) -> std::path::PathBuf {
        use std::io::Write;

        let path = std::env::temp_dir().join(format!("dnsgw-{tag}-{}.toml", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("临时配置文件已存在，换一个 tag");
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    #[test]
    fn defaults_are_usable() {
        let s = parse("").expect("空配置应可用");
        assert_eq!(s.listen, "127.0.0.1:8053".parse().unwrap());
        assert_eq!(s.path, DEFAULT_PATH);
        assert_eq!(s.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
        assert_eq!(s.body_read_timeout, Duration::from_millis(5000));
        assert_eq!(s.upstream.addr, "127.0.0.1:5336".parse().unwrap());
        assert_eq!(s.upstream.timeout, Duration::from_millis(31000));
        assert!(
            !s.upstream.tcp_fallback,
            "燕返 是 UDP-only，默认不应走 TCP 重查"
        );
        assert_eq!(s.auth.mode, AuthMode::None);
        assert!(!s.auth.ip_filter_enabled());
        assert_eq!(s.log_level, "info");
    }

    #[test]
    fn full_config_parses() {
        let s = parse(
            r#"
[server]
listen = "127.0.0.1:8443"
path = "/dns-query/"
secret_path = "/dns-query-9f8a7b6c"
max_body_bytes = 1232
body_read_timeout_ms = 800

[upstream]
addr = "127.0.0.1:5353"
timeout_ms = 500
tcp_fallback = true
max_inflight = 4

[auth]
mode = "basic"
username = "admin"
password = "s3cret"
allowed_cidrs = ["127.0.0.1/32", "10.0.0.0/8"]
www_authenticate = true

[log]
level = "DEBUG"
"#,
        )
        .expect("配置应合法");

        assert_eq!(s.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(s.path, "/dns-query", "尾部斜杠应被归一化");
        assert_eq!(s.secret_path.as_deref(), Some("/dns-query-9f8a7b6c"));
        assert_eq!(s.max_body_bytes, 1232);
        assert_eq!(s.body_read_timeout, Duration::from_millis(800));
        assert_eq!(s.upstream.timeout, Duration::from_millis(500));
        assert_eq!(s.upstream.max_inflight, 4);
        assert!(s.upstream.tcp_fallback);
        assert_eq!(s.auth.mode, AuthMode::Basic);
        assert_eq!(s.auth.allowed_cidrs.len(), 2);
        assert!(s.auth.requires_basic());
        assert!(s.auth.ip_filter_enabled());
        assert_eq!(s.log_level, "debug");
    }

    #[test]
    fn log_level_validation_and_error_share_one_list() {
        let s = parse("[log]\nlevel = \"TRACE\"\n").expect("trace 应被接受");
        assert_eq!(s.log_level, "trace");

        // 报错里必须列出全部合法值，否则用户会被告知一个不存在的限制
        let err = parse("[log]\nlevel = \"verbose\"\n")
            .unwrap_err()
            .to_string();
        for level in LOG_LEVELS {
            assert!(err.contains(level), "报错缺少 {level}: {err}");
        }
        for level in LOG_LEVELS {
            assert!(
                parse(&format!("[log]\nlevel = \"{level}\"\n")).is_ok(),
                "{level} 应被接受"
            );
        }
    }

    #[test]
    fn tls_mode_requires_cert_and_key() {
        let err = parse("[tls]\nenabled = true\n").unwrap_err().to_string();
        assert!(err.contains("不能为空"), "{err}");

        let err = parse(
            "[tls]\nenabled = true\ncert_file = \"/nonexistent/fullchain.pem\"\nkey_file = \"/nonexistent/privkey.pem\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("无法读取"), "{err}");
    }

    #[test]
    fn tls_mode_allows_non_loopback_listen() {
        let cert = write_temp_config("tls-cert", "dummy");
        let key = write_temp_config("tls-key", "dummy");
        let text = format!(
            "[server]\nlisten = \"0.0.0.0:8443\"\n[tls]\nenabled = true\n\
             cert_file = {:?}\nkey_file = {:?}\n",
            cert.display().to_string(),
            key.display().to_string()
        );
        let settings = parse(&text).expect("启用 TLS 后允许对外监听");
        assert_eq!(settings.listen, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(settings.tls.as_ref().unwrap().cert_file, cert);

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[test]
    fn plaintext_mode_still_requires_loopback() {
        let err = parse("[server]\nlisten = \"0.0.0.0:8053\"\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("必须是回环地址"), "{err}");
        assert!(err.contains("[tls]"), "错误信息应指出可以启用 TLS: {err}");
    }

    #[test]
    fn unknown_key_is_rejected() {
        assert!(toml::from_str::<Config>("[server]\nlisen = \"0.0.0.0:1\"\n").is_err());
    }

    #[test]
    fn invalid_values_are_rejected() {
        for (text, needle) in [
            ("[server]\nlisten = \"nope\"\n", "server.listen"),
            ("[server]\nlisten = \"0.0.0.0:8443\"\n", "必须是回环地址"),
            (
                "[server]\nlisten = \"192.168.1.10:8053\"\n",
                "必须是回环地址",
            ),
            ("[server]\nlisten = \"[::]:8053\"\n", "必须是回环地址"),
            (
                "[server]\nlisten = \"127.0.0.1:0\"\n",
                "server.listen 的端口不能为 0",
            ),
            ("[server]\npath = \"dns-query\"\n", "必须以 / 开头"),
            ("[server]\npath = \"/a?b\"\n", "只能由字母"),
            ("[server]\npath = \"/a\"\nsecret_path = \"/a/\"\n", "不能与"),
            ("[server]\nmax_body_bytes = 11\n", "至少为 12"),
            (
                "[server]\nbody_read_timeout_ms = 0\n",
                "body_read_timeout_ms",
            ),
            ("[upstream]\naddr = \"1.1.1.1\"\n", "upstream.addr"),
            (
                "[upstream]\naddr = \"127.0.0.1:0\"\n",
                "upstream.addr 的端口不能为 0",
            ),
            ("[upstream]\ntimeout_ms = 0\n", "timeout_ms"),
            ("[upstream]\nmax_inflight = 0\n", "max_inflight"),
            ("[auth]\nmode = \"jwt\"\n", "auth.mode"),
            ("[auth]\nmode = \"basic\"\n", "不能为空"),
            (
                "[auth]\nmode = \"ip_whitelist\"\n",
                "allowed_cidrs 不能为空",
            ),
            ("[auth]\nallowed_cidrs = [\"10.0.0.0/33\"]\n", "CIDR 非法"),
            ("[log]\nlevel = \"verbose\"\n", "log.level"),
        ] {
            let err = parse(text).expect_err(text).to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn write_temp_config_refuses_to_overwrite() {
        let path = write_temp_config("collision", "[upstream]\n");
        // 同名再来一次必须报错，而不是把已有文件（或符号链接指向的目标）截断
        let collided = std::panic::catch_unwind(|| write_temp_config("collision", "x"));
        assert!(collided.is_err(), "已存在的路径应被拒绝");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[upstream]\n");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn toml_parse_error_does_not_echo_credentials() {
        let path = write_temp_config("leak", "[auth]\npassword = \"s3cret-abc\n");
        // 漏掉结束引号：toml 的原始错误会把这一整行源码带进消息

        let error = Config::load(&path).unwrap_err();
        let chain = format!("{error:#}");
        assert!(
            !chain.contains("s3cret-abc"),
            "解析错误不能回显凭据: {chain}"
        );
        assert!(chain.contains("解析配置文件失败"), "{chain}");
        assert!(chain.contains(":2:"), "应给出出错位置: {chain}");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn toml_error_with_escaped_quote_does_not_echo_the_tail() {
        let path = write_temp_config(
            "leak-esc",
            "[upstream]\ntimeout_ms = \"fake\\\"secret-tail\"\n",
        );
        // toml 按 Debug 形式回显值，含转义引号时按引号配对过滤会漏出尾部

        let chain = format!("{:#}", Config::load(&path).unwrap_err());
        assert!(
            !chain.contains("secret-tail"),
            "解析错误不能回显值: {chain}"
        );
        assert!(chain.contains(":2:"), "{chain}");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn toml_type_error_does_not_echo_the_value() {
        let path = write_temp_config("leak-type", "[auth]\npassword = 123456\n");
        // 漏写引号的密码：toml 报 invalid type: integer `123456`

        let chain = format!("{:#}", Config::load(&path).unwrap_err());
        assert!(!chain.contains("123456"), "解析错误不能回显值: {chain}");
        assert!(chain.contains(":2:"), "{chain}");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn secret_path_validation_does_not_echo_the_value() {
        // 误在秘密路径末尾加一个非法字符：报错不能把这条免 Basic 凭据写进 stderr / journal
        let text = "[server]\npath = \"/dns-query\"\nsecret_path = \"/dns-query-9f8a7b6c{\"\n";
        let err = parse(text).unwrap_err().to_string();
        assert!(err.contains("server.secret_path"), "{err}");
        assert!(!err.contains("9f8a7b6c"), "错误信息不能回显秘密路径: {err}");
        assert!(
            !err.contains('{'),
            "错误信息不能回显秘密路径中的字符: {err}"
        );

        // 主路径不是凭据，保留非法字符提示便于排查
        let err = parse("[server]\npath = \"/dns-query{\"\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains('{'), "{err}");
    }

    #[test]
    fn dot_listen_needs_tls_and_a_real_port() {
        let cert = write_temp_config("dot-cert", "dummy");
        let key = write_temp_config("dot-key", "dummy");
        let with_tls = |dot: &str| {
            format!(
                "[server]\nlisten = \"127.0.0.1:8053\"\n[tls]\nenabled = true\n\
                 cert_file = {:?}\nkey_file = {:?}\n[dot]\nlisten = {dot:?}\n",
                cert.display().to_string(),
                key.display().to_string()
            )
        };

        // 启用 TLS 且端口合法 → 通过
        let settings = parse(&with_tls("0.0.0.0:853")).expect("应通过");
        assert_eq!(settings.dot, Some("0.0.0.0:853".parse().unwrap()));

        // 没开 TLS → 拒绝
        let err = parse("[dot]\nlisten = \"0.0.0.0:853\"\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("需要先启用 [tls]"), "{err}");

        // 端口 0 / 与 DoH 端口相同 → 拒绝
        for (dot, needle) in [
            ("0.0.0.0:0", "端口不能为 0"),
            ("127.0.0.1:8053", "不能与 server.listen 相同"),
        ] {
            let err = parse(&with_tls(dot)).unwrap_err().to_string();
            assert!(err.contains(needle), "{dot} -> {err}");
        }

        // 不填则不启用
        assert!(
            parse(&with_tls(""))
                .unwrap_err()
                .to_string()
                .contains("非法"),
            "空字符串不是合法地址"
        );

        // 开了 basic 认证却没配白名单：DoT 会变成公开解析器，直接拒绝
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:8053\"\n[tls]\nenabled = true\n\
             cert_file = {:?}\nkey_file = {:?}\n[dot]\nlisten = \"0.0.0.0:853\"\n\
             [auth]\nmode = \"basic\"\nusername = \"u\"\npassword = \"p\"\n",
            cert.display().to_string(),
            key.display().to_string()
        );
        let err = parse(&text).unwrap_err().to_string();
        assert!(err.contains("allowed_cidrs"), "{err}");

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[test]
    fn max_inflight_is_bounded_by_the_semaphore_limit() {
        let limit = tokio::sync::Semaphore::MAX_PERMITS;

        let text = format!("[upstream]\nmax_inflight = {}\n", limit + 1);
        let err = parse(&text)
            .expect_err("超过信号量上限应被拒绝")
            .to_string();
        assert!(err.contains("max_inflight"), "{err}");

        // 恰好等于上限是合法的
        let text = format!("[upstream]\nmax_inflight = {limit}\n");
        assert_eq!(parse(&text).unwrap().upstream.max_inflight, limit);
    }

    #[test]
    fn default_timeout_covers_the_splitter_hard_cap() {
        // 燕返 对整条请求的硬上限是 query_timeout_sec * 3（默认 30s），
        // 网关预算低于它就会在分流器给出结论之前合成 504
        let s = parse("").unwrap();
        assert!(
            s.upstream.timeout > Duration::from_secs(30),
            "默认预算 {:?} 不足以覆盖燕返 的 30s 硬上限",
            s.upstream.timeout
        );
    }

    #[test]
    fn cidr_whitelist_need_not_cover_the_listen_address() {
        // 运行时检查的是 TCP 对端，不是监听地址：反代完全可能从别的地址连入
        // （例如 listen 127.0.0.2、反代从 127.0.0.1 连），这种配置必须放行
        let s = parse(
            "[server]\nlisten = \"127.0.0.2:8053\"\n[auth]\nallowed_cidrs = [\"127.0.0.1/32\"]\n",
        )
        .expect("应通过");
        assert!(s.auth.ip_filter_enabled());
        assert!(
            !s.auth.allows(s.listen.ip()),
            "监听地址不在白名单里，只在启动时告警"
        );
        assert!(s.auth.allows("127.0.0.1".parse().unwrap()));

        // 未启用过滤时一律放行
        let open = parse("").unwrap();
        assert!(open.auth.allows("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn loopback_listen_addresses_are_accepted() {
        for listen in ["127.0.0.1:8053", "127.0.0.2:8053", "[::1]:8053"] {
            let text = format!("[server]\nlisten = {listen:?}\n");
            assert_eq!(
                parse(&text).expect(listen).listen,
                listen.parse::<SocketAddr>().unwrap()
            );
        }
    }

    #[test]
    fn route_pattern_paths_are_rejected() {
        // 这些写法要么让 axum 注册路由时 panic，要么让鉴权中间件的字面比较失效
        for path in [
            "/dns/{name}",
            "/dns/{*rest}",
            "/dns/:name",
            "/dns/*rest",
            "/dns-query-9f8a7b6c/{x}",
            "/dns%2Fquery",
        ] {
            let text = format!("[server]\npath = {path:?}\n");
            let err = parse(&text).expect_err(path).to_string();
            assert!(err.contains("只能由字母"), "{path} -> {err}");
        }
        // secret_path 走同一套校验
        let text = "[server]\npath = \"/dns-query\"\nsecret_path = \"/dns/{x}\"\n";
        let err = parse(text)
            .expect_err("secret_path 也必须是字面量")
            .to_string();
        assert!(err.contains("只能由字母"), "{err}");
    }

    #[test]
    fn root_path_is_allowed() {
        assert_eq!(parse("[server]\npath = \"/\"\n").unwrap().path, "/");
    }

    #[test]
    fn all_slash_paths_are_rejected() {
        // 去掉尾斜杠后是空串，能通过字符校验但 axum 注册路由时会 panic
        for path in ["//", "///"] {
            let text = format!("[server]\npath = {path:?}\n");
            let err = parse(&text).expect_err(path).to_string();
            assert!(err.contains("不能只有斜杠"), "{path} -> {err}");
        }
        assert_eq!(parse("[server]\npath = \"/a//\"\n").unwrap().path, "/a");
    }
}
