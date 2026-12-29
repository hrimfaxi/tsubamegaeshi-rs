use anyhow::bail;
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// TOML 中接受单个字符串或字符串数组，统一归一化为 Vec。
///
/// **含 `.` 的域名 key 需加引号**，否则 TOML 会解析为嵌套表。
///
/// ```toml
/// [hosts.ipv4]
/// "example.com"       = "1.2.3.4"
/// "multi.example.com" = ["1.2.3.4", "5.6.7.8"]
/// localhost           = "127.0.0.1"  # 无点号可不加引号
/// ```
///
/// 上游 DNS 同样支持单点或列表写法（列表表示并发竞速，先应答者胜出）：
///
/// ```toml
/// domestic_upstream = "223.5.5.5"
/// foreign_upstream  = ["8.8.8.8", "1.1.1.1"]
/// ```
#[derive(Clone, Debug, Serialize)]
pub struct OneOrMany(pub Vec<String>);

impl<'de> Deserialize<'de> for OneOrMany {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrManyVisitor;

        impl<'de> Visitor<'de> for OneOrManyVisitor {
            type Value = OneOrMany;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string or an array of strings")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OneOrMany(vec![v.to_owned()]))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                let vec: Vec<String> =
                    Deserialize::deserialize(de::value::SeqAccessDeserializer::new(seq))?;
                Ok(OneOrMany(vec))
            }
        }

        deserializer.deserialize_any(OneOrManyVisitor)
    }
}

#[derive(Deserialize, Serialize)]
pub struct HostsTables {
    #[serde(default)]
    pub ipv4: Option<HashMap<String, OneOrMany>>,

    #[serde(default)]
    pub ipv6: Option<HashMap<String, OneOrMany>>,
}

#[derive(Deserialize, Serialize)]
pub struct Config {
    pub listen: String,
    #[serde(default)]
    pub special_suffixes: Option<Vec<String>>,
    #[serde(default)]
    pub special_upstream: Option<OneOrMany>,
    pub domestic_upstream: OneOrMany,
    pub foreign_upstream: OneOrMany,
    pub mmdb_path: String,
    pub cache_size: usize,
    #[serde(default = "default_query_timeout_sec")]
    pub query_timeout_sec: u64,
    pub enable_ipv6_aaaa: bool,
    pub log_level: Option<String>,

    // GFWList
    pub gfwlist_path: Option<String>,
    pub gfbloom_fp_rate: Option<f64>,

    #[serde(default)]
    pub force_foreign_domains: Option<Vec<String>>,

    #[serde(default)]
    pub force_domestic_domains: Option<Vec<String>>,

    #[serde(default)]
    pub hosts: Option<HostsTables>,

    #[serde(default)]
    pub marksite: Option<HashMap<String, Vec<String>>>,

    // AdBlock
    pub adblock_path: Option<String>,
    /// 兼容保留：AdblockChecker 已改为纯精确集合匹配，该值不再使用；
    /// 保留解析与范围校验是为了让 OpenWrt init/UCI 生成的旧 TOML 继续无告警加载
    pub adblock_fp_rate: Option<f64>,

    #[serde(default = "default_domestic_countries")]
    pub domestic_countries: Vec<String>,

    /// 污染 IPv4 地址列表文件路径
    #[serde(default = "default_ipv4_list_path")]
    pub ipv4_list: String,

    /// 污染 IPv6 地址列表文件路径
    #[serde(default = "default_ipv6_list_path")]
    pub ipv6_list: String,

    /// 国外 DNS 查询时最多丢弃多少个污染包后才放弃，默认 5
    /// 0 表示放弃污染检查
    #[serde(default = "default_max_polluted_packets")]
    pub max_polluted_packets: usize,

    /// 是否信任国内上游返回的 NODATA（NOERROR 且无对应记录）为真实结果，
    /// 不再转查国外。默认 false。
    #[serde(default)]
    pub trust_domestic_nodata_reply: bool,

    /// 最大并发请求数, 防止tproxy成环用, 默认 1024
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,

    /// 这些域名对客户端只暴露 IPv4 地址：AAAA 与 HTTPS 查询都直接返回 NODATA，
    /// 客户端按 RFC 9460 回退到 A 记录。
    ///
    /// 用于上游代理无 IPv6 出口、而客户端又通过 ECH 隐藏了 SNI 的场景：域名丢失
    /// 后代理只能按 IP 转发，客户端优先选 IPv6 就会连不上。不给 HTTPS 记录同时
    /// 也拿掉了 `ech`，SNI 回到明文，代理可以重新按域名转发。
    ///
    /// **启用条件：每一个被匹配到的主机名都必须有自己的可用 A 记录。** 名单条目按
    /// 后缀匹配，`example.com` 会连同它所有子域名一起命中，所以要逐个确认子树里
    /// 没有例外。HTTPS 记录不只是地址提示，还能把客户端引到另一个服务端点
    /// （AliasMode）；把这类域名、或本身只有 AAAA 的域名加进来，会让它从"能连"
    /// 变成"完全连不上"。
    ///
    /// 已知局限：
    /// - 只影响实际经过本服务的查询。客户端全程走 DoH 时本程序不参与，什么都不生效。
    /// - NODATA 由本地合成，不带 NSEC/NSEC3 否定证明、也不继承上游的 AD 位，
    ///   自行做 DNSSEC 验证的客户端可能因此拒绝应答。
    /// - 这些域名失去 `ech` 与 HTTP/3 的 `alpn` 提示，首次访问多一次 A 查询。
    ///
    /// 支持后缀匹配，语义与 `force_foreign_domains` 一致。
    #[serde(default)]
    pub ipv4_only_domains: Option<Vec<String>>,
}

fn default_domestic_countries() -> Vec<String> {
    vec!["CN".to_string()]
}

fn default_ipv4_list_path() -> String {
    "/etc/tsubamegaeshi-rs/ipv4.txt".to_string()
}

fn default_ipv6_list_path() -> String {
    "/etc/tsubamegaeshi-rs/ipv6.txt".to_string()
}

fn default_max_polluted_packets() -> usize {
    5
}

fn default_max_in_flight() -> usize {
    1024
}

fn default_query_timeout_sec() -> u64 {
    10
}

impl Config {
    /// TOML 顶层接受的全部键，与结构体字段一一对应
    /// （由 `test_known_keys_cover_all_config_fields` 保证同步）。
    ///
    /// 只用于对拼错的键打 warn，不用于拒绝解析：一个拼写错误不该让
    /// 路由器上的 DNS 起不来，但也不能一声不响地忽略。
    pub const KNOWN_KEYS: &'static [&'static str] = &[
        "listen",
        "special_suffixes",
        "special_upstream",
        "domestic_upstream",
        "foreign_upstream",
        "mmdb_path",
        "cache_size",
        "query_timeout_sec",
        "enable_ipv6_aaaa",
        "log_level",
        "gfwlist_path",
        "gfbloom_fp_rate",
        "force_foreign_domains",
        "force_domestic_domains",
        "hosts",
        "marksite",
        "adblock_path",
        "adblock_fp_rate",
        "domestic_countries",
        "ipv4_list",
        "ipv6_list",
        "max_polluted_packets",
        "trust_domestic_nodata_reply",
        "max_in_flight",
        "ipv4_only_domains",
    ];

    /// 返回 table 中本程序不认识的顶层键（通常是拼写错误）。
    /// 只查顶层：`hosts.ipv4` / `marksite` 下的键是用户自定义的域名与表名。
    pub fn unknown_keys(table: &toml::Table) -> Vec<&str> {
        table
            .keys()
            .map(String::as_str)
            .filter(|key| !Self::KNOWN_KEYS.contains(key))
            .collect()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.max_in_flight == 0 {
            bail!("max_in_flight must be > 0");
        }

        if self.domestic_upstream.0.is_empty() {
            bail!("domestic_upstream cannot be empty");
        }

        if self.foreign_upstream.0.is_empty() {
            bail!("foreign_upstream cannot be empty");
        }

        if let Some(special) = &self.special_upstream
            && special.0.is_empty()
        {
            bail!("special_upstream cannot be empty");
        }

        if self.query_timeout_sec == 0 {
            bail!("query_timeout_sec must be greater than 0");
        }

        if let Some(rate) = self.gfbloom_fp_rate
            && !(rate > 0.0 && rate < 1.0)
        {
            bail!("gfbloom_fp_rate must be greater than 0.0 and less than 1.0");
        }

        if let Some(marksite) = &self.marksite {
            for table in marksite.keys() {
                if table.is_empty() {
                    bail!("marksite table suffix cannot be empty");
                }
                if !table
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    bail!(
                        "invalid marksite table suffix '{}': only ASCII letters, digits, '_' and '-' are allowed",
                        table
                    );
                }
            }
        }

        if let Some(rate) = self.adblock_fp_rate
            && !(rate > 0.0 && rate < 1.0)
        {
            bail!("adblock_fp_rate must be greater than 0.0 and less than 1.0");
        }

        if let Some(hosts) = &self.hosts {
            // 这里一并校验 IP 语法：parse_hosts() 遇到非法 IP 会 panic，-T 必须先把住
            let check_hosts = |table: &HashMap<String, OneOrMany>,
                               label: &str,
                               check_ip: fn(&str) -> bool|
             -> anyhow::Result<()> {
                let mut seen = HashSet::new();
                for (domain, entry) in table {
                    if entry.0.is_empty() {
                        bail!("{label}.{domain}: IP list cannot be empty");
                    }
                    if let Some(bad) = entry.0.iter().find(|ip| !check_ip(ip)) {
                        bail!("{label}.{domain}: invalid IP '{bad}'");
                    }
                    let canonical = crate::domain_utils::canonical_domain(domain);
                    if !seen.insert(canonical.clone()) {
                        bail!("{label}: duplicate domain '{domain}' (canonical: '{canonical}')");
                    }
                }
                Ok(())
            };
            if let Some(ipv4) = &hosts.ipv4 {
                check_hosts(ipv4, "hosts.ipv4", |s| s.parse::<Ipv4Addr>().is_ok())?;
            }
            if let Some(ipv6) = &hosts.ipv6 {
                check_hosts(ipv6, "hosts.ipv6", |s| s.parse::<Ipv6Addr>().is_ok())?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// 构造一个“基础合法”的 Config，各测试在此基础上只改要测的字段
    fn valid_config() -> Config {
        Config {
            listen: "0.0.0.0:53".to_string(),
            special_suffixes: None,
            special_upstream: None,
            domestic_upstream: OneOrMany(vec!["127.0.0.1:53".to_string()]),
            foreign_upstream: OneOrMany(vec!["127.0.0.1:53".to_string()]),
            mmdb_path: "/dev/null".to_string(),
            cache_size: 100,
            query_timeout_sec: 5,
            enable_ipv6_aaaa: true,
            log_level: None,
            gfwlist_path: None,
            gfbloom_fp_rate: None,
            force_foreign_domains: None,
            force_domestic_domains: None,
            hosts: None,
            marksite: None,
            adblock_path: None,
            adblock_fp_rate: None,
            domestic_countries: default_domestic_countries(),
            ipv4_list: default_ipv4_list_path(),
            ipv6_list: default_ipv6_list_path(),
            max_polluted_packets: default_max_polluted_packets(),
            trust_domestic_nodata_reply: false,
            max_in_flight: default_max_in_flight(),
            ipv4_only_domains: None,
        }
    }

    // ========== query_timeout_sec ==========

    #[test]
    fn test_validate_query_timeout_zero() {
        let mut cfg = valid_config();
        cfg.query_timeout_sec = 0;
        assert!(cfg.validate().is_err());
    }

    // ========== gfbloom_fp_rate ==========

    #[test]
    fn test_validate_gfbloom_fp_rate_valid() {
        let mut cfg = valid_config();
        cfg.gfbloom_fp_rate = Some(0.001);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_gfbloom_fp_rate_zero() {
        let mut cfg = valid_config();
        cfg.gfbloom_fp_rate = Some(0.0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_gfbloom_fp_rate_one() {
        let mut cfg = valid_config();
        cfg.gfbloom_fp_rate = Some(1.0);
        assert!(cfg.validate().is_err());
    }

    // ========== adblock_fp_rate ==========

    #[test]
    fn test_validate_adblock_fp_rate_valid() {
        let mut cfg = valid_config();
        cfg.adblock_fp_rate = Some(0.001);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_adblock_fp_rate_zero() {
        let mut cfg = valid_config();
        cfg.adblock_fp_rate = Some(0.0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_adblock_fp_rate_one() {
        let mut cfg = valid_config();
        cfg.adblock_fp_rate = Some(1.0);
        assert!(cfg.validate().is_err());
    }

    // ========== marksite table suffix ==========

    #[test]
    fn test_validate_marksite_empty_key() {
        let mut cfg = valid_config();
        let mut map = HashMap::new();
        map.insert("".to_string(), vec!["example.com".to_string()]);
        cfg.marksite = Some(map);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_marksite_invalid_char_space() {
        let mut cfg = valid_config();
        let mut map = HashMap::new();
        map.insert("bad table".to_string(), vec!["example.com".to_string()]);
        cfg.marksite = Some(map);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_marksite_invalid_char_special() {
        let mut cfg = valid_config();
        let mut map = HashMap::new();
        map.insert("table@123".to_string(), vec!["example.com".to_string()]);
        cfg.marksite = Some(map);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_marksite_valid_chars() {
        let mut cfg = valid_config();
        let mut map = HashMap::new();
        map.insert("table_123-abc".to_string(), vec!["example.com".to_string()]);
        cfg.marksite = Some(map);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_marksite_valid_alphanumeric() {
        let mut cfg = valid_config();
        let mut map = HashMap::new();
        map.insert("abc123".to_string(), vec!["example.com".to_string()]);
        cfg.marksite = Some(map);
        assert!(cfg.validate().is_ok());
    }

    // ========== hosts ==========

    #[test]
    fn test_validate_hosts_empty_ipv4_list() {
        let mut cfg = valid_config();
        let mut ipv4 = HashMap::new();
        ipv4.insert("empty.example.com".to_string(), OneOrMany(vec![]));
        cfg.hosts = Some(HostsTables {
            ipv4: Some(ipv4),
            ipv6: None,
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_hosts_empty_ipv6_list() {
        let mut cfg = valid_config();
        let mut ipv6 = HashMap::new();
        ipv6.insert("empty.example.com".to_string(), OneOrMany(vec![]));
        cfg.hosts = Some(HostsTables {
            ipv4: None,
            ipv6: Some(ipv6),
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_hosts_non_empty_list_ok() {
        let mut cfg = valid_config();
        let mut ipv4 = HashMap::new();
        ipv4.insert(
            "ok.example.com".to_string(),
            OneOrMany(vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]),
        );
        cfg.hosts = Some(HostsTables {
            ipv4: Some(ipv4),
            ipv6: None,
        });
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_hosts_canonical_collision() {
        let mut cfg = valid_config();
        let mut ipv4 = HashMap::new();
        ipv4.insert(
            "Example.COM".to_string(),
            OneOrMany(vec!["1.1.1.1".to_string()]),
        );
        ipv4.insert(
            "example.com.".to_string(),
            OneOrMany(vec!["2.2.2.2".to_string()]),
        );
        cfg.hosts = Some(HostsTables {
            ipv4: Some(ipv4),
            ipv6: None,
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_hosts_rejects_invalid_ip() {
        let mut cfg = valid_config();
        let mut ipv4 = HashMap::new();
        ipv4.insert(
            "bad.example.com".to_string(),
            OneOrMany(vec!["1.2.3.256".to_string()]),
        );
        cfg.hosts = Some(HostsTables {
            ipv4: Some(ipv4),
            ipv6: None,
        });
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("invalid IP '1.2.3.256'"), "{err}");
    }

    #[test]
    fn test_validate_hosts_rejects_v4_in_ipv6_table() {
        let mut cfg = valid_config();
        let mut ipv6 = HashMap::new();
        ipv6.insert(
            "bad.example.com".to_string(),
            OneOrMany(vec!["1.2.3.4".to_string()]),
        );
        cfg.hosts = Some(HostsTables {
            ipv4: None,
            ipv6: Some(ipv6),
        });
        assert!(cfg.validate().is_err());
    }

    // ========== TOML 反序列化 ==========

    #[test]
    fn test_toml_upstream_single_string_compat() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "223.5.5.5"
            foreign_upstream = "8.8.8.8:5353"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.domestic_upstream.0, vec!["223.5.5.5".to_string()]);
        assert_eq!(cfg.foreign_upstream.0, vec!["8.8.8.8:5353".to_string()]);
        assert!(cfg.special_upstream.is_none());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_toml_upstream_array() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "223.5.5.5"
            foreign_upstream = ["8.8.8.8", "1.1.1.1"]
            special_upstream = ["127.0.0.1:5354", "127.0.0.1:5355"]
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            cfg.foreign_upstream.0,
            vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
        );
        assert_eq!(
            cfg.special_upstream.as_ref().unwrap().0,
            vec!["127.0.0.1:5354".to_string(), "127.0.0.1:5355".to_string()]
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_upstream_empty_list_rejected() {
        let mut cfg = valid_config();
        cfg.foreign_upstream = OneOrMany(vec![]);
        assert!(cfg.validate().is_err());

        let mut cfg = valid_config();
        cfg.domestic_upstream = OneOrMany(vec![]);
        assert!(cfg.validate().is_err());

        let mut cfg = valid_config();
        cfg.special_upstream = Some(OneOrMany(vec![]));
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_toml_hosts_single_string() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "127.0.0.1:53"
            foreign_upstream = "127.0.0.1:53"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]

            [hosts.ipv4]
            "example.com" = "1.2.3.4"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let hosts = cfg.hosts.unwrap();
        let ipv4 = hosts.ipv4.unwrap();
        assert_eq!(
            ipv4.get("example.com").unwrap().0,
            vec!["1.2.3.4".to_string()]
        );
    }

    #[test]
    fn test_toml_hosts_array() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "127.0.0.1:53"
            foreign_upstream = "127.0.0.1:53"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]

            [hosts.ipv4]
            "multi.example.com" = ["1.2.3.4", "5.6.7.8"]
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let hosts = cfg.hosts.unwrap();
        let ipv4 = hosts.ipv4.unwrap();
        assert_eq!(
            ipv4.get("multi.example.com").unwrap().0,
            vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]
        );
    }

    #[test]
    fn test_toml_hosts_canonical_collision_rejected() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "127.0.0.1:53"
            foreign_upstream = "127.0.0.1:53"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]

            [hosts.ipv4]
            "Example.COM" = "1.1.1.1"
            "example.com." = "2.2.2.2"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.validate().is_err());
    }

    // ========== ipv4_only_domains ==========

    #[test]
    fn test_toml_ipv4_only_domains() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "127.0.0.1:53"
            foreign_upstream = "127.0.0.1:53"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]
            ipv4_only_domains = ["example.com", "Example.COM"]
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.ipv4_only_domains.unwrap(),
            vec!["example.com".to_string(), "Example.COM".to_string()]
        );
    }

    #[test]
    fn test_toml_ipv4_only_domains_absent() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "127.0.0.1:53"
            foreign_upstream = "127.0.0.1:53"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            domestic_countries = ["CN"]
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.ipv4_only_domains.is_none(), "默认应为不抑制");
    }

    // ========== 合法基线 ==========

    #[test]
    fn test_validate_baseline_ok() {
        assert!(valid_config().validate().is_ok());
    }

    // ========== unknown_keys：拼错的键只告警、不拒绝启动 ==========

    /// 所有可选字段都填 Some，使 toml::to_string 输出全部键；
    /// 用于校验 KNOWN_KEYS 与结构体字段没有漂移。
    ///
    /// 必须写成完整的结构体字面量（不能用 `..valid_config()`）：给 Config 加字段时
    /// 这里会编译失败，强制作者把新字段设成 Some 并登记进 KNOWN_KEYS。
    /// 若新字段写成 None，序列化会跳过它，同步测试就看不见了。
    fn all_fields_config() -> Config {
        Config {
            listen: "0.0.0.0:53".to_string(),
            special_suffixes: Some(vec![".lan".to_string()]),
            special_upstream: Some(OneOrMany(vec!["127.0.0.1:5354".to_string()])),
            domestic_upstream: OneOrMany(vec!["127.0.0.1:53".to_string()]),
            foreign_upstream: OneOrMany(vec!["127.0.0.1:53".to_string()]),
            mmdb_path: "/dev/null".to_string(),
            cache_size: 100,
            query_timeout_sec: 5,
            enable_ipv6_aaaa: true,
            log_level: Some("info".to_string()),
            gfwlist_path: Some("/etc/tsubamegaeshi-rs/gfwlist.txt".to_string()),
            gfbloom_fp_rate: Some(0.001),
            force_foreign_domains: Some(vec!["syncthing.net".to_string()]),
            force_domestic_domains: Some(vec!["miui.com".to_string()]),
            hosts: Some(HostsTables {
                ipv4: Some(HashMap::from([(
                    "example.com".to_string(),
                    OneOrMany(vec!["1.2.3.4".to_string()]),
                )])),
                ipv6: Some(HashMap::from([(
                    "example.com".to_string(),
                    OneOrMany(vec!["::1".to_string()]),
                )])),
            }),
            marksite: Some(HashMap::from([(
                "youtube".to_string(),
                vec!["googlevideo.com".to_string()],
            )])),
            adblock_path: Some("/etc/tsubamegaeshi-rs/adblock.txt".to_string()),
            adblock_fp_rate: Some(0.001),
            domestic_countries: default_domestic_countries(),
            ipv4_list: default_ipv4_list_path(),
            ipv6_list: default_ipv6_list_path(),
            max_polluted_packets: default_max_polluted_packets(),
            trust_domestic_nodata_reply: false,
            max_in_flight: default_max_in_flight(),
            ipv4_only_domains: Some(vec!["example.com".to_string()]),
        }
    }

    #[test]
    fn test_unknown_keys_reports_typo() {
        let toml_str = r#"
            listen = "0.0.0.0:53"
            domestic_upstream = "223.5.5.5"
            foreign_upstream = "8.8.8.8"
            mmdb_path = "/dev/null"
            cache_size = 100
            enable_ipv6_aaaa = true
            gfwlist_pathh = "/etc/tsubamegaeshi-rs/gfwlist.txt"
        "#;
        let raw: toml::Table = toml::from_str(toml_str).unwrap();
        assert_eq!(Config::unknown_keys(&raw), vec!["gfwlist_pathh"]);

        // 未知键不阻止解析：服务照常启动，只是该键被忽略
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.gfwlist_path, None);
    }

    #[test]
    fn test_unknown_keys_empty_for_valid_config() {
        let text = toml::to_string(&all_fields_config()).unwrap();
        let raw: toml::Table = toml::from_str(&text).unwrap();
        assert_eq!(Config::unknown_keys(&raw), Vec::<&str>::new());
    }

    #[test]
    fn test_known_keys_cover_all_config_fields() {
        // 给 Config 加字段却忘了加进 KNOWN_KEYS（或反之）时，这里会失败
        let text = toml::to_string(&all_fields_config()).unwrap();
        let raw: toml::Table = toml::from_str(&text).unwrap();
        let mut fields: Vec<&str> = raw.keys().map(String::as_str).collect();
        let mut known: Vec<&str> = Config::KNOWN_KEYS.to_vec();
        fields.sort_unstable();
        known.sort_unstable();
        assert_eq!(fields, known);
    }
}
