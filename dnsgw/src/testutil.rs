//! 测试共用的小工具：临时文件、现场生成的 PKI、DNS 查询报文与测试配置。
//!
//! 证书在测试里现生成，仓库里不放私钥。

/// 构造 A 记录的 DNS 查询报文（指定域名与事务 ID）
pub fn query_packet(name: &str, id: u16) -> Vec<u8> {
    use hickory_proto::op::{Message, MessageType, Query};
    use hickory_proto::rr::{Name, RecordType};

    let mut message = Message::new();
    message
        .set_id(id)
        .set_message_type(MessageType::Query)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    message.to_vec().unwrap()
}

/// `Upstream` 测试配置：默认 `tcp_fallback = true`、`max_inflight = 4`
pub fn upstream_settings(
    addr: std::net::SocketAddr,
    timeout_ms: u64,
) -> crate::config::UpstreamSettings {
    crate::config::UpstreamSettings {
        addr,
        timeout: std::time::Duration::from_millis(timeout_ms),
        tcp_fallback: true,
        max_inflight: 4,
    }
}

/// 网关完整测试配置：`AuthMode::None`、监听 `127.0.0.1:0`（系统分配端口）、DoH 路径 `/dns-query`，
/// 上游超时 / TCP 回退 / 并发上限由各测试套件按需传入
pub fn app_settings(
    upstream: std::net::SocketAddr,
    timeout_ms: u64,
    tcp_fallback: bool,
    max_inflight: usize,
) -> crate::config::Settings {
    crate::config::Settings {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: None,
        dot: None,
        path: "/dns-query".to_string(),
        secret_path: None,
        max_body_bytes: 4096,
        body_read_timeout: std::time::Duration::from_millis(5000),
        upstream: crate::config::UpstreamSettings {
            addr: upstream,
            timeout: std::time::Duration::from_millis(timeout_ms),
            tcp_fallback,
            max_inflight,
        },
        auth: crate::config::AuthSettings {
            mode: crate::config::AuthMode::None,
            username: String::new(),
            password: String::new(),
            allowed_cidrs: Vec::new(),
            www_authenticate: false,
        },
        log_level: "error".to_string(),
    }
}

use std::io::Write;

/// 独占创建临时文件：路径已存在（含符号链接）时报错，而不是把别人截断
pub fn write_temp_file(tag: &str, extension: &str, content: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("dnsgw-{tag}-{}.{extension}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("临时文件已存在，换一个 tag");
    file.write_all(content.as_bytes()).unwrap();
    path
}

/// 现场生成一套测试 PKI：自签 CA + 由它签的叶证书（返回叶证书、私钥、CA 的 DER）
pub fn test_pki(common_name: &str) -> (String, String, rustls::pki_types::CertificateDer<'static>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["doh-test-ca".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![common_name.to_string()]).unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
        .unwrap();

    (
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
        ca_cert.der().clone(),
    )
}

/// 只信任给定 CA 的客户端配置
// rustls 0.23.49 起 `ClientConfig::builder` 标了 deprecated。它用的是进程默认 provider，
// 而上面的 `install_crypto_provider` 已经装好 ring；测试里沿用这个取舍，不额外拆一套 provider。
#[allow(deprecated)]
pub fn client_config(trusted: rustls::pki_types::CertificateDer<'static>) -> rustls::ClientConfig {
    crate::http::install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusted).unwrap();
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        crate::http::ring_crypto_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
}
