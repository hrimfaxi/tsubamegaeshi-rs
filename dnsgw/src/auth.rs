use crate::config::AuthSettings;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq)]
pub enum Denial {
    /// 来源 IP 不在白名单内
    IpNotAllowed,
    /// 缺少或错误的 Basic 凭据
    Unauthorized,
}

/// 来源 IP 过滤 + Basic 鉴权。
///
/// IP 白名单对所有请求生效；`require_basic` 为 false 时跳过凭据校验，
/// 用于高熵秘密路径与不存在的路径（未知路径应回 404 而不是 401）。
pub fn authorize(
    settings: &AuthSettings,
    client: IpAddr,
    headers: &HeaderMap,
    require_basic: bool,
) -> Result<(), Denial> {
    if !settings.allows(client) {
        return Err(Denial::IpNotAllowed);
    }

    if !require_basic || !settings.requires_basic() {
        return Ok(());
    }

    match basic_credentials(headers) {
        Some((user, password))
            if ct_eq(user.as_bytes(), settings.username.as_bytes())
                && ct_eq(password.as_bytes(), settings.password.as_bytes()) =>
        {
            Ok(())
        }
        _ => Err(Denial::Unauthorized),
    }
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(token.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, password) = text.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

/// 长度不等的比较直接失败；等长时逐字节异或，避免提前返回泄露前缀。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthMode;
    use axum::http::HeaderValue;
    use ipnet::IpNet;

    fn settings(mode: AuthMode) -> AuthSettings {
        AuthSettings {
            mode,
            username: "admin".to_string(),
            password: "s3cret".to_string(),
            allowed_cidrs: Vec::new(),
            www_authenticate: false,
        }
    }

    fn headers_with(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(token).unwrap());
        headers
    }

    fn basic(user: &str, password: &str) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{user}:{password}").as_bytes())
        )
    }

    const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[test]
    fn none_mode_allows_everything() {
        let s = settings(AuthMode::None);
        assert_eq!(authorize(&s, LOOPBACK, &HeaderMap::new(), true), Ok(()));
    }

    #[test]
    fn basic_mode_accepts_correct_credentials() {
        let s = settings(AuthMode::Basic);
        let headers = headers_with(&basic("admin", "s3cret"));
        assert_eq!(authorize(&s, LOOPBACK, &headers, true), Ok(()));
    }

    #[test]
    fn basic_mode_rejects_bad_input() {
        let s = settings(AuthMode::Basic);
        for token in [
            basic("admin", "wrong"),
            basic("root", "s3cret"),
            basic("admin", "s3cret "),
            "Basic !!!not-base64!!!".to_string(),
            "Bearer abcdef".to_string(),
            "Basic".to_string(),
            // 缺冒号
            format!("Basic {}", STANDARD.encode(b"admins3cret")),
        ] {
            let headers = headers_with(&token);
            assert_eq!(
                authorize(&s, LOOPBACK, &headers, true),
                Err(Denial::Unauthorized),
                "{token}"
            );
        }
        assert_eq!(
            authorize(&s, LOOPBACK, &HeaderMap::new(), true),
            Err(Denial::Unauthorized),
            "缺少 Authorization 头"
        );
    }

    #[test]
    fn scheme_is_case_insensitive() {
        let s = settings(AuthMode::Basic);
        let headers = headers_with(&basic("admin", "s3cret").replacen("Basic", "bAsIc", 1));
        assert_eq!(authorize(&s, LOOPBACK, &headers, true), Ok(()));
    }

    #[test]
    fn paths_without_basic_requirement_are_let_through() {
        let s = settings(AuthMode::Basic);
        assert_eq!(authorize(&s, LOOPBACK, &HeaderMap::new(), false), Ok(()));
    }

    #[test]
    fn ip_whitelist_blocks_outsiders() {
        let mut s = settings(AuthMode::IpWhitelist);
        s.allowed_cidrs = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];
        assert_eq!(
            authorize(&s, LOOPBACK, &HeaderMap::new(), false),
            Err(Denial::IpNotAllowed)
        );
        assert_eq!(
            authorize(&s, "10.1.2.3".parse().unwrap(), &HeaderMap::new(), true),
            Ok(())
        );
        // 秘密路径不能绕过 IP 白名单
        assert_eq!(
            authorize(&s, LOOPBACK, &HeaderMap::new(), false),
            Err(Denial::IpNotAllowed)
        );
    }

    #[test]
    fn cidr_filter_stacks_on_top_of_basic() {
        let mut s = settings(AuthMode::Basic);
        s.allowed_cidrs = vec!["192.168.0.0/16".parse::<IpNet>().unwrap()];
        let good = headers_with(&basic("admin", "s3cret"));
        assert_eq!(
            authorize(&s, LOOPBACK, &good, true),
            Err(Denial::IpNotAllowed),
            "凭据正确但 IP 不在白名单"
        );
        let inside: IpAddr = "192.168.1.9".parse().unwrap();
        assert_eq!(authorize(&s, inside, &good, true), Ok(()));
        assert_eq!(
            authorize(&s, inside, &HeaderMap::new(), true),
            Err(Denial::Unauthorized)
        );
    }

    #[test]
    fn ct_eq_compares_lengths_and_bytes() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }
}
