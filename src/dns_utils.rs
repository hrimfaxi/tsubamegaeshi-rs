use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::svcb::{IpHint, SVCB, SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A as ARecord, AAAA as AAAARecord, HTTPS as HttpsRr};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::{Ipv4Addr, Ipv6Addr};
use tracing::debug;

use crate::pollution::extract_answer_ips;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_HTTPS: u16 = 65;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressQueryKind {
    A,
    Aaaa,
    Https,
}

impl AddressQueryKind {
    pub fn cache_qtype(self) -> u16 {
        match self {
            AddressQueryKind::A => DNS_TYPE_A,
            AddressQueryKind::Aaaa => DNS_TYPE_AAAA,
            AddressQueryKind::Https => DNS_TYPE_HTTPS,
        }
    }

    pub const fn suffix(self) -> &'static str {
        match self {
            AddressQueryKind::A => "",
            AddressQueryKind::Aaaa => "-AAAA",
            AddressQueryKind::Https => "-HTTPS",
        }
    }

    /// 按地址查询类型生成零分配的日志 tag：`Display` 时拼接 `前缀` + 后缀，不堆分配 `String`。
    /// 例：`kind.tag("CACHE-HIT")` 格式化后为 `"CACHE-HIT"` / `"CACHE-HIT-AAAA"` / `"CACHE-HIT-HTTPS"`。
    pub const fn tag(self, prefix: &'static str) -> QueryTag {
        QueryTag { prefix, kind: self }
    }
}

/// 日志 tag 的零分配视图：`Display` 时写出 `"{prefix}{kind.suffix()}"`（两者都是 `&'static str`）。
#[derive(Clone, Copy)]
pub struct QueryTag {
    prefix: &'static str,
    kind: AddressQueryKind,
}

impl std::fmt::Display for QueryTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.prefix)?;
        f.write_str(self.kind.suffix())
    }
}

pub fn build_basic_response_message(query: &Message, code: ResponseCode) -> Message {
    let mut resp = Message::new();

    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_response_code(code);
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);

    for q in query.queries() {
        resp.add_query(q.clone());
    }

    for a in query.additionals() {
        resp.add_additional(a.clone());
    }

    resp
}

pub fn build_basic_response(query: &Message, code: ResponseCode) -> Vec<u8> {
    build_basic_response_message(query, code)
        .to_vec()
        .unwrap_or_default()
}

pub fn build_servfail_response(query: &Message) -> Vec<u8> {
    build_basic_response(query, ResponseCode::ServFail)
}

pub fn build_nodata_response(query: &Message) -> Vec<u8> {
    build_basic_response(query, ResponseCode::NoError)
}

pub fn build_a_response(query: &Message, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    build_a_multi_response(query, &[ip], ttl)
}

pub fn build_a_multi_response(query: &Message, ips: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let mut resp = build_basic_response_message(query, ResponseCode::NoError);

    let Some(q) = query.queries().first() else {
        return build_servfail_response(query);
    };

    for ip in ips {
        let mut answer = Record::new();
        answer.set_name(q.name().clone());
        answer.set_record_type(RecordType::A);
        answer.set_ttl(ttl);
        answer.set_data(Some(RData::A(ARecord(*ip))));
        resp.add_answer(answer);
    }

    resp.to_vec().unwrap_or_default()
}

pub fn build_aaaa_response(query: &Message, ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    build_aaaa_multi_response(query, &[ip], ttl)
}

pub fn build_aaaa_multi_response(query: &Message, ips: &[Ipv6Addr], ttl: u32) -> Vec<u8> {
    let mut resp = build_basic_response_message(query, ResponseCode::NoError);

    let Some(q) = query.queries().first() else {
        return build_servfail_response(query);
    };

    for ip in ips {
        let mut answer = Record::new();
        answer.set_name(q.name().clone());
        answer.set_record_type(RecordType::AAAA);
        answer.set_ttl(ttl);
        answer.set_data(Some(RData::AAAA(AAAARecord(*ip))));
        resp.add_answer(answer);
    }

    resp.to_vec().unwrap_or_default()
}

pub fn build_https_response(
    query: &Message,
    ipv4_hints: Vec<Ipv4Addr>,
    ipv6_hints: Vec<Ipv6Addr>,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = build_basic_response_message(query, ResponseCode::NoError);

    let Some(q) = query.queries().first() else {
        return build_servfail_response(query);
    };

    // 构造 SvcParams
    let mut svc_params = Vec::new();

    if !ipv4_hints.is_empty() {
        let addrs: Vec<ARecord> = ipv4_hints.into_iter().map(ARecord).collect();
        svc_params.push((
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(addrs)),
        ));
    }

    if !ipv6_hints.is_empty() {
        let addrs: Vec<AAAARecord> = ipv6_hints.into_iter().map(AAAARecord).collect();
        svc_params.push((
            SvcParamKey::Ipv6Hint,
            SvcParamValue::Ipv6Hint(IpHint(addrs)),
        ));
    }

    let target_name = Name::from_ascii(".").unwrap(); // 当前域名
    let svcb = SVCB::new(1, target_name, svc_params);

    // 必须用 RData::HTTPS 而不是「record_type=HTTPS + RData::SVCB」：
    // hickory 的 Record::set_data 有 debug_assert 要求两者类型一致，
    // 否则 debug 构建直接 panic（release 因为断言关闭才侥幸能跑）
    let answer = Record::from_rdata(q.name().clone(), ttl, RData::HTTPS(HttpsRr(svcb)));

    resp.add_answer(answer);
    resp.to_vec().unwrap_or_default()
}

pub fn response_cache_ttl(msg: &Message) -> Option<u64> {
    let min_ttl = msg.answers().iter().map(|rr| rr.ttl()).min()?;

    // TTL 为 0 表示不应缓存
    if min_ttl == 0 {
        None
    } else {
        Some(min_ttl as u64)
    }
}

/// 否定缓存（NXDOMAIN / NODATA）的最长寿命：即使 SOA 允许更长也只缓存 60 秒
const NEGATIVE_CACHE_TTL_CAP_SECS: u64 = 60;

fn has_answer_for_query(msg: &Message) -> bool {
    match msg.query() {
        Some(query) => msg
            .answers()
            .iter()
            .any(|rr| rr.record_type() == query.query_type()),
        None => !msg.answers().is_empty(),
    }
}

/// 否定应答寿命按 RFC 2308 §5 取 SOA 的 min(记录 TTL, MINIMUM)，再封顶 60 秒；
/// 没有 SOA 或算出来为 0 则不缓存
fn negative_cache_ttl(msg: &Message) -> Option<u64> {
    let (soa_ttl, minimum) = msg.name_servers().iter().find_map(|rr| match rr.data() {
        Some(RData::SOA(soa)) => Some((rr.ttl(), soa.minimum())),
        _ => None,
    })?;
    let ttl = u64::from(soa_ttl)
        .min(u64::from(minimum))
        .min(NEGATIVE_CACHE_TTL_CAP_SECS);
    (ttl > 0).then_some(ttl)
}

/// 应答可写入缓存的寿命：
/// - NoError 且有对应查询类型的 Answer：正向缓存（Answer 最小 TTL）
/// - NoError 但没有对应类型的 Answer（NODATA）：否定缓存
/// - NXDOMAIN：否定缓存
/// - 其他 RCODE（SERVFAIL / REFUSED 等）：不缓存
pub fn cache_effective_ttl(msg: &Message) -> Option<u64> {
    match msg.response_code() {
        ResponseCode::NoError => {
            if has_answer_for_query(msg) {
                response_cache_ttl(msg)
            } else {
                negative_cache_ttl(msg)
            }
        }
        ResponseCode::NXDomain => negative_cache_ttl(msg),
        _ => None,
    }
}

pub fn rewrite_dns_id(data: &mut [u8], id: u16) {
    if data.len() >= 2 {
        data[0] = (id >> 8) as u8;
        data[1] = id as u8;
    }
}

pub fn debug_print_first_ip(
    resp: &[u8],
    tag: impl std::fmt::Display,
    domain: &str,
    upstreams: &[std::net::SocketAddr],
) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    // 统一从原始字节提取所有 IP（A/AAAA/HTTPS hints），取第一个打印
    let ip_list = extract_answer_ips(resp).unwrap_or_default();

    let upstreams = format_upstreams(upstreams);

    if let Some(ip) = ip_list.first() {
        debug!("[{}] {} -> {} = {}", &tag, domain, upstreams, ip);
        return;
    }

    debug!(
        "[{}] {} -> {} (no A/AAAA/HTTPS answer)",
        &tag, domain, upstreams
    );
}

/// 上游列表的日志表示，多个时用逗号分隔
pub fn format_upstreams(upstreams: &[std::net::SocketAddr]) -> String {
    upstreams
        .iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn sample_query() -> Message {
        let mut msg = Message::new();
        msg.set_id(1234);
        msg.set_recursion_desired(true);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name, RecordType::A));
        msg
    }

    // ========== build_a_response ==========

    #[test]
    fn test_build_a_response() {
        let query = sample_query();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let bytes = build_a_response(&query, ip, 60);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);

        let ans = &resp.answers()[0];
        assert_eq!(ans.record_type(), RecordType::A);
        assert_eq!(ans.ttl(), 60);
        assert_eq!(
            ans.data().unwrap().ip_addr(),
            Some(std::net::IpAddr::V4(ip))
        );
    }

    // ========== build_a_multi_response ==========

    #[test]
    fn test_build_a_multi_response() {
        let query = sample_query();
        let ips = vec![
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            Ipv4Addr::new(9, 10, 11, 12),
        ];
        let bytes = build_a_multi_response(&query, &ips, 60);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 3);

        for (i, ans) in resp.answers().iter().enumerate() {
            assert_eq!(ans.record_type(), RecordType::A);
            assert_eq!(ans.ttl(), 60);
            assert_eq!(
                ans.data().unwrap().ip_addr(),
                Some(std::net::IpAddr::V4(ips[i]))
            );
        }
    }

    #[test]
    fn test_build_a_multi_response_empty() {
        let query = sample_query();
        let bytes = build_a_multi_response(&query, &[], 60);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert!(resp.answers().is_empty());
    }

    // ========== build_aaaa_response ==========

    #[test]
    fn test_build_aaaa_response() {
        let query = sample_query();
        let ip = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        let bytes = build_aaaa_response(&query, ip, 300);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);

        let ans = &resp.answers()[0];
        assert_eq!(ans.record_type(), RecordType::AAAA);
        assert_eq!(ans.ttl(), 300);
    }

    // ========== build_aaaa_multi_response ==========

    #[test]
    fn test_build_aaaa_multi_response() {
        let query = sample_query();
        let ips = vec![
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        ];
        let bytes = build_aaaa_multi_response(&query, &ips, 120);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 2);

        for ans in resp.answers() {
            assert_eq!(ans.record_type(), RecordType::AAAA);
            assert_eq!(ans.ttl(), 120);
        }
    }

    // ========== build_nodata_response ==========

    #[test]
    fn test_build_nodata_response() {
        let query = sample_query();
        let bytes = build_nodata_response(&query);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert!(resp.answers().is_empty());
    }

    // ========== build_servfail_response ==========

    #[test]
    fn test_build_servfail_response() {
        let query = sample_query();
        let bytes = build_servfail_response(&query);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::ServFail);
    }

    // ========== build_https_response ==========

    fn https_query() -> Message {
        let mut msg = Message::new();
        msg.set_id(1234);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_ascii("example.com").unwrap(),
            RecordType::HTTPS,
        ));
        msg
    }

    #[test]
    fn test_build_https_response_ipv4_hint() {
        let query = https_query();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let bytes = build_https_response(&query, vec![ip], vec![], 60);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(resp.answers()[0].record_type(), RecordType::HTTPS);
        assert_eq!(resp.answers()[0].ttl(), 60);
        // wire format 必须能被自己的解析器读回
        assert_eq!(
            extract_answer_ips(&bytes).unwrap(),
            vec![IpAddr::V4(ip)],
            "ipv4hint 必须出现在 wire format 里"
        );
    }

    #[test]
    fn test_build_https_response_both_hints() {
        let query = https_query();
        let v4 = Ipv4Addr::new(1, 2, 3, 4);
        let v6 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
        let bytes = build_https_response(&query, vec![v4], vec![v6], 300);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.answers()[0].record_type(), RecordType::HTTPS);
        assert_eq!(resp.answers()[0].ttl(), 300);
        assert_eq!(
            extract_answer_ips(&bytes).unwrap(),
            vec![IpAddr::V4(v4), IpAddr::V6(v6)]
        );
    }

    #[test]
    fn test_build_https_response_no_hints() {
        let query = https_query();
        let bytes = build_https_response(&query, vec![], vec![], 60);

        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        assert!(extract_answer_ips(&bytes).unwrap().is_empty());
    }

    // ========== response_cache_ttl ==========

    #[test]
    fn test_response_cache_ttl_single() {
        let mut msg = Message::new();
        msg.set_response_code(ResponseCode::NoError);
        let name = Name::from_ascii("example.com").unwrap();

        let mut answer = Record::new();
        answer.set_name(name);
        answer.set_record_type(RecordType::A);
        answer.set_ttl(60);
        answer.set_data(Some(RData::A(ARecord(Ipv4Addr::new(1, 2, 3, 4)))));
        msg.add_answer(answer);

        assert_eq!(response_cache_ttl(&msg), Some(60));
    }

    #[test]
    fn test_response_cache_ttl_multiple_min() {
        let mut msg = Message::new();
        msg.set_response_code(ResponseCode::NoError);
        let name = Name::from_ascii("example.com").unwrap();

        for ttl in [120u32, 60, 300] {
            let mut answer = Record::new();
            answer.set_name(name.clone());
            answer.set_record_type(RecordType::A);
            answer.set_ttl(ttl);
            answer.set_data(Some(RData::A(ARecord(Ipv4Addr::new(1, 2, 3, 4)))));
            msg.add_answer(answer);
        }

        assert_eq!(response_cache_ttl(&msg), Some(60));
    }

    #[test]
    fn test_response_cache_ttl_zero() {
        let mut msg = Message::new();
        msg.set_response_code(ResponseCode::NoError);
        let name = Name::from_ascii("example.com").unwrap();

        let mut answer = Record::new();
        answer.set_name(name);
        answer.set_record_type(RecordType::A);
        answer.set_ttl(0);
        answer.set_data(Some(RData::A(ARecord(Ipv4Addr::new(1, 2, 3, 4)))));
        msg.add_answer(answer);

        assert_eq!(response_cache_ttl(&msg), None);
    }

    #[test]
    fn test_response_cache_ttl_no_answers() {
        let msg = Message::new();
        assert_eq!(response_cache_ttl(&msg), None);
    }

    // ========== cache_effective_ttl（否定缓存） ==========

    fn negative_response(
        rcode: ResponseCode,
        soa: Option<(u32, u32)>,
        with_cname_answer: bool,
    ) -> Message {
        use hickory_proto::rr::rdata::SOA;

        let mut msg = Message::new();
        msg.set_response_code(rcode);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name.clone(), RecordType::A));
        if with_cname_answer {
            msg.add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::CNAME(hickory_proto::rr::rdata::CNAME(
                    Name::from_ascii("alias.example.com").unwrap(),
                )),
            ));
        }
        if let Some((ttl, minimum)) = soa {
            msg.add_name_server(Record::from_rdata(
                name,
                ttl,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.example.com").unwrap(),
                    Name::from_ascii("admin.example.com").unwrap(),
                    1,
                    7200,
                    3600,
                    86400,
                    minimum,
                )),
            ));
        }
        msg
    }

    #[test]
    fn test_negative_ttl_uses_soa_minimum() {
        let msg = negative_response(ResponseCode::NXDomain, Some((300, 30)), false);
        assert_eq!(cache_effective_ttl(&msg), Some(30));
    }

    #[test]
    fn test_negative_ttl_uses_smaller_soa_record_ttl() {
        let msg = negative_response(ResponseCode::NXDomain, Some((20, 300)), false);
        assert_eq!(cache_effective_ttl(&msg), Some(20));
    }

    #[test]
    fn test_negative_ttl_capped_at_60s() {
        let msg = negative_response(ResponseCode::NXDomain, Some((3600, 600)), false);
        assert_eq!(cache_effective_ttl(&msg), Some(60));
    }

    #[test]
    fn test_nodata_is_negative_cached() {
        let msg = negative_response(ResponseCode::NoError, Some((300, 45)), false);
        assert_eq!(cache_effective_ttl(&msg), Some(45));
    }

    #[test]
    fn test_nodata_with_cname_answer_is_negative_cached() {
        // Answer 里只有 CNAME、没有所问类型的 A：仍是 NODATA，按 SOA 封顶
        let msg = negative_response(ResponseCode::NoError, Some((300, 45)), true);
        assert_eq!(cache_effective_ttl(&msg), Some(45));
    }

    #[test]
    fn test_negative_without_soa_not_cached() {
        let msg = negative_response(ResponseCode::NXDomain, None, false);
        assert_eq!(cache_effective_ttl(&msg), None);
    }

    #[test]
    fn test_negative_with_zero_soa_not_cached() {
        let msg = negative_response(ResponseCode::NXDomain, Some((300, 0)), false);
        assert_eq!(cache_effective_ttl(&msg), None);
    }

    #[test]
    fn test_servfail_not_cached() {
        let msg = negative_response(ResponseCode::ServFail, Some((300, 30)), false);
        assert_eq!(cache_effective_ttl(&msg), None);
    }

    // ========== rewrite_dns_id ==========

    #[test]
    fn test_rewrite_dns_id_normal() {
        let mut buf = vec![0xAB, 0xCD, 0xEF];
        rewrite_dns_id(&mut buf, 0x1234);
        assert_eq!(buf[0], 0x12);
        assert_eq!(buf[1], 0x34);
        assert_eq!(buf[2], 0xEF);
    }

    #[test]
    fn test_rewrite_dns_id_short_buffer() {
        let mut buf = vec![0xAB];
        rewrite_dns_id(&mut buf, 0x1234);
        assert_eq!(buf, vec![0xAB]);
    }

    #[test]
    fn test_rewrite_dns_id_empty() {
        let mut buf: Vec<u8> = vec![];
        rewrite_dns_id(&mut buf, 0x1234);
        assert!(buf.is_empty());
    }

    // ========== AddressQueryKind::tag ==========

    #[test]
    fn test_address_query_kind_tag_matches_legacy_strings() {
        let cases = [
            (
                "CACHE-HIT",
                "CACHE-HIT",
                "CACHE-HIT-AAAA",
                "CACHE-HIT-HTTPS",
            ),
            (
                "CACHE-SKIP",
                "CACHE-SKIP",
                "CACHE-SKIP-AAAA",
                "CACHE-SKIP-HTTPS",
            ),
            ("SPECIAL", "SPECIAL", "SPECIAL-AAAA", "SPECIAL-HTTPS"),
            (
                "FORCE-DOMESTIC",
                "FORCE-DOMESTIC",
                "FORCE-DOMESTIC-AAAA",
                "FORCE-DOMESTIC-HTTPS",
            ),
            (
                "FORCE-FOREIGN",
                "FORCE-FOREIGN",
                "FORCE-FOREIGN-AAAA",
                "FORCE-FOREIGN-HTTPS",
            ),
            ("GFWLIST", "GFWLIST", "GFWLIST-AAAA", "GFWLIST-HTTPS"),
            ("DOMESTIC", "DOMESTIC", "DOMESTIC-AAAA", "DOMESTIC-HTTPS"),
            ("FOREIGN", "FOREIGN", "FOREIGN-AAAA", "FOREIGN-HTTPS"),
        ];
        for (prefix, a, aaaa, https) in cases {
            assert_eq!(AddressQueryKind::A.tag(prefix).to_string(), a);
            assert_eq!(AddressQueryKind::Aaaa.tag(prefix).to_string(), aaaa);
            assert_eq!(AddressQueryKind::Https.tag(prefix).to_string(), https);
        }
        assert_eq!(AddressQueryKind::A.cache_qtype(), DNS_TYPE_A);
        assert_eq!(AddressQueryKind::Aaaa.cache_qtype(), DNS_TYPE_AAAA);
        assert_eq!(AddressQueryKind::Https.cache_qtype(), DNS_TYPE_HTTPS);
    }
}
