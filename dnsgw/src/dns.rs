use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RData;

/// RFC 8484 §4.1 的 `dns` 查询参数：base64url **无填充**。
///
/// `URL_SAFE_NO_PAD` 的字母表不含 `=`，因此带填充的畸形输入会直接解码失败。
pub fn decode_dns_param(raw: &str) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("dns 参数为空".to_string());
    }
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|e| format!("dns 参数不是合法的 base64url: {e}"))
}

/// DNS 报文头部长度，短于此值一律视为畸形。
pub const HEADER_LEN: usize = 12;

pub fn transaction_id(msg: &[u8]) -> Option<u16> {
    let bytes = msg.get(0..2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub fn is_response(msg: &[u8]) -> bool {
    msg.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

pub fn is_truncated(msg: &[u8]) -> bool {
    msg.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// 问题段（qname + qtype + qclass）逐字节比对，大小写不敏感。
///
/// 只用于丢弃来路不明的报文（复用 socket 时上一个请求的迟到响应、上游原样回送等），
/// 因此名字里的压缩指针一律视为不匹配——问题段正常不会压缩。
pub fn question_matches(request: &[u8], response: &[u8]) -> bool {
    match (question_parts(request), question_parts(response)) {
        (Some((name_a, tail_a)), Some((name_b, tail_b))) => {
            tail_a == tail_b
                && name_a.len() == name_b.len()
                && name_a
                    .iter()
                    .zip(name_b)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        }
        _ => false,
    }
}

/// 构造 SERVFAIL 应答：DoT 没有 HTTP 状态码，上游失败时按 DNS 语义回 SERVFAIL。
///
/// 保留请求头（含 RD 与事务 ID）与问题段，清空 Answer / Authority / Additional。
pub fn servfail(request: &[u8]) -> Option<Vec<u8>> {
    let end = question_end(request)?;
    let mut response = request[..end].to_vec();
    response[2] |= 0x80; // QR
    response[3] = (response[3] & 0xF0) | 0x02; // RCODE = SERVFAIL
    response[6..12].fill(0);
    Some(response)
}

/// 返回 Question 段的 (名字原始字节, qtype+qclass)。
///
/// 名字用**原始字节**比较而不是拼成点分字符串：标签里允许出现 `.` 字节，
/// 拼串会让「单标签 `a.b`」和「双标签 `a` + `b`」撞成同一个名字。
/// 同时要求 QDCOUNT 恰好为 1，否则问题段的位置根本不确定。
fn question_parts(msg: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = question_end(msg)?;
    Some((&msg[HEADER_LEN..end - 4], &msg[end - 4..end]))
}

/// Question 段结束的偏移（名字 + qtype + qclass），要求 QDCOUNT 恰好为 1。
fn question_end(msg: &[u8]) -> Option<usize> {
    if msg.len() < HEADER_LEN {
        return None;
    }
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut offset = HEADER_LEN;
    loop {
        let len = *msg.get(offset)? as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 != 0 {
            // 问题段正常不使用压缩指针
            return None;
        }
        offset += 1 + len;
        if offset > msg.len() {
            return None;
        }
    }
    let end = offset.checked_add(4)?;
    (end <= msg.len()).then_some(end)
}

/// 构造一个最小的 A 记录查询报文（ID 0，与 RFC 8484 的建议一致），用于 `--probe`。
pub fn build_query(name: &str) -> Result<Vec<u8>, String> {
    let mut message = vec![0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|length| (1..=63).contains(length))
            .ok_or_else(|| format!("域名标签长度非法: {label:?}"))?;
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    Ok(message)
}

/// 转发前的请求校验：必须能解析、是查询（QR=0）且只有一个问题。
pub fn validate_query(msg: &[u8]) -> Result<(), String> {
    let message = Message::from_vec(msg).map_err(|e| format!("DNS 报文无法解析: {e}"))?;
    if message.message_type() != MessageType::Query {
        return Err("DNS 报文不是查询（QR 位为 1）".to_string());
    }
    match message.queries().len() {
        1 => Ok(()),
        count => Err(format!("只支持单问题查询，当前 {count} 个问题")),
    }
}

/// 上游应答里对客户端有用的元信息，同时用于 `Cache-Control` 与 debug 日志。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResponseInfo {
    /// Answer / Authority / Additional 三节里的最小 TTL；无记录或无法解析时为 None
    pub min_ttl: Option<u32>,
    /// 三节里的记录条数（含 OPT），用于 `--probe` 与 debug 日志
    pub records: usize,
    /// 首条查询的名字，仅用于 debug 日志
    pub qname: Option<String>,
    /// RCODE 名称，仅用于 debug 日志
    pub rcode: Option<&'static str>,
}

/// 解析不了的上游报文一律视为格式错误（调用方回 502），不做透传。
pub fn inspect(response: &[u8]) -> Option<ResponseInfo> {
    let message = Message::from_vec(response).ok()?;

    let mut min_ttl: Option<u32> = None;
    for record in message
        .answers()
        .iter()
        .chain(message.name_servers())
        .chain(message.additionals())
    {
        // OPT 记录的 TTL 字段装的是扩展 RCODE / 版本 / DO 标志，不是生存时间。
        // 计入最小值会把几乎所有带 EDNS 的应答压成 max-age=0，缓存彻底失效。
        if matches!(record.data(), Some(RData::OPT(_))) {
            continue;
        }
        let ttl = record.ttl();
        min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
    }

    // 否定应答（NXDOMAIN / NODATA）的缓存寿命按 RFC 2308 §5 由 SOA 的 MINIMUM 封顶：
    // 只看 SOA 记录自身的 TTL 会把寿命算长（TTL 300 / MINIMUM 60 时应为 60）。
    // 判定不能只看 Answer 是否为空：
    // - RFC 2308 §2.1 允许 NXDOMAIN 的 Answer 段带 CNAME
    // - NODATA（别名目标没有所问类型的记录）同样是 Answer 非空 + Authority 里有 SOA
    // 因此「Answer 里没有所问类型的记录」也算否定应答。
    let negative = message.answers().is_empty()
        || message.response_code() == ResponseCode::NXDomain
        || !has_answer_of_query_type(&message);
    if negative
        && let Some(minimum) =
            message
                .name_servers()
                .iter()
                .find_map(|record| match record.data() {
                    Some(RData::SOA(soa)) => Some(soa.minimum()),
                    _ => None,
                })
    {
        min_ttl = Some(min_ttl.map_or(minimum, |current| current.min(minimum)));
    }

    Some(ResponseInfo {
        min_ttl,
        records: message.answers().len()
            + message.name_servers().len()
            + message.additionals().len(),
        qname: message.query().map(|query| {
            query
                .name()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        }),
        rcode: Some(rcode_name(message.response_code().low())),
    })
}

/// Answer 段里是否有与查询类型相同的记录。没有问题段时无法判断，返回 true。
fn has_answer_of_query_type(message: &Message) -> bool {
    let Some(query) = message.query() else {
        return true;
    };
    let query_type = query.query_type();
    message
        .answers()
        .iter()
        .any(|record| record.record_type() == query_type)
}

fn rcode_name(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
    use hickory_proto::rr::rdata::opt::OPT;
    use hickory_proto::rr::{Name, RData, Record};
    use std::collections::HashMap;

    fn query_packet(name: &str, id: u16) -> Vec<u8> {
        let mut message = Message::new();
        message
            .set_id(id)
            .set_message_type(MessageType::Query)
            .add_query(Query::query(
                Name::from_ascii(name).unwrap(),
                hickory_proto::rr::RecordType::A,
            ));
        message.to_vec().unwrap()
    }

    fn response_packet(id: u16, name: &str, ttls: &[u32]) -> Vec<u8> {
        let mut message = Message::new();
        message
            .set_id(id)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError)
            .add_query(Query::query(
                Name::from_ascii(name).unwrap(),
                hickory_proto::rr::RecordType::A,
            ));
        for ttl in ttls {
            message.add_answer(Record::from_rdata(
                Name::from_ascii(name).unwrap(),
                *ttl,
                RData::A("1.2.3.4".parse().unwrap()),
            ));
        }
        message.to_vec().unwrap()
    }

    #[test]
    fn decodes_url_safe_without_padding() {
        let raw = query_packet("example.com", 7);
        let encoded = URL_SAFE_NO_PAD.encode(&raw);
        assert_eq!(decode_dns_param(&encoded).unwrap(), raw);
    }

    #[test]
    fn rejects_padded_and_malformed_input() {
        let raw = query_packet("example.com", 7);
        let padded = base64::engine::general_purpose::STANDARD.encode(&raw);
        assert!(padded.ends_with('='), "测试前提：标准 base64 带填充");
        for bad in [padded.as_str(), "AAAA+AAA", "AAAA/AAA", "AA AA", "", "中文"] {
            assert!(decode_dns_param(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }

    #[test]
    fn header_helpers() {
        let query = query_packet("example.com", 0x1234);
        assert_eq!(transaction_id(&query), Some(0x1234));
        assert!(!is_response(&query));
        assert!(!is_truncated(&query));

        let mut response = response_packet(0x1234, "example.com", &[60]);
        assert!(is_response(&response));
        assert!(!is_truncated(&response));

        // TC 位在 flags 的低字节
        response[2] |= 0x02;
        assert!(is_truncated(&response));

        assert_eq!(transaction_id(&[0u8; 1]), None);
        assert!(!is_response(&[0u8; 1]));
        assert!(!is_truncated(&[0u8; 1]));
    }

    #[test]
    fn question_match_is_case_insensitive() {
        let request = query_packet("ExAmPlE.CoM", 1);
        let response = response_packet(1, "example.com", &[60]);
        assert!(question_matches(&request, &response));

        let other = response_packet(1, "example.net", &[60]);
        assert!(!question_matches(&request, &other));

        // 类型不符
        let mut wrong_type = Message::from_vec(&request).unwrap();
        wrong_type.queries_mut()[0] = Query::query(
            Name::from_ascii("example.com").unwrap(),
            hickory_proto::rr::RecordType::AAAA,
        );
        assert!(!question_matches(&request, &wrong_type.to_vec().unwrap()));

        assert!(!question_matches(&[0u8; 3], &response));
    }

    #[test]
    fn label_boundaries_are_preserved() {
        // 单标签 "a.b"（标签内允许出现 '.'）与双标签 "a" + "b" 名字文本相同，
        // 拼成点分字符串比较会误判为同一次查询
        let mut one_label = vec![0u8; 12];
        one_label[4..6].copy_from_slice(&1u16.to_be_bytes());
        one_label.extend_from_slice(&[3, b'a', b'.', b'b', 0, 0, 1, 0, 1]);

        let mut two_labels = vec![0u8; 12];
        two_labels[4..6].copy_from_slice(&1u16.to_be_bytes());
        two_labels.extend_from_slice(&[1, b'a', 1, b'b', 0, 0, 1, 0, 1]);

        assert!(
            !question_matches(&one_label, &two_labels),
            "标签边界必须参与比较"
        );
        assert!(question_matches(&one_label, &one_label));
    }

    #[test]
    fn question_comparison_requires_exactly_one_question() {
        let request = query_packet("example.com", 1);
        let response = response_packet(1, "example.com", &[60]);

        // 多问题：问题段位置不确定，一律视为不匹配
        let mut two_questions = Message::from_vec(&request).unwrap();
        two_questions.add_query(Query::query(
            Name::from_ascii("other.example").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let two_questions = two_questions.to_vec().unwrap();
        assert!(!question_matches(&two_questions, &response));

        // QDCOUNT = 0
        let mut no_question = request.clone();
        no_question[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(!question_matches(&no_question, &response));
    }

    #[test]
    fn build_query_produces_a_valid_single_question_query() {
        let packet = build_query("example.com").unwrap();
        assert!(validate_query(&packet).is_ok());
        let message = Message::from_vec(&packet).unwrap();
        assert_eq!(message.queries().len(), 1);
        assert_eq!(message.queries()[0].name().to_utf8(), "example.com.");
        assert_eq!(
            message.queries()[0].query_type(),
            hickory_proto::rr::RecordType::A
        );
        assert!(message.recursion_desired());

        // 带尾部点号等价
        assert_eq!(build_query("example.com.").unwrap(), packet);

        for bad in ["", "a..b", &"x".repeat(64)] {
            assert!(build_query(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }

    #[test]
    fn validate_query_accepts_only_single_question_queries() {
        assert!(validate_query(&query_packet("example.com", 1)).is_ok());

        let response = response_packet(1, "example.com", &[60]);
        let err = validate_query(&response).unwrap_err();
        assert!(err.contains("QR"), "{err}");

        let header_only = [0u8; HEADER_LEN];
        let err = validate_query(&header_only).unwrap_err();
        assert!(err.contains("单问题"), "{err}");

        let mut two_questions = Message::from_vec(&query_packet("example.com", 1)).unwrap();
        two_questions.add_query(Query::query(
            Name::from_ascii("other.example").unwrap(),
            hickory_proto::rr::RecordType::AAAA,
        ));
        let err = validate_query(&two_questions.to_vec().unwrap()).unwrap_err();
        assert!(err.contains("单问题"), "{err}");
    }

    #[test]
    fn min_ttl_is_the_smallest_across_sections() {
        let mut message =
            Message::from_vec(&response_packet(1, "example.com", &[300, 60])).unwrap();
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            120,
            RData::A("5.6.7.8".parse().unwrap()),
        ));
        message.add_additional(Record::from_rdata(
            Name::from_ascii("ns.example.com").unwrap(),
            30,
            RData::A("9.9.9.9".parse().unwrap()),
        ));
        let info = inspect(&message.to_vec().unwrap()).unwrap();
        assert_eq!(info.min_ttl, Some(30));
        assert_eq!(info.qname.as_deref(), Some("example.com"));
        assert_eq!(info.rcode, Some("NOERROR"));
    }

    #[test]
    fn opt_record_is_ignored_for_ttl() {
        let mut message = Message::from_vec(&response_packet(1, "example.com", &[300])).unwrap();
        // OPT 的 TTL 字段是标志位，若计入最小值会把缓存压成 0
        message.add_additional(Record::from_rdata(
            Name::root(),
            0,
            RData::OPT(OPT::new(HashMap::new())),
        ));
        let info = inspect(&message.to_vec().unwrap()).unwrap();
        assert_eq!(info.min_ttl, Some(300));
    }

    #[test]
    fn negative_answer_is_capped_by_soa_minimum() {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(&response_packet(1, "example.com", &[])).unwrap();
        message.set_response_code(ResponseCode::NXDomain);
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(60)
        );

        // SOA 自身 TTL 更小时以 TTL 为准
        let mut message = Message::from_vec(&response_packet(1, "example.com", &[])).unwrap();
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            30,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(30)
        );
    }

    #[test]
    fn nxdomain_with_cname_is_still_capped_by_soa_minimum() {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(&response_packet(1, "example.com", &[])).unwrap();
        message.set_response_code(ResponseCode::NXDomain);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_ascii("alias.example.net").unwrap(),
            )),
        ));
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));

        // Answer 段非空，但仍是否定应答：CNAME TTL 300 不能覆盖 SOA MINIMUM 60
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(60)
        );
    }

    /// 别名目标没有所问类型的记录 = NODATA，Answer 非空也要按 SOA MINIMUM 封顶
    #[test]
    fn cname_without_final_answer_is_nodata_and_capped() {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(&response_packet(1, "example.com", &[])).unwrap();
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_ascii("alias.example.net").unwrap(),
            )),
        ));
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(60)
        );
    }

    /// 正向对照：CNAME 链最终拿到了所问类型的记录，不受 SOA MINIMUM 限制
    #[test]
    fn cname_chain_with_final_answer_is_not_capped() {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(&response_packet(1, "example.com", &[])).unwrap();
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                Name::from_ascii("alias.example.net").unwrap(),
            )),
        ));
        message.add_answer(Record::from_rdata(
            Name::from_ascii("alias.example.net").unwrap(),
            300,
            RData::A("1.2.3.4".parse().unwrap()),
        ));
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(300)
        );
    }

    #[test]
    fn positive_answer_ignores_soa_minimum() {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(&response_packet(1, "example.com", &[300])).unwrap();
        message.add_name_server(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("admin.example.com").unwrap(),
                1,
                7200,
                3600,
                86400,
                60,
            )),
        ));
        assert_eq!(
            inspect(&message.to_vec().unwrap()).unwrap().min_ttl,
            Some(300)
        );
    }

    #[test]
    fn empty_answer_has_no_ttl() {
        let message = response_packet(1, "example.com", &[]);
        let info = inspect(&message).unwrap();
        assert_eq!(info.min_ttl, None);
        assert_eq!(info.rcode, Some("NOERROR"));
    }

    #[test]
    fn garbage_response_is_rejected() {
        assert_eq!(inspect(b"not a dns message"), None);
        assert_eq!(inspect(&[]), None);
    }

    #[test]
    fn rcode_name_covers_common_codes() {
        assert_eq!(rcode_name(0), "NOERROR");
        assert_eq!(rcode_name(3), "NXDOMAIN");
        assert_eq!(rcode_name(2), "SERVFAIL");
        assert_eq!(rcode_name(11), "OTHER");
    }
}
