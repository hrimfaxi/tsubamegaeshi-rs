use anyhow::Context;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RecordType;
use maxminddb::Reader;
use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout_at};
use tracing::{debug, error, trace, warn};

use crate::adblock::AdblockChecker;
use crate::cache::DnsCache;
use crate::config::OneOrMany;
use crate::dns_utils::{
    AddressQueryKind, build_a_multi_response, build_a_response, build_aaaa_multi_response,
    build_aaaa_response, build_nodata_response, build_servfail_response, cache_effective_ttl,
    debug_print_first_ip,
};
use crate::domain_utils::{DomainList, canonical_domain};
use crate::gfwlist::BloomDomainChecker;
use crate::mark_sites::{
    CommandNftManager, MarkGroup, MarkSites, NFT_COMMAND_TIMEOUT, NFT_SEM, NFT_SEM_ACQUIRE_TIMEOUT,
    acquire_nft_permit,
};
use crate::pollution::{PollutionChecker, PollutionResult, extract_answer_ips};
use crate::task_guard::TaskGuard;

#[derive(Deserialize)]
struct MinimalMmdb<'a> {
    #[serde(borrow, default)]
    country: MinimalCountry<'a>,
}

#[derive(Deserialize, Default)]
struct MinimalCountry<'a> {
    #[serde(borrow, default)]
    iso_code: Option<&'a str>,
}

pub struct RequestContext<'a> {
    pub kind: AddressQueryKind,
    pub request: &'a [u8],
    pub query_msg: &'a Message,
    pub clean_domain: &'a str,
    pub src: SocketAddr,
}

pub struct DnsServer {
    pub socket: UdpSocket,
    pub special_upstream: Option<Vec<SocketAddr>>,
    pub domestic_upstream: Vec<SocketAddr>,
    pub foreign_upstream: Vec<SocketAddr>,
    pub mmdb: Reader<Vec<u8>>,
    pub special_suffixes: Option<DomainList>,
    pub cache: Option<DnsCache>,
    pub timeout: Duration,
    pub enable_ipv6_aaaa: bool,
    pub gfw_checker: Option<BloomDomainChecker>,
    pub force_foreign: Option<DomainList>,
    pub force_domestic: Option<DomainList>,
    pub hosts_v4: Option<HashMap<String, Vec<Ipv4Addr>>>,
    pub hosts_v6: Option<HashMap<String, Vec<Ipv6Addr>>>,
    pub mark_sites: Option<MarkSites>,
    pub adblock_checker: Option<Arc<AdblockChecker>>,
    pub domestic_countries: Vec<String>,
    pub pollution_checker: Option<PollutionChecker>,
    pub task_guard: Arc<TaskGuard>,
    pub trust_domestic_nodata_reply: bool,
    pub max_in_flight: usize,
    /// 这些域名一律不暴露 IPv6 地址：AAAA 与 HTTPS 查询直接 NODATA
    pub ipv4_only_domains: Option<DomainList>,
    pub in_flight: AtomicUsize,
}

/// 收包缓冲区大小。客户端可以在 EDNS OPT 里声明任意 UDP payload 尺寸
/// （`dig +bufsize=65535`），大 TXT / DNSSEC RRset 能让应答超过 4 KB。
///
/// 取 8192 而不是 4096：UDP 没有可读的截断标记（tokio 不暴露 MSG_TRUNC），
/// 只能拿「收满缓冲」当判据，而这个判据无法区分「真被截断」和「应答长度正好等于
/// 缓冲」。大多数上游自身的 max-udp-size 在 1232~4096，所以 8192 之后基本不会再
/// 出现合法应答正好装满缓冲、被截断检测误杀的情况。
///
/// 代价：每个 in-flight 请求在等上游时持有 8 KB，1024 并发约 8 MB。
const RECV_BUF_SIZE: usize = 8192;

/// `recv_from` 持续报错时的退避，避免 socket 进入持久错误态后忙循环打满 CPU、
/// 每秒写数千行日志
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(50);

async fn bind_ephemeral_udp_for(upstream: &SocketAddr) -> std::io::Result<UdpSocket> {
    match upstream {
        SocketAddr::V4(_) => UdpSocket::bind("0.0.0.0:0").await,
        SocketAddr::V6(_) => UdpSocket::bind("[::]:0").await,
    }
}

/// 竞速中一个上游应答的裁决结果
#[derive(Debug, PartialEq)]
enum RaceVerdict {
    /// 有资格胜出
    Usable,
    /// 与请求对得上、但 RCODE 为 SERVFAIL / REFUSED：该上游自身有问题
    SoftFailure,
    /// 能收但看不懂（无法解析、不是应答）：无法确认属于本次查询，直接丢弃
    Unusable,
    /// 与请求无关（ID 或问题段 QNAME/QTYPE/QCLASS 不符）：绝不能转发，
    /// 也绝不能当兜底——那会把别的域名的答案缓存到本次查询名下
    Irrelevant,
}

/// 判定上游应答是否"有资格"赢得竞速。
///
/// 只有完整、可解析、确为应答、且 ID 与问题段（QNAME/QTYPE/QCLASS）都与请求一致的
/// 报文才算有效应答。SERVFAIL / REFUSED 与请求对得上，只是上游自身失败，可作为兜底；
/// 其余（解析不了、不是应答、关联性不符）都无法确认属于本次查询，直接丢弃。
/// 关联性校验先于 RCODE 分类：ID 或问题段对不上的 SERVFAIL 是无关报文（Irrelevant），
/// 既不是软失败，也不会成为兜底结果。
fn classify_answer(request: &[u8], resp: &[u8]) -> RaceVerdict {
    let Ok(msg) = Message::from_vec(resp) else {
        return RaceVerdict::Unusable;
    };

    if msg.message_type() != MessageType::Response {
        return RaceVerdict::Unusable;
    }

    if request.len() < 2 || msg.id() != u16::from_be_bytes([request[0], request[1]]) {
        return RaceVerdict::Irrelevant;
    }

    // 请求本身解析不出来时不做问题段比对，避免误伤
    if let Ok(req) = Message::from_vec(request) {
        let req_queries = req.queries();
        let resp_queries = msg.queries();

        // 数量必须一致：只比首项会放过「首项对得上、后面多带一个问题」的畸形应答
        if req_queries.len() != resp_queries.len() {
            return RaceVerdict::Irrelevant;
        }

        for (a, b) in req_queries.iter().zip(resp_queries) {
            if a.query_type() != b.query_type()
                || a.query_class() != b.query_class()
                || a.name().to_lowercase() != b.name().to_lowercase()
            {
                return RaceVerdict::Irrelevant;
            }
        }
    }

    if matches!(
        msg.response_code(),
        ResponseCode::ServFail | ResponseCode::Refused
    ) {
        return RaceVerdict::SoftFailure;
    }

    RaceVerdict::Usable
}

/// 国内 A/AAAA 应答的裁决。纯逻辑：不碰 socket / MMDB / 污染表，便于单元测试。
///
/// - `NoError` 且应答里没有该类型的记录 → NODATA，是否采用由 `trust_nodata` 决定
/// - 有该类型记录 → 用 `accept` 判断**首个**地址是否可接受（污染 / 归属地）。
///   只看首个地址是**有意设计，非漏检**：目前实际出现的污染注入应答都是有且仅有一个
///   污染 IP 的包；若全量解析并逐条检查第 2..n 条记录，会增加每次国内应答热路径的
///   解析、污染表与 GeoIP 查询开销而无实际收益，因此不做全量扫描。已知代价是极少数
///   「真实首条干净 + 末尾追加污染记录」的混合包会把后续记录一并放行（与下方 HTTPS
///   hints 不同：HTTPS 只在应答显式带 IP hints 时才取，数量少且语义即端点集合，故全查）。
/// - 其他 RCODE（NXDOMAIN / SERVFAIL …）一律转国外，即便它带了记录
fn decide_domestic_address(
    rcode: ResponseCode,
    has_type_record: bool,
    first_addr: Option<IpAddr>,
    trust_nodata: bool,
    accept: impl Fn(IpAddr) -> bool,
) -> bool {
    // NXDOMAIN / SERVFAIL 是权威的否定或上游故障：即便它带了地址也不能采纳
    if rcode != ResponseCode::NoError {
        return false;
    }
    if !has_type_record {
        return trust_nodata;
    }
    first_addr.is_some_and(accept)
}

/// 国内 HTTPS 应答的裁决。纯逻辑：不碰 socket / MMDB / 污染表，便于单元测试。
///
/// 国内 DNS 普遍不提供 HTTPS(type 65) 记录，对国外域名常回 NXDOMAIN。**不能采纳**：
/// NXDOMAIN 的语义是「名字不存在」，而按 RFC 2308 §5 客户端/下游解析器可以把否定
/// 应答缓存到整个名字上，于是同名的 A/AAAA 查询也会被这个缓存判死——代价远大于
/// 省下的那一次国外查询。所以只有 `NoError` 才可能采纳：
///
/// - `NoError` + 无 hints：正常的 NODATA（HTTPS 记录常只带 alpn），保留国内应答
/// - `NoError` + 有 hints：全部可接受才保留（任一被污染或非国内 → 转国外）
/// - 其他一切 RCODE（NXDomain / ServFail / Refused / FormErr …）：转国外
fn decide_domestic_https(
    rcode: ResponseCode,
    hints: &[IpAddr],
    accept: impl Fn(IpAddr) -> bool,
) -> bool {
    if rcode != ResponseCode::NoError {
        return false;
    }
    hints.iter().copied().all(accept)
}

/// 并发竞速：同时轮询多个上游查询 future，第一个返回有效应答（Some）者胜出，
/// 其余 future 直接丢弃，等于 abort（底层临时 socket 随之关闭）。
///
/// 软失败（SERVFAIL / REFUSED）不判胜，继续等其它上游，只作为兜底候选：没有任何
/// 有效应答时把第一个软失败报文交回客户端（保留上游原始 RCODE）。
///
/// 无法确认关联性的包（解析不了、不是应答、ID 或问题段对不上）一律丢弃，不参与
/// 兜底——否则上游故障时客户端会收到一个来路不明的包，而不是明确的 SERVFAIL。
/// 全部候选都失败时返回 None，由调用方合成 SERVFAIL。
async fn race_queries<Fut: Future<Output = Option<Vec<u8>>>>(
    request: &[u8],
    candidates: Vec<(SocketAddr, Fut)>,
) -> Option<Vec<u8>> {
    let mut inflight: FuturesUnordered<_> = candidates
        .into_iter()
        .map(|(upstream, fut)| async move { (upstream, fut.await) })
        .collect();

    let mut fallback: Option<Vec<u8>> = None;

    while let Some((upstream, result)) = inflight.next().await {
        let Some(resp) = result else { continue };

        match classify_answer(request, &resp) {
            RaceVerdict::Usable => {
                debug!(
                    "race: {} won, aborted {} loser(s)",
                    upstream,
                    inflight.len()
                );
                return Some(resp);
            }
            // 只有「与本次查询对得上、但上游自己失败」的应答才能兜底：
            // 转发一个无法确认关联性的包，等于把可能无关的报文交给客户端
            RaceVerdict::SoftFailure => {
                debug!(
                    "race: {} soft failure, kept as fallback, {} other(s) left",
                    upstream,
                    inflight.len()
                );
                if fallback.is_none() {
                    fallback = Some(resp);
                }
            }
            verdict => {
                debug!(
                    "race: {} answer dropped ({:?}), {} other(s) left",
                    upstream,
                    verdict,
                    inflight.len()
                );
            }
        }
    }

    fallback
}

/// 并发向多个上游查询，先返回有效应答者胜出。
///
/// 单上游也走 `race_queries`：`send_dns_query` 只看事务 ID、不校验问题段，直接用它
/// 会让「ID 对但答的是别的域名」的报文过关。
async fn race_dns_query_with(
    request: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }

    let futures = upstreams
        .iter()
        .map(|upstream| (*upstream, send_dns_query(request, upstream, timeout)))
        .collect();

    race_queries(request, futures).await
}

/// 向单个上游发一次查询并等待首个应答（不重试）。
/// 使用独立临时 socket（不是共享监听 socket），地址族跟随上游。
async fn query_upstream_once(
    request: &[u8],
    upstream: &SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    // 整次尝试（绑定 → connect → 发送 → 收包）共用同一个截止时间：
    // 只包住 recv 的话，前面几步耗掉的预算不会被扣减，timeout 就不是严格上限
    let deadline = tokio::time::Instant::now() + timeout;

    let attempt = async {
        let socket = bind_ephemeral_udp_for(upstream)
            .await
            .map_err(|e| format!("bind ephemeral socket failed: {e}"))?;

        socket
            .connect(upstream)
            .await
            .map_err(|e| format!("connect (UDP) unexpectedly failed: {e}"))?;

        socket
            .send(request)
            .await
            .map_err(|e| format!("send failed: {e}"))?;

        let mut buf = [0u8; RECV_BUF_SIZE];
        let len = socket
            .recv(&mut buf)
            .await
            .map_err(|e| format!("recv failed: {e}"))?;

        if len == buf.len() {
            return Err(format!(
                "response truncated at {} bytes (buffer full)",
                buf.len()
            ));
        }

        let resp = buf[..len].to_vec();
        if request.len() >= 2 && resp.len() >= 2 && request[0..2] != resp[0..2] {
            return Err("response ID mismatch".to_string());
        }
        Ok::<Vec<u8>, String>(resp)
    };

    match tokio::time::timeout_at(deadline, attempt).await {
        Ok(result) => result,
        Err(_elapsed) => Err("timeout waiting for response".to_string()),
    }
}

/// 两次尝试之间的退避上限
const RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// 带重试的单上游查询：在 `timeout` 预算内重试，每次尝试只花掉剩余时间。
/// 与 `query_upstream_once` 一样抽成自由函数，便于在测试里直接驱动真实 UDP mock。
async fn send_dns_query(
    request: &[u8],
    upstream: &SocketAddr,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut attempt = 0;
    let mut last_error: Option<String> = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        if attempt > 0 {
            // 剩余时间不够「退避 + 一次有效尝试」就不再试：否则会一直睡到
            // deadline 之后，再发一个注定超时的包，还把真实错误盖成 timeout
            if deadline.saturating_duration_since(now) <= RETRY_BACKOFF {
                break;
            }
            sleep(RETRY_BACKOFF).await;
        }

        // 每次尝试只用剩余预算；计时器晚醒导致预算归零时也到此为止
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            break;
        }

        attempt += 1;
        debug!(
            "Sending DNS query to {} (attempt {}, budget {:?})",
            upstream, attempt, budget
        );

        match query_upstream_once(request, upstream, budget).await {
            Ok(resp) => return Some(resp),
            Err(e) => {
                debug!(
                    "DNS query to {} failed (attempt {}): {}",
                    upstream, attempt, e
                );
                last_error = Some(e);
            }
        }
    }

    if let Some(err) = last_error {
        warn!(
            "DNS query to {} failed after {} attempt(s) within {:?}: {}",
            upstream, attempt, timeout, err
        );
    }
    None
}

/// 单个国外上游：一次发送，循环接收，污染检测
/// 语义：最多丢弃 `checker.max_packets` 个污染包，遇到干净包立刻返回
/// ID 不匹配或解析失败的包直接丢弃，不计入污染额度
/// 超时、socket 错误或污染额度耗尽返回 None（交给竞速的其他上游）
async fn foreign_query_filtered(
    request: &[u8],
    upstream: &SocketAddr,
    timeout: Duration,
    domain: &str,
    checker: &PollutionChecker,
) -> Option<Vec<u8>> {
    if request.len() < 2 {
        error!("Foreign multiple recv: request too short (< 2 bytes)");
        return None;
    }

    // 绑定/connect/发送同样计入预算：只限制收包的话，前面几步耗掉的时间不会扣减
    let deadline = tokio::time::Instant::now() + timeout;

    let setup = async {
        let socket = bind_ephemeral_udp_for(upstream).await?;
        socket.connect(upstream).await?;
        socket.send(request).await?;
        Ok::<_, std::io::Error>(socket)
    };

    let socket = match tokio::time::timeout_at(deadline, setup).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            error!("Foreign multiple recv: setup failed: {}", e);
            return None;
        }
        Err(_) => {
            warn!(
                "[FOREIGN-TIMEOUT] {} -> {} timeout during setup ({:?})",
                domain, upstream, timeout
            );
            return None;
        }
    };

    let mut buf = [0u8; RECV_BUF_SIZE];
    let req_id = u16::from_be_bytes([request[0], request[1]]);
    let mut polluted_count = 0;
    let mut recv_count = 0;
    let max_total_packets = checker.max_packets.saturating_mul(4).max(16);

    loop {
        let recv_fut = socket.recv(&mut buf);
        match timeout_at(deadline, recv_fut).await {
            Ok(Ok(len)) => {
                recv_count += 1;
                if recv_count > max_total_packets {
                    warn!("recv max total {} reached, giving up", max_total_packets);
                    return None;
                }

                if len < 2 {
                    debug!("recv #{}: too short", recv_count);
                    continue;
                }

                // 关联性先于截断判断：ID 对不上的超大包是无关报文，直接丢掉，
                // 不能让它打断本次查询（与 classify_answer 的判定顺序一致）
                let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
                if resp_id != req_id {
                    debug!("recv #{}: id mismatch", recv_count);
                    continue;
                }

                // 截断的包解析出来是半个应答，不能当干净结果交给竞速
                if len == buf.len() {
                    warn!(
                        "recv #{}: response truncated at {} bytes, giving up on {}",
                        recv_count,
                        buf.len(),
                        upstream
                    );
                    return None;
                }

                let data = buf[..len].to_vec();
                match checker.check(&data) {
                    PollutionResult::Clean => {
                        debug!(
                            "recv #{}: clean (after {} polluted)",
                            recv_count, polluted_count
                        );
                        return Some(data);
                    }
                    PollutionResult::Invalid => {
                        warn!("recv #{}: invalid packet", recv_count);
                        continue;
                    }
                    PollutionResult::Polluted => {
                        polluted_count += 1;
                        if polluted_count >= checker.max_packets {
                            warn!(
                                "recv #{}: polluted (max {} reached), giving up",
                                recv_count, checker.max_packets
                            );
                            return None;
                        }
                        debug!(
                            "recv #{}: polluted ({}/{})",
                            recv_count, polluted_count, checker.max_packets
                        );
                        continue;
                    }
                }
            }
            Ok(Err(e)) => {
                warn!("recv error after {} packets: {}", recv_count, e);
                return None;
            }
            Err(_) => {
                warn!(
                    "[FOREIGN-TIMEOUT] {} -> {} timeout after {} packets ({:?})",
                    domain, upstream, recv_count, timeout
                );
                return None;
            }
        }
    }
}

/// 命中 `ipv4_only_domains` 时，AAAA 与 HTTPS 两种查询都直接回 NODATA。
///
/// 不给 HTTPS 记录是刻意的：客户端按 RFC 9460 会回退到 A/AAAA，而 AAAA 同样
/// 是 NODATA，于是只剩 A。这样既不必改写 SVCB 参数（`mandatory` / `RRSIG` /
/// 附加区 AAAA 全都不用处理），也顺带拿掉了 `ech` —— SNI 回到明文，代理能
/// 嗅到域名按域名转发，不再走"IPv6 字面量交给无 IPv6 出口的上游"那条路。
///
/// 两半都要留：`ech` 也可能来自客户端自己的 DoH，那时剥 HTTPS 记录无效，而
/// AAAA 抑制不依赖客户端怎么处理 `ech`。前提是查询确实经过本服务 —— 客户端
/// 全程走 DoH 时本程序看不到任何查询。
fn is_ipv4_only(kind: AddressQueryKind, domain: &str, ipv4_only: &Option<DomainList>) -> bool {
    matches!(kind, AddressQueryKind::Aaaa | AddressQueryKind::Https)
        && ipv4_only.as_ref().is_some_and(|list| list.contains(domain))
}

impl DnsServer {
    /// 单个国外上游查询：污染检测开启时走多接收过滤循环，否则退化为普通单次查询
    async fn foreign_query_inner(
        &self,
        request: &[u8],
        upstream: &SocketAddr,
        timeout: Duration,
        domain: &str,
    ) -> Option<Vec<u8>> {
        match self
            .pollution_checker
            .as_ref()
            .filter(|c| c.max_packets > 0)
        {
            Some(checker) => {
                foreign_query_filtered(request, upstream, timeout, domain, checker).await
            }
            None => send_dns_query(request, upstream, timeout).await,
        }
    }

    /// 向多个国外上游并发查询，第一个拿到干净应答的胜出；
    /// 全部失败（超时/污染）则回 SERVFAIL
    async fn foreign_query(
        &self,
        request: &[u8],
        query: &Message,
        upstreams: &[SocketAddr],
        timeout: Duration,
        domain: &str,
    ) -> Vec<u8> {
        let futures = upstreams
            .iter()
            .map(|upstream| {
                (
                    *upstream,
                    self.foreign_query_inner(request, upstream, timeout, domain),
                )
            })
            .collect();

        match race_queries(request, futures).await {
            Some(resp) => resp,
            None => build_servfail_response(query),
        }
    }

    pub async fn apply_mark_sites(&self, final_resp: &[u8], clean_domain: &str) {
        self.apply_mark_sites_inner(final_resp, clean_domain, None)
            .await;
    }

    async fn apply_mark_sites_inner(
        &self,
        final_resp: &[u8],
        clean_domain: &str,
        precomputed_ips: Option<Vec<IpAddr>>,
    ) {
        let Some(mark_sites) = &self.mark_sites else {
            return;
        };

        let matched_groups: Vec<&MarkGroup> = mark_sites.match_groups(clean_domain).collect();
        if matched_groups.is_empty() {
            return;
        }

        debug!(
            "[MARK_SITES] domain '{}' matched {} group(s): {:?}",
            clean_domain,
            matched_groups.len(),
            matched_groups
                .iter()
                .map(|g| &g.nft_table)
                .collect::<Vec<_>>()
        );

        let all_ips = match precomputed_ips {
            Some(ips) if !ips.is_empty() => ips,
            _ => match extract_answer_ips(final_resp) {
                Ok(ips) if !ips.is_empty() => ips,
                _ => return,
            },
        };

        let ips: HashSet<IpAddr> = all_ips.into_iter().collect();

        let tables: Vec<String> = matched_groups.iter().map(|g| g.nft_table.clone()).collect();
        let mut entries = Vec::new();
        for ip in &ips {
            for table in &tables {
                entries.push((table.clone(), *ip));
            }
        }

        let Some(permit) = acquire_nft_permit(&NFT_SEM, NFT_SEM_ACQUIRE_TIMEOUT).await else {
            warn!("[mark_sites] nft semaphore busy, skip marking");
            return;
        };

        self.task_guard.spawn_blocking(move || {
            let _permit = permit;
            let deadline = Instant::now() + NFT_COMMAND_TIMEOUT;
            for (table, ip) in entries {
                if Instant::now() >= deadline {
                    warn!("[mark_sites] nft marking budget exhausted, skipping remaining entries");
                    break;
                }
                if let Err(e) = CommandNftManager.add_ip_to_group(&table, ip, deadline) {
                    error!(
                        "[mark_sites] Failed to add {} to table {}: {}",
                        ip, table, e
                    );
                }
            }
        });
    }

    pub async fn handle_hosts_override(&self, ctx: &RequestContext<'_>) -> Option<Vec<u8>> {
        // hosts 处理：
        // - A/AAAA：返回 hosts 里的 IP 列表（随机顺序，负载均衡）
        // - HTTPS：返回 hosts 里的 IP 作为 hints
        // - 若域名在 hosts 中但无对应类型，返回 NODATA
        match ctx.kind {
            AddressQueryKind::A => {
                if let Some(ips) = self.hosts_v4.as_ref().and_then(|h| h.get(ctx.clean_domain)) {
                    let mut shuffled = ips.clone();
                    fastrand::shuffle(&mut shuffled);
                    let resp = build_a_multi_response(ctx.query_msg, &shuffled, 60);
                    debug!("[HOSTS-A] {} -> {:?}", ctx.clean_domain, shuffled);
                    let _ = self.socket.send_to(&resp, ctx.src).await;
                    return Some(resp);
                }

                if self
                    .hosts_v6
                    .as_ref()
                    .is_some_and(|h| h.contains_key(ctx.clean_domain))
                {
                    debug!("[HOSTS-NO-A] {} (v6 only)", ctx.clean_domain);
                    let nodata = build_nodata_response(ctx.query_msg);
                    let _ = self.socket.send_to(&nodata, ctx.src).await;
                    return Some(nodata);
                }

                None
            }

            AddressQueryKind::Aaaa => {
                if let Some(ips) = self.hosts_v6.as_ref().and_then(|h| h.get(ctx.clean_domain)) {
                    let mut shuffled = ips.clone();
                    fastrand::shuffle(&mut shuffled);
                    let resp = build_aaaa_multi_response(ctx.query_msg, &shuffled, 60);
                    debug!("[HOSTS-AAAA] {} -> {:?}", ctx.clean_domain, shuffled);
                    let _ = self.socket.send_to(&resp, ctx.src).await;
                    return Some(resp);
                }

                if self
                    .hosts_v4
                    .as_ref()
                    .is_some_and(|h| h.contains_key(ctx.clean_domain))
                {
                    debug!("[HOSTS-NO-AAAA] {} (v4 only)", ctx.clean_domain);
                    let nodata = build_nodata_response(ctx.query_msg);
                    let _ = self.socket.send_to(&nodata, ctx.src).await;
                    return Some(nodata);
                }

                None
            }

            AddressQueryKind::Https => {
                let mut v4_hints: Vec<Ipv4Addr> = self
                    .hosts_v4
                    .as_ref()
                    .and_then(|h| h.get(ctx.clean_domain))
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();

                let mut v6_hints: Vec<Ipv6Addr> = self
                    .hosts_v6
                    .as_ref()
                    .and_then(|h| h.get(ctx.clean_domain))
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();

                fastrand::shuffle(&mut v4_hints);
                fastrand::shuffle(&mut v6_hints);

                if !v4_hints.is_empty() || !v6_hints.is_empty() {
                    debug!(
                        "[HOSTS-HTTPS] {} -> custom hints IPv4: {:?}, IPv6: {:?}",
                        ctx.clean_domain, v4_hints, v6_hints
                    );
                    let resp = crate::dns_utils::build_https_response(
                        ctx.query_msg,
                        v4_hints,
                        v6_hints,
                        60,
                    );
                    let _ = self.socket.send_to(&resp, ctx.src).await;
                    return Some(resp);
                }
                None
            }
        }
    }

    pub async fn forward_and_cache(
        &self,
        ctx: &RequestContext<'_>,
        upstreams: &[SocketAddr],
        tag: impl std::fmt::Display,
    ) -> Vec<u8> {
        let resp = self
            .race_upstreams_or_servfail(ctx.request, ctx.query_msg, upstreams)
            .await;

        debug_print_first_ip(&resp, tag, ctx.clean_domain, upstreams);

        let _ = self.socket.send_to(&resp, ctx.src).await;

        self.cache_response(
            ctx.clean_domain,
            ctx.kind.cache_qtype(),
            &resp,
            ctx.kind.tag("CACHE-SKIP"),
        )
        .await;

        self.apply_mark_sites(&resp, ctx.clean_domain).await;

        resp
    }

    /// 向国外上游查询，打印日志，并按条件缓存和打标，最后回复客户端
    async fn forward_foreign_cached(
        &self,
        ctx: &RequestContext<'_>,
        tag: impl std::fmt::Display,
    ) -> Vec<u8> {
        let upstreams = &self.foreign_upstream;
        let resp = self
            .foreign_query(
                ctx.request,
                ctx.query_msg,
                upstreams,
                self.timeout,
                ctx.clean_domain,
            )
            .await;

        debug_print_first_ip(&resp, tag, ctx.clean_domain, upstreams);

        let _ = self.socket.send_to(&resp, ctx.src).await;

        self.cache_if_ok(&resp, ctx.clean_domain, ctx.kind.cache_qtype())
            .await;
        self.apply_mark_sites(&resp, ctx.clean_domain).await;

        resp
    }

    pub async fn forward_by_static_rules(&self, ctx: &RequestContext<'_>) -> Option<Vec<u8>> {
        if let (Some(suffixes), Some(upstreams)) = (&self.special_suffixes, &self.special_upstream)
            && suffixes.contains(ctx.clean_domain)
        {
            debug!(
                "[{}] {} -> dnsmasq",
                ctx.kind.tag("SPECIAL"),
                ctx.clean_domain
            );

            let resp = self
                .forward_and_cache(ctx, upstreams, ctx.kind.tag("SPECIAL"))
                .await;

            return Some(resp);
        }

        if let Some(list) = &self.force_domestic
            && list.contains(ctx.clean_domain)
        {
            debug!(
                "[{}] {} -> {:?}",
                ctx.kind.tag("FORCE-DOMESTIC"),
                ctx.clean_domain,
                self.domestic_upstream
            );

            let resp = self
                .forward_and_cache(ctx, &self.domestic_upstream, ctx.kind.tag("FORCE-DOMESTIC"))
                .await;

            return Some(resp);
        }

        if let Some(list) = &self.force_foreign
            && list.contains(ctx.clean_domain)
        {
            debug!(
                "[{}] {} -> {:?}",
                ctx.kind.tag("FORCE-FOREIGN"),
                ctx.clean_domain,
                self.foreign_upstream
            );

            let resp = self
                .forward_foreign_cached(ctx, ctx.kind.tag("FORCE-FOREIGN"))
                .await;

            return Some(resp);
        }

        if let Some(ref gfw) = self.gfw_checker
            && gfw.check(ctx.clean_domain)
        {
            trace!(
                "[{}] {} in gfwlist, direct to foreign",
                ctx.kind.tag("GFWLIST"),
                ctx.clean_domain
            );

            let resp = self
                .forward_foreign_cached(ctx, ctx.kind.tag("GFWLIST"))
                .await;
            return Some(resp);
        }

        None
    }

    /// 非地址类查询（TXT/MX/CNAME/SRV/PTR 等）按静态域名规则选上游，
    /// 默认走国内；不做缓存、污染检测与打标（返回值不是地址记录）
    fn non_address_upstreams(&self, domain: &str) -> (&[SocketAddr], &'static str) {
        if let (Some(suffixes), Some(upstreams)) = (&self.special_suffixes, &self.special_upstream)
            && suffixes.contains(domain)
        {
            return (upstreams.as_slice(), "NON-A-SPECIAL");
        }
        if self
            .force_domestic
            .as_ref()
            .is_some_and(|list| list.contains(domain))
        {
            return (self.domestic_upstream.as_slice(), "NON-A-DOMESTIC");
        }
        if self
            .force_foreign
            .as_ref()
            .is_some_and(|list| list.contains(domain))
        {
            return (self.foreign_upstream.as_slice(), "NON-A-FOREIGN");
        }
        if self
            .gfw_checker
            .as_ref()
            .is_some_and(|gfw| gfw.check(domain))
        {
            return (self.foreign_upstream.as_slice(), "NON-A-GFW");
        }
        (self.domestic_upstream.as_slice(), "NON-A-DOMESTIC")
    }

    /// A/AAAA 共用：解析国内应答、取出首个该类型地址，交给 `decide_domestic_address`
    fn should_use_domestic_address_response(
        &self,
        clean_domain: &str,
        domestic_resp: &Option<Vec<u8>>,
        record_type: RecordType,
        tag: &str,
    ) -> bool {
        let Some(data) = domestic_resp else {
            debug!("[DOMESTIC-TIMEOUT-{tag}] {clean_domain} -> foreign");
            return false;
        };

        let msg = match Message::from_vec(data) {
            Ok(m) => m,
            Err(e) => {
                warn!("Failed to parse domestic response for {clean_domain}: {e}");
                return false;
            }
        };

        let has_record = msg
            .answers()
            .iter()
            .any(|rr| rr.record_type() == record_type);
        // 只取首个地址裁决的理由（污染包仅含一个污染 IP，全扫徒增热路径开销）见 decide_domestic_address 注释
        let first_addr = msg.answers().iter().find_map(|rr| {
            if rr.record_type() == record_type {
                rr.data().and_then(|d| d.ip_addr())
            } else {
                None
            }
        });

        if msg.response_code() != ResponseCode::NoError {
            debug!(
                "[DOMESTIC-RCODE-{tag}] {clean_domain} {:?} -> foreign",
                msg.response_code()
            );
        } else if !has_record {
            debug!(
                "[DOMESTIC-NODATA-{tag}] {clean_domain} {}",
                if self.trust_domestic_nodata_reply {
                    "trusted, NODATA"
                } else {
                    "not trusted, fallback to foreign"
                }
            );
        } else if first_addr.is_none() {
            debug!("[DOMESTIC-NO-IP-{tag}] {clean_domain} -> foreign");
        }

        decide_domestic_address(
            msg.response_code(),
            has_record,
            first_addr,
            self.trust_domestic_nodata_reply,
            |ip| self.is_acceptable_domestic_addr(ip, clean_domain, record_type, tag),
        )
    }

    /// 单个地址是否可接受：先查污染表；A 再查归属地
    fn is_acceptable_domestic_addr(
        &self,
        ip: IpAddr,
        clean_domain: &str,
        record_type: RecordType,
        tag: &str,
    ) -> bool {
        let polluted = match ip {
            IpAddr::V4(v4) => self
                .pollution_checker
                .as_ref()
                .is_some_and(|c| c.is_ipv4_polluted(&v4)),
            IpAddr::V6(v6) => self
                .pollution_checker
                .as_ref()
                .is_some_and(|c| c.is_ipv6_polluted(&v6)),
        };
        if polluted {
            debug!("[DOMESTIC-POLLUTED-{tag}] {clean_domain} {ip} -> foreign");
            return false;
        }

        // AAAA 只看污染、不查归属地：保持既有行为（Country-only-cn-private.mmdb
        // 的 IPv6 覆盖有限），要改需单独评估
        if record_type != RecordType::A {
            debug!("[DOMESTIC-KEEP-{tag}] {clean_domain} ({ip})");
            return true;
        }

        if self.is_domestic_country_ip(ip) {
            debug!("[DOMESTIC-KEEP-{tag}] {clean_domain} ({ip} - China)");
            true
        } else {
            debug!("[DOMESTIC-REJECT-{tag}] {clean_domain} ({ip} - not China) -> foreign");
            false
        }
    }

    pub fn should_use_domestic_response(
        &self,
        kind: AddressQueryKind,
        clean_domain: &str,
        domestic_resp: &Option<Vec<u8>>,
    ) -> bool {
        match kind {
            AddressQueryKind::A => self.should_use_domestic_address_response(
                clean_domain,
                domestic_resp,
                RecordType::A,
                "A",
            ),
            AddressQueryKind::Aaaa => self.should_use_domestic_address_response(
                clean_domain,
                domestic_resp,
                RecordType::AAAA,
                "AAAA",
            ),
            AddressQueryKind::Https => {
                self.should_use_domestic_https_response(clean_domain, domestic_resp)
            }
        }
    }

    pub async fn handle_address_request(&self, ctx: RequestContext<'_>) -> Vec<u8> {
        // 如果禁用了 AAAA，则不查缓存、不查上游，直接返回 NODATA
        if ctx.kind == AddressQueryKind::Aaaa && !self.enable_ipv6_aaaa {
            let nodata = build_nodata_response(ctx.query_msg);
            let _ = self.socket.send_to(&nodata, ctx.src).await;
            return nodata;
        }

        // 抑制列表：AAAA 与 HTTPS 都不查上游，直接 NODATA，客户端自然回退到 A
        if is_ipv4_only(ctx.kind, ctx.clean_domain, &self.ipv4_only_domains) {
            debug!("[IPV4-ONLY] {} {:?} -> NODATA", ctx.clean_domain, ctx.kind);
            let nodata = build_nodata_response(ctx.query_msg);
            let _ = self.socket.send_to(&nodata, ctx.src).await;
            return nodata;
        }

        // Hosts 覆盖
        if let Some(resp) = self.handle_hosts_override(&ctx).await {
            return resp;
        }

        // 广告屏蔽：HTTPS 查询返回 NODATA
        if let Some(ref adblock) = self.adblock_checker
            && adblock.check(ctx.clean_domain)
        {
            let blocked_response = match ctx.kind {
                AddressQueryKind::A => {
                    debug!("[ADBLOCK-A] {} -> 0.0.0.0", ctx.clean_domain);
                    build_a_response(ctx.query_msg, Ipv4Addr::new(0, 0, 0, 0), 60)
                }
                AddressQueryKind::Aaaa => {
                    debug!("[ADBLOCK-AAAA] {} -> ::", ctx.clean_domain);
                    build_aaaa_response(ctx.query_msg, Ipv6Addr::UNSPECIFIED, 60)
                }
                AddressQueryKind::Https => {
                    debug!("[ADBLOCK-HTTPS] {} -> NODATA", ctx.clean_domain);
                    build_nodata_response(ctx.query_msg)
                }
            };
            let _ = self.socket.send_to(&blocked_response, ctx.src).await;
            return blocked_response;
        }

        // 缓存检查
        if let Some(resp) = self
            .send_cached_response(
                ctx.clean_domain,
                ctx.kind.cache_qtype(),
                ctx.query_msg.id(),
                ctx.src,
                ctx.kind.tag("CACHE-HIT"),
            )
            .await
        {
            return resp;
        }

        // special suffix / force domestic / force foreign / gfwlist
        if let Some(resp) = self.forward_by_static_rules(&ctx).await {
            return resp;
        }

        // 普通域名：先查国内，根据 A/AAAA 各自规则判断是否使用国内结果
        debug!(
            "[{}] {} -> {:?}",
            ctx.kind.tag("DOMESTIC"),
            ctx.clean_domain,
            self.domestic_upstream
        );

        let domestic_resp =
            race_dns_query_with(ctx.request, &self.domestic_upstream, self.timeout).await;

        let use_domestic =
            self.should_use_domestic_response(ctx.kind, ctx.clean_domain, &domestic_resp);

        let (final_resp, chosen_tag, chosen_upstream) = if use_domestic {
            let resp = domestic_resp.expect("domestic_resp must be Some when use_domestic is true");
            (resp, ctx.kind.tag("DOMESTIC"), &self.domestic_upstream)
        } else {
            let resp = self
                .foreign_query(
                    ctx.request,
                    ctx.query_msg,
                    &self.foreign_upstream,
                    self.timeout,
                    ctx.clean_domain,
                )
                .await;
            (resp, ctx.kind.tag("FOREIGN"), &self.foreign_upstream)
        };

        debug_print_first_ip(&final_resp, chosen_tag, ctx.clean_domain, chosen_upstream);

        let _ = self.socket.send_to(&final_resp, ctx.src).await;
        self.cache_if_ok(&final_resp, ctx.clean_domain, ctx.kind.cache_qtype())
            .await;
        self.apply_mark_sites(&final_resp, ctx.clean_domain).await;
        final_resp
    }

    pub async fn send_cached_response(
        &self,
        domain: &str,
        qtype_num: u16,
        req_id: u16,
        src: SocketAddr,
        hit_tag: impl std::fmt::Display,
    ) -> Option<Vec<u8>> {
        let cache = self.cache.as_ref()?;

        let data = cache.get_response(domain, qtype_num, req_id).await?;

        debug!("[{}] {}", hit_tag, domain);

        let _ = self.socket.send_to(&data, src).await;

        Some(data)
    }

    pub async fn cache_response(
        &self,
        domain: &str,
        qtype_num: u16,
        response: &[u8],
        skip_tag: impl std::fmt::Display,
    ) {
        let Some(cache) = &self.cache else {
            return;
        };

        cache
            .put_response(domain, qtype_num, response, skip_tag)
            .await;
    }

    /// 并发向多个上游查询，第一个成功应答者胜出；
    /// 全部失败返回 SERVFAIL
    pub async fn race_upstreams_or_servfail(
        &self,
        request: &[u8],
        query: &Message,
        upstreams: &[SocketAddr],
    ) -> Vec<u8> {
        match race_dns_query_with(request, upstreams, self.timeout).await {
            Some(resp) => resp,
            None => build_servfail_response(query),
        }
    }

    pub async fn run(self: Arc<Self>) {
        let mut buf = [0u8; RECV_BUF_SIZE];

        struct Guard(Arc<DnsServer>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
            }
        }

        loop {
            let (len, src) = match self.socket.recv_from(&mut buf).await {
                Ok(v) => v,

                Err(e) => {
                    error!("recv_from error: {}", e);
                    sleep(RECV_ERROR_BACKOFF).await;
                    continue;
                }
            };

            let prev = self.in_flight.fetch_add(1, Ordering::Relaxed);
            if prev >= self.max_in_flight {
                self.in_flight.fetch_sub(1, Ordering::Relaxed);
                debug!("IN_FLIGHT full, dropping packet from {}", src);
                continue;
            }

            let request = buf[..len].to_vec();
            let server = self.clone();

            self.task_guard.spawn(|_| async move {
                let _guard = Guard(server.clone());
                let _ =
                    tokio::time::timeout(server.timeout * 3, server.handle_request(request, src))
                        .await;
            });
        }
    }

    pub async fn handle_request(&self, request: Vec<u8>, src: SocketAddr) {
        let started_at = Instant::now();

        let query_msg = match Message::from_vec(&request) {
            Ok(m) => m,

            Err(e) => {
                let elapsed_ms = started_at.elapsed().as_secs_f64() * 1000.0;

                error!(
                    "Failed to parse DNS request from {}: {}, cost={:.3}ms",
                    src, e, elapsed_ms
                );

                return;
            }
        };

        if query_msg.queries().len() != 1 {
            let servfail = build_servfail_response(&query_msg);
            let _ = self.socket.send_to(&servfail, src).await;

            let elapsed_ms = started_at.elapsed().as_secs_f64() * 1000.0;

            debug!(
                "[DONE] {} multi-query -> SERVFAIL, cost={:.3}ms",
                src, elapsed_ms
            );

            return;
        }

        let query = &query_msg.queries()[0];
        let qtype = query.query_type();
        let raw_domain = query.name().to_utf8().to_string();
        let clean_domain = canonical_domain(&raw_domain);

        let final_resp = match qtype {
            RecordType::A => {
                let ctx = RequestContext {
                    kind: AddressQueryKind::A,
                    request: &request,
                    query_msg: &query_msg,
                    clean_domain: &clean_domain,
                    src,
                };

                self.handle_address_request(ctx).await
            }

            RecordType::AAAA => {
                let ctx = RequestContext {
                    kind: AddressQueryKind::Aaaa,
                    request: &request,
                    query_msg: &query_msg,
                    clean_domain: &clean_domain,
                    src,
                };

                self.handle_address_request(ctx).await
            }

            RecordType::HTTPS => {
                let ctx = RequestContext {
                    kind: AddressQueryKind::Https,
                    request: &request,
                    query_msg: &query_msg,
                    clean_domain: &clean_domain,
                    src,
                };
                self.handle_address_request(ctx).await
            }

            _ => {
                let (upstreams, tag) = self.non_address_upstreams(&clean_domain);
                debug!(
                    "[{}] {} type={:?} -> {:?}",
                    tag, clean_domain, qtype, upstreams
                );

                let result = self
                    .forward_to_upstream(&request, &query_msg, upstreams, &src)
                    .await;
                let elapsed_ms = started_at.elapsed().as_secs_f64() * 1000.0;

                match result {
                    Ok(data) => {
                        // debug 关闭时不解析回包，避免给每次非地址查询白付解析与分配开销
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            let rcode = Message::from_vec(&data).ok().map(|m| m.response_code());
                            debug!(
                                "[DONE] {} type={:?} from={} cost={:.3}ms rcode={:?}",
                                clean_domain, qtype, src, elapsed_ms, rcode
                            );
                        }
                    }
                    Err(e) => {
                        warn!(
                            "[DONE] {} type={:?} from={} cost={:.3}ms send response failed: {}",
                            clean_domain, qtype, src, elapsed_ms, e
                        );
                    }
                }

                return;
            }
        };

        let elapsed_ms = started_at.elapsed().as_secs_f64() * 1000.0;

        // 提取第一个 IP 用于日志（走到这里 qtype 必为 A/AAAA/HTTPS）
        let first_ip = extract_answer_ips(&final_resp)
            .ok()
            .and_then(|ips| ips.into_iter().next());

        if let Some(ip) = first_ip {
            debug!(
                "[DONE] {} type={:?} from={} cost={:.3}ms ip={}",
                clean_domain, qtype, src, elapsed_ms, ip
            );
        } else {
            // 检查 RCODE：SERVFAIL 才告警，NoError/NXDOMAIN 是正常结果
            let rcode = Message::from_vec(&final_resp)
                .ok()
                .map(|m| m.response_code());
            match rcode {
                Some(ResponseCode::NoError) => {
                    debug!(
                        "[DONE] {} type={:?} from={} cost={:.3}ms (NODATA)",
                        clean_domain, qtype, src, elapsed_ms
                    );
                }
                Some(ResponseCode::NXDomain) => {
                    debug!(
                        "[DONE] {} type={:?} from={} cost={:.3}ms (NXDOMAIN)",
                        clean_domain, qtype, src, elapsed_ms
                    );
                }
                _ => {
                    warn!(
                        "[DONE] {} type={:?} from={} cost={:.3}ms (no answer, rcode={:?})",
                        clean_domain, qtype, src, elapsed_ms, rcode
                    );
                }
            }
        }
    }

    pub async fn forward_to_upstream(
        &self,
        request: &[u8],
        query: &Message,
        upstreams: &[SocketAddr],
        client: &SocketAddr,
    ) -> anyhow::Result<Vec<u8>> {
        let data = self
            .race_upstreams_or_servfail(request, query, upstreams)
            .await;

        self.socket.send_to(&data, client).await?;

        Ok(data)
    }

    pub fn is_domestic_country_ip(&self, ip: IpAddr) -> bool {
        let lookup_result = match self.mmdb.lookup(ip) {
            Ok(r) => r,
            Err(_) => return false,
        };

        let record = match lookup_result.decode::<MinimalMmdb<'_>>() {
            Ok(Some(r)) => r,
            _ => return false,
        };

        record
            .country
            .iso_code
            .map(|code| {
                self.domestic_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(code))
            })
            .unwrap_or(false)
    }

    pub fn should_use_domestic_https_response(
        &self,
        clean_domain: &str,
        domestic_resp: &Option<Vec<u8>>,
    ) -> bool {
        let Some(data) = domestic_resp else {
            debug!("[DOMESTIC-HTTPS-TIMEOUT] {clean_domain} -> foreign");
            return false;
        };

        // 解析不了说明我们看不懂这个应答（可能是较新的 RR 类型），
        // 客户端也许能——保留国内应答，与 hints 解析失败的处理保持一致
        let Ok(msg) = Message::from_vec(data) else {
            debug!("[DOMESTIC-HTTPS-PARSE-ERR] {clean_domain} keep (unparsable)");
            return true;
        };

        let hints = extract_answer_ips(data).unwrap_or_default();
        let keep = decide_domestic_https(msg.response_code(), &hints, |ip| {
            self.is_acceptable_https_hint(ip, clean_domain)
        });

        debug!(
            "[DOMESTIC-HTTPS-{}] {clean_domain} rcode={:?} hints={}",
            if keep { "KEEP" } else { "FOREIGN" },
            msg.response_code(),
            hints.len()
        );

        keep
    }

    /// HTTPS hints 里的单个地址是否可接受：先查污染表，再查归属地（v4/v6 都查）
    fn is_acceptable_https_hint(&self, ip: IpAddr, clean_domain: &str) -> bool {
        let polluted = match ip {
            IpAddr::V4(v4) => self
                .pollution_checker
                .as_ref()
                .is_some_and(|c| c.is_ipv4_polluted(&v4)),
            IpAddr::V6(v6) => self
                .pollution_checker
                .as_ref()
                .is_some_and(|c| c.is_ipv6_polluted(&v6)),
        };
        if polluted {
            debug!("[DOMESTIC-HTTPS-REJECT] {clean_domain} {ip} polluted -> foreign");
            return false;
        }
        if !self.is_domestic_country_ip(ip) {
            debug!("[DOMESTIC-HTTPS-REJECT] {clean_domain} {ip} not domestic -> foreign");
            return false;
        }
        true
    }

    /// 响应可缓存时写入缓存（正向与否定都走 `cache_effective_ttl`）
    async fn cache_if_ok(&self, resp: &[u8], domain: &str, qtype: u16) {
        if let Ok(msg) = Message::from_vec(resp) {
            self.cache_if_ok_msg(&msg, resp, domain, qtype).await;
        }
    }

    /// 同上，但接受已解析的 Message 避免重复解析
    async fn cache_if_ok_msg(&self, msg: &Message, resp: &[u8], domain: &str, qtype: u16) {
        let rcode = msg.response_code();
        if rcode != ResponseCode::NoError && rcode != ResponseCode::NXDomain {
            return;
        }

        if let Some(cache) = &self.cache
            && let Some(ttl) = cache_effective_ttl(msg)
        {
            cache.put_with_ttl(domain, qtype, resp, ttl).await;
        }
    }
}

pub async fn bind_listen_socket(addr: SocketAddr) -> anyhow::Result<UdpSocket> {
    match addr {
        SocketAddr::V4(_) => Ok(UdpSocket::bind(addr).await?),

        SocketAddr::V6(_) => {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            socket.set_reuse_port(true)?;
            socket.set_only_v6(false)?;
            socket.set_nonblocking(true)?;
            socket.bind(&addr.into())?;

            Ok(UdpSocket::from_std(socket.into())?)
        }
    }
}

pub fn parse_hosts<A: Clone + FromStr<Err = std::net::AddrParseError> + Eq + std::hash::Hash>(
    map: &HashMap<String, OneOrMany>,
) -> HashMap<String, Vec<A>> {
    map.iter()
        .map(|(k, v)| {
            let mut seen = HashSet::new();
            let addrs: Vec<A> =
                v.0.iter()
                    .map(|s| {
                        s.parse::<A>()
                            .unwrap_or_else(|e| panic!("invalid IP for {k}: {e}"))
                    })
                    .filter(|addr| seen.insert(addr.clone()))
                    .collect();

            (canonical_domain(k), addrs)
        })
        .collect()
}

pub fn parse_upstream(s: &str, field_name: &str) -> anyhow::Result<SocketAddr> {
    s.parse::<SocketAddr>()
        .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .with_context(|| format!("Invalid {}: {}", field_name, s))
}

/// 单点写法（字符串）与列表写法（字符串数组）都归一化为非空的 Vec，
/// 重复项去重，保持首次出现的顺序
pub fn parse_upstreams(
    one_or_many: &OneOrMany,
    field_name: &str,
) -> anyhow::Result<Vec<SocketAddr>> {
    let mut seen = HashSet::new();
    let addrs: Vec<SocketAddr> = one_or_many
        .0
        .iter()
        .map(|s| parse_upstream(s, field_name))
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .filter(|addr| seen.insert(*addr))
        .collect();

    if addrs.is_empty() {
        anyhow::bail!("{} cannot be empty", field_name);
    }

    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OneOrMany;
    use crate::pollution::{PollutionChecker, PollutionResult};
    use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
    use std::collections::{HashMap, HashSet};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    // ========== 请求级：ipv4_only_domains 必须早于 hosts 与缓存 ==========

    /// 手工构造一个最小 MMDB（221 字节）：1 个节点的搜索树，两条记录都指向
    /// `node_count` 表示"查不到"，因此任何 `lookup` 都返回未找到。
    ///
    /// 格式见 MaxMind DB 规范：搜索树 → 16 字节分隔符 → 数据段 → 元数据标记
    /// 与元数据。类型编码里 8 以上的类型（uint64、array 等）用控制字节 + 扩展
    /// 类型字节表示。
    fn minimal_mmdb() -> Vec<u8> {
        fn ctrl(ty: u8, size: u8) -> Vec<u8> {
            assert!(size < 29);
            if ty <= 7 {
                vec![(ty << 5) | size]
            } else {
                vec![size, ty - 7]
            }
        }
        fn utf8(s: &str) -> Vec<u8> {
            let mut out = ctrl(2, s.len() as u8);
            out.extend_from_slice(s.as_bytes());
            out
        }
        fn u16v(v: u16) -> Vec<u8> {
            let mut out = ctrl(5, 2);
            out.extend_from_slice(&v.to_be_bytes());
            out
        }
        fn u32v(v: u32) -> Vec<u8> {
            let mut out = ctrl(6, 4);
            out.extend_from_slice(&v.to_be_bytes());
            out
        }
        fn u64v(v: u64) -> Vec<u8> {
            let mut out = ctrl(9, 8);
            out.extend_from_slice(&v.to_be_bytes());
            out
        }
        fn map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
            let mut out = ctrl(7, pairs.len() as u8);
            for (k, v) in pairs {
                out.extend_from_slice(&utf8(k));
                out.extend_from_slice(v);
            }
            out
        }

        let mut blob = vec![0, 0, 1, 0, 0, 1]; // 搜索树：1 节点，record_size=24
        blob.extend_from_slice(&[0u8; 16]); // 数据段分隔符
        blob.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        blob.extend_from_slice(&map(&[
            ("node_count", u32v(1)),
            ("record_size", u16v(24)),
            ("ip_version", u16v(6)),
            ("database_type", utf8("Test")),
            ("languages", {
                let mut out = ctrl(11, 1);
                out.extend_from_slice(&utf8("en"));
                out
            }),
            ("binary_format_major_version", u16v(2)),
            ("binary_format_minor_version", u16v(0)),
            ("build_epoch", u64v(0)),
            ("description", map(&[("en", utf8("Test"))])),
        ]));
        blob
    }

    async fn test_server(
        enable_ipv6_aaaa: bool,
        upstream: SocketAddr,
        hosts_v4: Option<HashMap<String, Vec<Ipv4Addr>>>,
        hosts_v6: Option<HashMap<String, Vec<Ipv6Addr>>>,
        cache: Option<DnsCache>,
    ) -> Arc<DnsServer> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = vec![upstream];

        Arc::new(DnsServer {
            socket,
            special_upstream: None,
            domestic_upstream: upstream.clone(),
            foreign_upstream: upstream,
            mmdb: Reader::from_source(minimal_mmdb()).unwrap(),
            special_suffixes: None,
            cache,
            timeout: Duration::from_millis(50),
            enable_ipv6_aaaa,
            gfw_checker: None,
            force_foreign: None,
            force_domestic: None,
            hosts_v4,
            hosts_v6,
            mark_sites: None,
            adblock_checker: None,
            domestic_countries: vec!["CN".to_string()],
            pollution_checker: None,
            task_guard: Arc::new(TaskGuard::new()),
            trust_domestic_nodata_reply: false,
            max_in_flight: 16,
            ipv4_only_domains: DomainList::new(["example.com".to_string()]),
            in_flight: AtomicUsize::new(0),
        })
    }

    async fn ask(server: &DnsServer, name: &str, qtype: RecordType) -> Message {
        let mut query = Message::new();
        query.set_id(0x1234);
        query.set_recursion_desired(true);
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        let request = query.to_vec().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();
        let clean_domain = crate::domain_utils::canonical_domain(name);

        let ctx = RequestContext {
            kind: match qtype {
                RecordType::A => AddressQueryKind::A,
                RecordType::AAAA => AddressQueryKind::Aaaa,
                _ => AddressQueryKind::Https,
            },
            request: &request,
            query_msg: &query,
            clean_domain: &clean_domain,
            src,
        };

        let returned = server.handle_address_request(ctx).await;

        // 必须从套接字读回真实应答：只断言返回值的话，误删 send_to 也测不出来
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .expect("客户端必须收到应答，不能只有返回值")
            .unwrap();
        assert_eq!(&buf[..len], &returned[..], "发给客户端的报文应与返回值一致");

        Message::from_vec(&buf[..len]).unwrap()
    }

    fn https_response_with_hints() -> Vec<u8> {
        let mut query = Message::new();
        query.add_query(Query::query(
            Name::from_ascii("cached.example.com").unwrap(),
            RecordType::HTTPS,
        ));
        crate::dns_utils::build_https_response(
            &query,
            vec![Ipv4Addr::new(1, 2, 3, 4)],
            vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
            300,
        )
    }

    #[tokio::test]
    async fn test_ipv4_only_precedes_hosts_and_cache() {
        let mut hosts_v4 = HashMap::new();
        hosts_v4.insert("example.com".to_string(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
        let mut hosts_v6 = HashMap::new();
        hosts_v6.insert(
            "example.com".to_string(),
            vec![Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
        );

        // 缓存放另一个同样命中名单、但没有 hosts 条目的域名上：否则 hosts 会先
        // 拦住请求，缓存那一步根本走不到，也就测不出名单是否早于缓存
        let cache = DnsCache::new(std::num::NonZeroUsize::new(8).unwrap());
        cache
            .put_with_ttl(
                "cached.example.com",
                crate::dns_utils::DNS_TYPE_HTTPS,
                &https_response_with_hints(),
                300,
            )
            .await;

        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let server = test_server(
            true,
            upstream_addr,
            Some(hosts_v4),
            Some(hosts_v6),
            Some(cache),
        )
        .await;

        // hosts 与缓存两条路径都不能盖过名单
        for (name, qtype) in [
            ("example.com", RecordType::AAAA),
            ("example.com", RecordType::HTTPS),
            ("cached.example.com", RecordType::HTTPS),
        ] {
            let resp = ask(&server, name, qtype).await;
            assert_eq!(resp.response_code(), ResponseCode::NoError);
            assert!(
                resp.answers().is_empty(),
                "{name} {qtype:?} 必须返回空应答，而不是 hosts 的地址或缓存里的 hints"
            );
        }

        // A 查询必须照旧，走 hosts 拿到配置的 IPv4
        let resp = ask(&server, "example.com", RecordType::A).await;
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(
            resp.answers()[0].data().and_then(|d| d.ip_addr()),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );

        // 全程不应有任何上游查询
        let mut buf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), upstream.recv_from(&mut buf))
                .await
                .is_err(),
            "命中名单的查询不应发往上游"
        );
    }

    /// `enable_ipv6_aaaa = false` 时，名单里的 HTTPS 仍必须被压成 NODATA。
    ///
    /// README 明确承诺了这个组合，但全局 AAAA 开关只挡 AAAA 查询；把 HTTPS 抑制
    /// 误挪到那个开关之后，只有本用例会失败。
    #[tokio::test]
    async fn test_ipv4_only_https_suppressed_with_aaaa_globally_disabled() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let server = test_server(false, upstream_addr, None, None, None).await;

        for (name, qtype) in [
            ("example.com", RecordType::AAAA),
            ("example.com", RecordType::HTTPS),
            ("www.example.com", RecordType::HTTPS),
        ] {
            let resp = ask(&server, name, qtype).await;
            assert_eq!(resp.response_code(), ResponseCode::NoError);
            assert!(
                resp.answers().is_empty(),
                "{name} {qtype:?} 必须返回空应答：全局关 AAAA 不能让 HTTPS 漏出去"
            );
        }

        let mut buf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), upstream.recv_from(&mut buf))
                .await
                .is_err(),
            "命中名单的查询不应发往上游"
        );

        // 对照：名单外的域名照旧走上游，证明上面的静默不是 mock 本身收不到包
        let resp = ask(&server, "example.net", RecordType::HTTPS).await;
        assert_eq!(
            resp.response_code(),
            ResponseCode::ServFail,
            "名单外域名的 HTTPS 应照常走上游（mock 不回包，因此是 SERVFAIL 而非 NODATA）"
        );
        tokio::time::timeout(Duration::from_millis(200), upstream.recv_from(&mut buf))
            .await
            .expect("名单外域名的 HTTPS 查询必须到达上游")
            .unwrap();
    }

    // ========== is_ipv4_only ==========

    fn ipv4_only_list(domains: &[&str]) -> Option<DomainList> {
        DomainList::new(domains.iter().map(|d| d.to_string()))
    }

    #[test]
    fn test_is_ipv4_only_listed_domain() {
        let list = ipv4_only_list(&["example.com"]);
        assert!(is_ipv4_only(AddressQueryKind::Aaaa, "example.com", &list));
        assert!(is_ipv4_only(AddressQueryKind::Https, "example.com", &list));
    }

    #[test]
    fn test_is_ipv4_only_keeps_a() {
        let list = ipv4_only_list(&["example.com"]);
        assert!(
            !is_ipv4_only(AddressQueryKind::A, "example.com", &list),
            "A 查询必须原样放行"
        );
    }

    #[test]
    fn test_is_ipv4_only_unlisted_domain() {
        let list = ipv4_only_list(&["example.com"]);
        assert!(!is_ipv4_only(AddressQueryKind::Aaaa, "example.net", &list));
        assert!(!is_ipv4_only(AddressQueryKind::Https, "example.net", &list));
    }

    #[test]
    fn test_is_ipv4_only_empty_list() {
        assert!(!is_ipv4_only(AddressQueryKind::Aaaa, "example.com", &None));
        // 空列表在构建期就归成 None，这里再确认一次「有值但不含」也不命中
        let empty = ipv4_only_list(&["other.com"]);
        assert!(!is_ipv4_only(AddressQueryKind::Aaaa, "example.com", &empty));
    }

    #[test]
    fn test_is_ipv4_only_subdomain_matches() {
        let list = ipv4_only_list(&["example.com"]);
        assert!(is_ipv4_only(
            AddressQueryKind::Https,
            "www.example.com",
            &list
        ));
    }

    #[test]
    fn test_is_ipv4_only_no_false_suffix_match() {
        let list = ipv4_only_list(&["example.com"]);
        assert!(
            !is_ipv4_only(AddressQueryKind::Https, "notexample.com", &list),
            "badexample.com 不能被 example.com 误伤"
        );
    }

    // ========== 非地址类查询的分流 ==========

    /// 原样回包并把 QR 置位的 UDP 上游（任何 qtype 都能被 classify_answer 接受）
    async fn spawn_echo_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_SIZE];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, Ordering::SeqCst);
                if len < 12 {
                    continue;
                }
                let mut resp = buf[..len].to_vec();
                resp[2] |= 0x80;
                let _ = socket.send_to(&resp, peer).await;
            }
        });
        (addr, hits)
    }

    async fn send_non_address_query(server: &DnsServer, name: &str, qtype: RecordType) -> Message {
        let mut query = Message::new();
        query.set_id(0x4321);
        query.set_recursion_desired(true);
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        let request = query.to_vec().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();
        server.handle_request(request, src).await;

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .expect("非地址查询必须收到应答")
            .unwrap();
        Message::from_vec(&buf[..len]).unwrap()
    }

    #[tokio::test]
    async fn test_non_address_queries_follow_static_rules() {
        let (domestic, domestic_hits) = spawn_echo_upstream().await;
        let (foreign, foreign_hits) = spawn_echo_upstream().await;
        let (special, special_hits) = spawn_echo_upstream().await;

        let mut server = test_server(false, domestic, None, None, None).await;
        {
            let s = Arc::get_mut(&mut server).unwrap();
            s.domestic_upstream = vec![domestic];
            s.foreign_upstream = vec![foreign];
            s.special_upstream = Some(vec![special]);
            s.special_suffixes = DomainList::new(["special.example".to_string()]);
            s.force_domestic = DomainList::new(["domestic.example".to_string()]);
            s.force_foreign = DomainList::new(["foreign.example".to_string()]);
            s.gfw_checker =
                Some(BloomDomainChecker::new(&["gfw.example".to_string()], 0.001).unwrap());
        }

        // gfw_checker 是布隆过滤器（有误判概率），对照组域名需先确认不被布隆误判，
        // 否则约 1% 概率 plain.example 会误判走国外导致本测试随机失败
        let plain_name = {
            let gfw = server.gfw_checker.as_ref().unwrap();
            (0..10_000)
                .map(|i| format!("plain-{i}.example"))
                .find(|candidate| !gfw.check(candidate))
                .expect("10,000 个候选里至少有一个不被布隆误判")
        };

        for (name, expected_hits) in [
            ("special.example", (0, 0, 1)),
            ("domestic.example", (1, 0, 0)),
            ("foreign.example", (0, 1, 0)),
            ("gfw.example", (0, 1, 0)),
            (plain_name.as_str(), (1, 0, 0)),
        ] {
            let before = (
                domestic_hits.load(Ordering::SeqCst),
                foreign_hits.load(Ordering::SeqCst),
                special_hits.load(Ordering::SeqCst),
            );
            let resp = send_non_address_query(&server, name, RecordType::TXT).await;
            assert_eq!(resp.response_code(), ResponseCode::NoError, "{name}");
            let after = (
                domestic_hits.load(Ordering::SeqCst) - before.0,
                foreign_hits.load(Ordering::SeqCst) - before.1,
                special_hits.load(Ordering::SeqCst) - before.2,
            );
            assert_eq!(after, expected_hits, "{name} 走向了错误的上游");
        }
    }

    /// 捕获 tracing 输出的共享内存 sink；每次事件用独立缓冲，flush 时整行原子写入。
    /// 不能直接让每次 write() 加锁写共享 Vec：`write_fmt` 一条事件分多次 write，并行线程会插进中间拆散行。
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    struct LogEventWriter {
        sink: LogBuffer,
        buf: Vec<u8>,
    }

    impl std::io::Write for LogEventWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if !self.buf.is_empty() {
                self.sink.0.lock().unwrap().extend_from_slice(&self.buf);
                self.buf.clear();
            }
            Ok(())
        }
    }

    impl Drop for LogEventWriter {
        fn drop(&mut self) {
            let _ = std::io::Write::flush(self);
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogEventWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogEventWriter {
                sink: self.clone(),
                buf: Vec::new(),
            }
        }
    }

    /// 进程内共享一个全局测试订阅者，**只初始化一次**（用 `set_global_default`，不反复 `set_default`）。
    /// 原因：`set_default` 及 `DefaultGuard` drop 会全局重建 tracing 的 callsite interest 缓存，
    /// 而并行的其他测试线程在无订阅者上下文里调用 `debug!` 会把对应 callsite 缓存成 `never`，
    /// 导致测试线程后续日志被宏直接短路（实测全套并行时丢行率约 10%~40%）。
    /// 全局订阅者只装一次则缓存只建一次不再变；各测试用唯一域名过滤属于自己的日志行。
    fn global_test_logs() -> &'static LogBuffer {
        static GLOBAL_LOGS: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();
        GLOBAL_LOGS.get_or_init(|| {
            let logs = LogBuffer::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_writer(logs.clone())
                .finish();
            tracing::dispatcher::set_global_default(subscriber.into())
                .expect("测试进程内只允许初始化一次全局 tracing 订阅者");
            logs
        })
    }

    fn unique_log_domain(prefix: &str) -> String {
        format!(
            "{prefix}-{}.example",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }

    fn logs_for_domain(domain: &str) -> String {
        let raw = global_test_logs().0.lock().unwrap();
        String::from_utf8_lossy(&raw)
            .lines()
            .filter(|line| line.contains(domain))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn test_non_address_send_failure_logs_warn() {
        let domain = unique_log_domain("mx-fail");
        global_test_logs();
        let (domestic, _) = spawn_echo_upstream().await;
        let server = test_server(false, domestic, None, None, None).await;

        let mut query = Message::new();
        query.set_id(0x2222);
        query.add_query(Query::query(
            Name::from_ascii(&domain).unwrap(),
            RecordType::TXT,
        ));
        let request = query.to_vec().unwrap();

        // test_server 监听 IPv4 socket，向 IPv6 地址 send_to 会立即返回地址族错误
        let unreachable_client: SocketAddr = "[::1]:12345".parse().unwrap();
        server.handle_request(request, unreachable_client).await;

        let text = logs_for_domain(&domain);
        assert!(
            text.contains("WARN") && text.contains("send response failed"),
            "向客户端回包失败必须打 WARN 日志，实际日志:\n{text}"
        );
        assert!(
            text.contains(&unreachable_client.to_string()),
            "失败日志应包含目标客户端地址，实际日志:\n{text}"
        );
    }

    #[tokio::test]
    async fn test_non_address_done_log_reports_rcode() {
        let domain = unique_log_domain("txt-ok");
        global_test_logs();
        let (domestic, _) = spawn_echo_upstream().await;
        let server = test_server(false, domestic, None, None, None).await;

        let mut query = Message::new();
        query.set_id(0x3333);
        query.add_query(Query::query(
            Name::from_ascii(&domain).unwrap(),
            RecordType::TXT,
        ));
        let request = query.to_vec().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();
        server.handle_request(request, src).await;

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .expect("非地址查询应收到应答")
            .unwrap();
        let resp = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);

        let text = logs_for_domain(&domain);
        assert!(
            text.contains("[DONE]") && text.contains("rcode=Some(NoError)"),
            "[DONE] 日志应打印真实 rcode，实际日志:\n{text}"
        );
        assert!(
            !text.contains("non-A/AAAA response") && !text.contains("WARN"),
            "成功路径不应再打 non-A/AAAA response 或 WARN，实际日志:\n{text}"
        );
    }

    #[tokio::test]
    async fn test_cache_if_ok_msg_caches_nxdomain() {
        use hickory_proto::rr::rdata::SOA;

        let cache = DnsCache::new(std::num::NonZeroUsize::new(16).unwrap());
        let server = test_server(
            false,
            "127.0.0.1:9".parse().unwrap(),
            None,
            None,
            Some(cache),
        )
        .await;

        let mut msg = Message::new();
        msg.set_id(0x1111);
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NXDomain);
        let name = Name::from_ascii("nx.example").unwrap();
        msg.add_query(Query::query(name.clone(), RecordType::A));
        msg.add_name_server(Record::from_rdata(
            name,
            300,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example").unwrap(),
                Name::from_ascii("admin.example").unwrap(),
                1,
                7200,
                3600,
                86400,
                30,
            )),
        ));
        let resp = msg.to_vec().unwrap();

        server.cache_if_ok_msg(&msg, &resp, "nx.example", 1).await;

        assert!(
            server
                .cache
                .as_ref()
                .unwrap()
                .get_response("nx.example", 1, 0x2222)
                .await
                .is_some(),
            "上游返回的 NXDOMAIN 应写入否定缓存"
        );

        // 同样是带 SOA 的应答，SERVFAIL 不能被缓存
        let mut servfail = msg;
        servfail.set_response_code(ResponseCode::ServFail);
        let servfail_resp = servfail.to_vec().unwrap();
        server
            .cache_if_ok_msg(&servfail, &servfail_resp, "err.example", 1)
            .await;
        assert!(
            server
                .cache
                .as_ref()
                .unwrap()
                .get_response("err.example", 1, 0x3333)
                .await
                .is_none(),
            "SERVFAIL 不应写入缓存"
        );
    }

    /// 端到端：上游回带 SOA 的 NXDOMAIN 时，第一次查询后应进入否定缓存，
    /// 第二次同域名同类型查询不再打上游
    #[tokio::test]
    async fn test_upstream_nxdomain_is_negatively_cached_end_to_end() {
        use hickory_proto::rr::rdata::SOA;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_SIZE];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, Ordering::SeqCst);
                let Ok(mut msg) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                msg.set_message_type(MessageType::Response);
                msg.set_response_code(ResponseCode::NXDomain);
                let name = msg.query().unwrap().name().clone();
                msg.add_name_server(Record::from_rdata(
                    name,
                    300,
                    RData::SOA(SOA::new(
                        Name::from_ascii("ns.example").unwrap(),
                        Name::from_ascii("admin.example").unwrap(),
                        1,
                        7200,
                        3600,
                        86400,
                        30,
                    )),
                ));
                let _ = socket.send_to(&msg.to_vec().unwrap(), peer).await;
            }
        });

        let cache = DnsCache::new(std::num::NonZeroUsize::new(16).unwrap());
        let server = test_server(false, upstream_addr, None, None, Some(cache)).await;

        let first = ask(&server, "missing.example", RecordType::A).await;
        assert_eq!(first.response_code(), ResponseCode::NXDomain);
        let after_first = hits.load(Ordering::SeqCst);
        assert!(after_first >= 1, "第一次查询应到达上游");

        let second = ask(&server, "missing.example", RecordType::A).await;
        assert_eq!(second.response_code(), ResponseCode::NXDomain);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            after_first,
            "第二次查询应命中否定缓存，不再打上游"
        );
    }

    /// nft 打标卡住（信号量耗尽）时，客户端必须已经拿到应答，不能被拖住
    #[tokio::test]
    async fn test_response_is_sent_before_nft_semaphore_wait() {
        use crate::mark_sites::MarkRule;

        let upstream = spawn_mock_upstream(ok_packet(), Duration::ZERO).await;
        let mut server = test_server(false, upstream, None, None, None).await;
        {
            let s = Arc::get_mut(&mut server).unwrap();
            s.timeout = Duration::from_secs(1);
            s.mark_sites = Some(MarkSites {
                groups: vec![MarkGroup {
                    nft_table: "tsubamegaeshi_test".to_string(),
                    rules: vec![MarkRule {
                        pattern: "example.com".to_string(),
                    }],
                }],
            });
        }

        // 占满 4 个 nft 信号量名额，模拟 nft 卡住
        let mut permits = Vec::new();
        for _ in 0..4 {
            permits.push(
                tokio::time::timeout(Duration::from_secs(1), NFT_SEM.acquire())
                    .await
                    .expect("测试不应与其他 nft 使用者竞争")
                    .unwrap(),
            );
        }

        let mut query = Message::new();
        query.set_id(0x5555);
        query.add_query(Query::query(
            Name::from_ascii("example.com").unwrap(),
            RecordType::A,
        ));
        let request = query.to_vec().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();
        let task = tokio::spawn({
            let server = Arc::clone(&server);
            async move { server.handle_request(request, src).await }
        });

        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf))
            .await
            .expect("nft 信号量被占满时，应答仍应立即发出")
            .unwrap();
        let resp = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);

        task.abort();
        drop(permits);
    }

    // ========== parse_hosts ==========

    #[test]
    fn test_parse_hosts_ipv4_single() {
        let mut map = HashMap::new();
        map.insert(
            "Example.COM".to_string(),
            OneOrMany(vec!["1.2.3.4".to_string()]),
        );
        let result = parse_hosts::<Ipv4Addr>(&map);
        assert_eq!(
            result.get("example.com"),
            Some(&vec![Ipv4Addr::new(1, 2, 3, 4)])
        );
    }

    #[test]
    fn test_parse_hosts_ipv4_multi() {
        let mut map = HashMap::new();
        map.insert(
            "multi.example.com".to_string(),
            OneOrMany(vec![
                "1.2.3.4".to_string(),
                "5.6.7.8".to_string(),
                "9.10.11.12".to_string(),
            ]),
        );
        let result = parse_hosts::<Ipv4Addr>(&map);
        assert_eq!(
            result.get("multi.example.com"),
            Some(&vec![
                Ipv4Addr::new(1, 2, 3, 4),
                Ipv4Addr::new(5, 6, 7, 8),
                Ipv4Addr::new(9, 10, 11, 12),
            ])
        );
    }

    #[test]
    fn test_parse_hosts_ipv6_multi() {
        let mut map = HashMap::new();
        map.insert(
            "dual.example.com".to_string(),
            OneOrMany(vec!["::1".to_string(), "fe80::1".to_string()]),
        );
        let result = parse_hosts::<Ipv6Addr>(&map);
        assert_eq!(
            result.get("dual.example.com"),
            Some(&vec![
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            ])
        );
    }

    #[test]
    fn test_parse_hosts_dedup() {
        let mut map = HashMap::new();
        map.insert(
            "dup.example.com".to_string(),
            OneOrMany(vec![
                "1.2.3.4".to_string(),
                "5.6.7.8".to_string(),
                "1.2.3.4".to_string(),
            ]),
        );
        let result = parse_hosts::<Ipv4Addr>(&map);
        let addrs = result.get("dup.example.com").unwrap();
        // 去重后保持首次出现顺序
        assert_eq!(
            addrs,
            &vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)]
        );
    }

    #[test]
    fn test_parse_hosts_key_normalization() {
        let mut map = HashMap::new();
        map.insert(
            ".Test.ORG.".to_string(),
            OneOrMany(vec!["1.2.3.4".to_string()]),
        );
        let result = parse_hosts::<Ipv4Addr>(&map);
        assert!(result.contains_key("test.org"));
        assert!(!result.contains_key(".Test.ORG."));
    }

    #[test]
    #[should_panic(expected = "invalid IP for bad.example.com")]
    fn test_parse_hosts_invalid_ip_panics() {
        let mut map = HashMap::new();
        map.insert(
            "bad.example.com".to_string(),
            OneOrMany(vec!["not-an-ip".to_string()]),
        );
        let _: HashMap<String, Vec<Ipv4Addr>> = parse_hosts(&map);
    }

    // ========== parse_upstream ==========

    #[test]
    fn test_parse_upstream_ipv4_with_port() {
        let result = parse_upstream("8.8.8.8:53", "test").unwrap();
        assert_eq!(
            result,
            SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 53)
        );
    }

    #[test]
    fn test_parse_upstream_ipv4_without_port() {
        let result = parse_upstream("8.8.8.8", "test").unwrap();
        assert_eq!(
            result,
            SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 53)
        );
    }

    #[test]
    fn test_parse_upstream_ipv6_with_port() {
        let result = parse_upstream("[2001:4860:4860::8888]:53", "test").unwrap();
        assert_eq!(
            result,
            SocketAddr::new(
                Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into(),
                53
            )
        );
    }

    #[test]
    fn test_parse_upstream_ipv6_without_port() {
        let result = parse_upstream("2001:4860:4860::8888", "test").unwrap();
        assert_eq!(
            result,
            SocketAddr::new(
                Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into(),
                53
            )
        );
    }

    #[test]
    fn test_parse_upstream_invalid() {
        let result = parse_upstream("not-a-host", "test");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_upstream_invalid_ipv6_no_brackets_with_port() {
        // "2001::1:53" 会被解析为 IPv6 + 端口 53，但 IPv6 里含 :53 是合法的地址部分
        // 实际上 "2001::1:53" 作为 SocketAddr::from_str 会成功（IPv6 地址 2001::1:53）
        // 但 parse_upstream 会先尝试 s.parse::<SocketAddr>()，这能解析
        // 所以这里测一个明确非法的
        let result = parse_upstream(":::53", "test");
        assert!(result.is_err());
    }

    // ========== parse_upstreams ==========

    #[test]
    fn test_parse_upstreams_single_compat() {
        let result = parse_upstreams(&OneOrMany(vec!["8.8.8.8".to_string()]), "test").unwrap();
        assert_eq!(
            result,
            vec![SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 53)]
        );
    }

    #[test]
    fn test_parse_upstreams_list() {
        let result = parse_upstreams(
            &OneOrMany(vec![
                "223.5.5.5".to_string(),
                "8.8.8.8:5353".to_string(),
                "[2001:4860:4860::8888]:53".to_string(),
            ]),
            "test",
        )
        .unwrap();
        assert_eq!(
            result,
            vec![
                SocketAddr::new(Ipv4Addr::new(223, 5, 5, 5).into(), 53),
                SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 5353),
                SocketAddr::new(
                    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into(),
                    53
                ),
            ]
        );
    }

    #[test]
    fn test_parse_upstreams_dedup() {
        let result = parse_upstreams(
            &OneOrMany(vec![
                "8.8.8.8".to_string(),
                "8.8.8.8:53".to_string(),
                "1.1.1.1".to_string(),
            ]),
            "test",
        )
        .unwrap();
        assert_eq!(
            result,
            vec![
                SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 53),
                SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 53),
            ]
        );
    }

    #[test]
    fn test_parse_upstreams_empty_rejected() {
        assert!(parse_upstreams(&OneOrMany(vec![]), "test").is_err());
    }

    #[test]
    fn test_parse_upstreams_invalid_entry_rejected() {
        let result = parse_upstreams(
            &OneOrMany(vec!["8.8.8.8".to_string(), "not-a-host".to_string()]),
            "test",
        );
        assert!(result.is_err());
    }

    // ========== race_queries ==========

    type BoxedQuery = (SocketAddr, Pin<Box<dyn Future<Output = Option<Vec<u8>>>>>);

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::new(127, 0, 0, last).into(), 53)
    }

    /// 与 a_query() 完全对应的合法 A 应答（ID / 问题段一致）
    fn a_answer(ip: Ipv4Addr) -> Vec<u8> {
        build_a_response(&a_query(), ip, 60)
    }

    /// 把包延迟 delay 后返回的竞速候选
    fn delayed(packet: Vec<u8>, delay: Duration) -> Pin<Box<dyn Future<Output = Option<Vec<u8>>>>> {
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Some(packet)
        })
    }

    /// 与 a_query() 同 ID 但内容畸形的包（截断报文）
    fn malformed_same_id() -> Vec<u8> {
        let mut pkt = a_query().to_vec().unwrap();
        pkt.truncate(15);
        pkt
    }

    #[tokio::test]
    async fn test_race_queries_empty_returns_none() {
        let futs: Vec<(SocketAddr, std::future::Ready<Option<Vec<u8>>>)> = Vec::new();
        assert!(
            race_queries(&a_query().to_vec().unwrap(), futs)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_race_queries_first_success_wins_even_after_failures() {
        let request = a_query().to_vec().unwrap();
        let answer = a_answer(Ipv4Addr::new(1, 2, 3, 4));

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), Box::pin(async { None })),
            (addr(2), delayed(answer.clone(), Duration::from_millis(30))),
        ];

        // 先失败者不能让竞速提前结束，必须等成功者返回
        assert_eq!(race_queries(&request, futs).await, Some(answer));
    }

    #[tokio::test]
    async fn test_race_queries_all_fail_returns_none() {
        let futs: Vec<BoxedQuery> = vec![
            (addr(1), Box::pin(async { None })),
            (addr(2), Box::pin(async { None })),
        ];
        assert!(
            race_queries(&a_query().to_vec().unwrap(), futs)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_race_queries_fastest_success_wins() {
        let request = a_query().to_vec().unwrap();
        let fast_answer = a_answer(Ipv4Addr::new(2, 2, 2, 2));
        let slow_answer = a_answer(Ipv4Addr::new(3, 3, 3, 3));

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), delayed(slow_answer, Duration::from_secs(30))),
            (
                addr(2),
                delayed(fast_answer.clone(), Duration::from_millis(5)),
            ),
        ];

        // 慢的 30s 请求不应该拖慢整体
        let started = Instant::now();
        assert_eq!(race_queries(&request, futs).await, Some(fast_answer));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    // ========== 应答资格判定（软失败 / 畸形包不判胜） ==========

    fn a_query() -> Message {
        let mut msg = Message::new();
        msg.set_id(4321);
        msg.add_query(Query::query(
            Name::from_ascii("example.com").unwrap(),
            RecordType::A,
        ));
        msg
    }

    fn aaaa_query() -> Message {
        let mut msg = Message::new();
        msg.set_id(4321);
        msg.add_query(Query::query(
            Name::from_ascii("example.com").unwrap(),
            RecordType::AAAA,
        ));
        msg
    }

    fn servfail_packet() -> Vec<u8> {
        build_servfail_response(&a_query())
    }

    fn refused_packet() -> Vec<u8> {
        let mut msg = a_query();
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::Refused);
        msg.to_vec().unwrap()
    }

    fn ok_packet() -> Vec<u8> {
        a_answer(Ipv4Addr::new(93, 184, 216, 34))
    }

    /// ID / QNAME / QTYPE 都与 a_query() 一致，但 QCLASS=CH 的"应答"
    fn wrong_class_answer() -> Vec<u8> {
        let mut query = Message::new();
        query.set_id(4321);
        let mut q = Query::query(Name::from_ascii("example.com").unwrap(), RecordType::A);
        q.set_query_class(DNSClass::CH);
        query.add_query(q);

        build_a_response(&query, Ipv4Addr::new(1, 1, 1, 1), 60)
    }

    /// ID 对不上的 SERVFAIL
    fn servfail_wrong_id() -> Vec<u8> {
        let mut query = a_query();
        query.set_id(999);
        build_servfail_response(&query)
    }

    /// 问题段对不上的 SERVFAIL
    fn servfail_wrong_question() -> Vec<u8> {
        let mut query = Message::new();
        query.set_id(4321);
        query.add_query(Query::query(
            Name::from_ascii("evil.example.net").unwrap(),
            RecordType::A,
        ));
        build_servfail_response(&query)
    }

    #[test]
    fn test_classify_answer_usable() {
        let request = a_query().to_vec().unwrap();
        assert_eq!(classify_answer(&request, &ok_packet()), RaceVerdict::Usable);
        // NXDOMAIN 是权威正常答案，有资格胜出
        let mut nx = a_query();
        nx.set_message_type(MessageType::Response);
        nx.set_response_code(ResponseCode::NXDomain);
        assert_eq!(
            classify_answer(&request, &nx.to_vec().unwrap()),
            RaceVerdict::Usable
        );
    }

    #[test]
    fn test_classify_answer_soft_failure() {
        let request = a_query().to_vec().unwrap();
        assert_eq!(
            classify_answer(&request, &servfail_packet()),
            RaceVerdict::SoftFailure
        );
        assert_eq!(
            classify_answer(&request, &refused_packet()),
            RaceVerdict::SoftFailure
        );
    }

    #[test]
    fn test_classify_answer_mismatched_soft_failure_is_irrelevant() {
        let request = a_query().to_vec().unwrap();

        // 关联性校验先于 RCODE 分类：ID / 问题段对不上的 SERVFAIL 不是"这个上游的软失败"，
        // 而是无关报文——既不判胜，也不能当兜底
        assert_eq!(
            classify_answer(&request, &servfail_wrong_id()),
            RaceVerdict::Irrelevant
        );
        assert_eq!(
            classify_answer(&request, &servfail_wrong_question()),
            RaceVerdict::Irrelevant
        );
    }

    #[test]
    fn test_classify_answer_unusable() {
        let request = a_query().to_vec().unwrap();

        // 无法解析的包
        assert_eq!(
            classify_answer(&request, &[0u8, 1, 2, 3]),
            RaceVerdict::Unusable
        );
        assert_eq!(classify_answer(&request, &[]), RaceVerdict::Unusable);

        // 同 ID 但被截断的应答
        assert_eq!(
            classify_answer(&request, &malformed_same_id()),
            RaceVerdict::Unusable
        );

        // 不是应答（把请求原样发回来）
        assert_eq!(classify_answer(&request, &request), RaceVerdict::Unusable);
    }

    /// 与请求无关的报文（ID / 问题段不符）单独归为 Irrelevant：
    /// 它不会被转发，也不会成为兜底结果
    #[test]
    fn test_classify_answer_extra_question_is_irrelevant() {
        let request = a_query().to_vec().unwrap();

        // 首项与请求完全一致，但应答多带一个问题
        let mut resp = a_query();
        resp.set_message_type(MessageType::Response);
        resp.set_response_code(ResponseCode::NoError);
        let mut answer = Record::new();
        answer.set_name(Name::from_ascii("example.com").unwrap());
        answer.set_record_type(RecordType::A);
        answer.set_ttl(60);
        answer.set_data(Some(RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            1, 2, 3, 4,
        )))));
        resp.add_answer(answer);
        resp.add_query(Query::query(
            Name::from_ascii("evil.example.net").unwrap(),
            RecordType::A,
        ));

        assert_eq!(
            classify_answer(&request, &resp.to_vec().unwrap()),
            RaceVerdict::Irrelevant
        );
    }

    #[test]
    fn test_classify_answer_irrelevant() {
        let request = a_query().to_vec().unwrap();

        // ID 对不上
        let mut other_id = a_query();
        other_id.set_id(99);
        assert_eq!(
            classify_answer(
                &request,
                &build_a_response(&other_id, Ipv4Addr::new(1, 1, 1, 1), 60)
            ),
            RaceVerdict::Irrelevant
        );

        // 问题段与请求不符（答的是别的域名）
        let mut other_q = Message::new();
        other_q.set_id(4321);
        other_q.add_query(Query::query(
            Name::from_ascii("evil.example.net").unwrap(),
            RecordType::A,
        ));
        assert_eq!(
            classify_answer(
                &request,
                &build_a_response(&other_q, Ipv4Addr::new(1, 1, 1, 1), 60)
            ),
            RaceVerdict::Irrelevant
        );

        // QTYPE 不符
        let aaaa_answer = build_aaaa_response(
            &aaaa_query(),
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111),
            60,
        );
        assert_eq!(
            classify_answer(&request, &aaaa_answer),
            RaceVerdict::Irrelevant
        );

        // QCLASS 不符（QNAME/QTYPE 都一致）
        assert_eq!(
            classify_answer(&request, &wrong_class_answer()),
            RaceVerdict::Irrelevant
        );
    }

    #[tokio::test]
    async fn test_race_queries_servfail_does_not_beat_later_clean_answer() {
        let request = a_query().to_vec().unwrap();
        let ok = ok_packet();

        let futs: Vec<BoxedQuery> = vec![
            (
                addr(1),
                delayed(servfail_packet(), Duration::from_millis(5)),
            ),
            (addr(2), delayed(ok.clone(), Duration::from_millis(50))),
        ];

        // 快速 SERVFAIL 不能杀掉稍后返回正常答案的上游
        assert_eq!(race_queries(&request, futs).await, Some(ok));
    }

    #[tokio::test]
    async fn test_race_queries_refused_does_not_beat_later_clean_answer() {
        let request = a_query().to_vec().unwrap();
        let ok = ok_packet();

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), delayed(refused_packet(), Duration::from_millis(5))),
            (addr(2), delayed(ok.clone(), Duration::from_millis(30))),
        ];

        assert_eq!(race_queries(&request, futs).await, Some(ok));
    }

    #[tokio::test]
    async fn test_race_queries_malformed_packet_does_not_beat_later_clean_answer() {
        let request = a_query().to_vec().unwrap();
        let ok = ok_packet();

        // 先到的同 ID 畸形包不能杀掉稍后返回正常答案的上游
        let futs: Vec<BoxedQuery> = vec![
            (
                addr(1),
                delayed(malformed_same_id(), Duration::from_millis(5)),
            ),
            (addr(2), delayed(ok.clone(), Duration::from_millis(50))),
        ];

        assert_eq!(race_queries(&request, futs).await, Some(ok));
    }

    #[tokio::test]
    async fn test_race_queries_wrong_class_answer_does_not_beat_later_clean_answer() {
        let request = a_query().to_vec().unwrap();
        let ok = ok_packet();

        // 先到的应答 QCLASS=CH，不能杀掉稍后返回正确 QCLASS 的上游
        let futs: Vec<BoxedQuery> = vec![
            (
                addr(1),
                delayed(wrong_class_answer(), Duration::from_millis(5)),
            ),
            (addr(2), delayed(ok.clone(), Duration::from_millis(50))),
        ];

        assert_eq!(race_queries(&request, futs).await, Some(ok));
    }

    /// drop 时计数的哨兵：用来直接断言输家 future 被 drop（而不是只看耗时）
    struct DropFlag(Arc<AtomicUsize>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// 永不完成、但持有 DropFlag 的候选
    async fn pending_with_flag(flag: Arc<AtomicUsize>) -> Option<Vec<u8>> {
        let _flag = DropFlag(flag);
        std::future::pending::<()>().await;
        None
    }

    #[tokio::test]
    async fn test_race_queries_drops_losing_futures() {
        let request = a_query().to_vec().unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));

        // 两个永不完成的候选（等价于两个悬着的上游查询）+ 一个 5ms 后正常应答的赢家
        let futs: Vec<BoxedQuery> = vec![
            (addr(1), Box::pin(pending_with_flag(dropped.clone()))),
            (addr(2), Box::pin(pending_with_flag(dropped.clone()))),
            (addr(3), delayed(ok_packet(), Duration::from_millis(5))),
        ];

        let resp = race_queries(&request, futs)
            .await
            .expect("must get an answer");

        assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
        // 竞速返回的那一刻，两个悬着的候选必须已经被 drop（abort）
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    /// 当前进程打开的 fd 数（Linux /proc）
    fn open_fd_count() -> Option<usize> {
        std::fs::read_dir("/proc/self/fd").ok().map(|d| d.count())
    }

    /// abort 掉的输家必须立刻归还它绑定的临时 UDP socket，不能每轮攒一个 fd。
    ///
    /// 输家用真实的 `query_upstream_once`（bind → connect → send → 挂在 30s 的 recv 上），
    /// 赢家 20ms 后给出有效应答，此时输家必然已经绑定并阻塞在 recv。
    #[tokio::test]
    async fn test_race_abort_releases_loser_udp_socket() {
        // 黑洞上游：真实端口，永不应答
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bh = blackhole.local_addr().unwrap();

        let iterations = 40usize;

        // 预热一轮，让 tokio IO driver 完成惰性初始化，避免首帧 fd 抖动计入差值
        {
            let request = a_query().to_vec().unwrap();
            let loser_req = request.clone();
            let futs: Vec<BoxedQuery> = vec![
                (
                    bh,
                    Box::pin(async move {
                        query_upstream_once(&loser_req, &bh, Duration::from_secs(30))
                            .await
                            .ok()
                    }),
                ),
                (
                    addr(3),
                    delayed(
                        a_answer(Ipv4Addr::new(9, 9, 9, 9)),
                        Duration::from_millis(20),
                    ),
                ),
            ];
            assert!(race_queries(&request, futs).await.is_some());
        }

        let baseline = open_fd_count().expect("/proc/self/fd available on Linux");

        for _ in 0..iterations {
            let request = a_query().to_vec().unwrap();
            let loser_req = request.clone();
            let winner = a_answer(Ipv4Addr::new(9, 9, 9, 9));
            let futs: Vec<BoxedQuery> = vec![
                (
                    bh,
                    Box::pin(async move {
                        query_upstream_once(&loser_req, &bh, Duration::from_secs(30))
                            .await
                            .ok()
                    }),
                ),
                (addr(3), delayed(winner.clone(), Duration::from_millis(20))),
            ];

            let resp = race_queries(&request, futs)
                .await
                .expect("winner must answer");
            assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
        }

        let after = open_fd_count().unwrap();
        let growth = after.saturating_sub(baseline);

        // 每轮 loser 都会新建一个临时 socket；若 abort 后没关闭，这里会涨 40。
        // 阈值放宽到 10 以容忍同进程其它测试的 fd 抖动。
        assert!(
            growth < iterations / 4,
            "loser UDP sockets leaked: baseline={baseline} after={after} growth={growth} over {iterations} races"
        );
    }

    /// 无关报文不能当兜底：单上游（等价于只配一个国内 DNS）回了"ID 对、答的是别的
    /// 域名"的报文时，必须返回 None 让调用方合成 SERVFAIL，而不是把别人的答案
    /// 转发给客户端并缓存
    /// 事务 ID 与 a_query() 一致、但问题段是别的域名的应答
    fn wrong_question_answer() -> Vec<u8> {
        let mut q = Message::new();
        q.set_id(4321);
        q.add_query(Query::query(
            Name::from_ascii("evil.example.net").unwrap(),
            RecordType::A,
        ));
        build_a_response(&q, Ipv4Addr::new(6, 6, 6, 6), 60)
    }

    /// 生产路径直接调用 `race_dns_query_with`（没有只转发 timeout 的包装方法），
    /// 所以这里覆盖的就是真实入口：只配一个上游时，无关报文也不能被返回。
    #[tokio::test]
    async fn test_race_dns_query_with_single_upstream_rejects_irrelevant() {
        let request = a_query().to_vec().unwrap();
        let upstream =
            spawn_mock_upstream_raw(vec![(wrong_question_answer(), Duration::ZERO)]).await;

        let resp = race_dns_query_with(&request, &[upstream], Duration::from_secs(1)).await;
        assert!(resp.is_none(), "单上游的无关报文不能被返回");
    }

    /// 单上游的正常应答照旧返回（证明上面的拒绝不是「什么都拒」）
    #[tokio::test]
    async fn test_race_dns_query_with_single_upstream_returns_valid_answer() {
        let request = a_query().to_vec().unwrap();
        let upstream = spawn_mock_upstream(ok_packet(), Duration::ZERO).await;

        let resp = race_dns_query_with(&request, &[upstream], Duration::from_secs(1)).await;
        let resp = resp.expect("valid answer must be returned");
        assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
    }

    #[tokio::test]
    async fn test_race_queries_irrelevant_packet_is_not_a_fallback() {
        let request = a_query().to_vec().unwrap();
        let wrong_question = wrong_question_answer();

        let futs = vec![(
            addr(1),
            Box::pin(delayed(wrong_question, Duration::ZERO))
                as Pin<Box<dyn Future<Output = Option<Vec<u8>>>>>,
        )];

        assert!(race_queries(&request, futs).await.is_none());
    }

    /// 解析不了的包也不能兜底：无法确认它属于本次查询
    #[tokio::test]
    async fn test_race_queries_unparsable_packet_is_dropped() {
        let request = a_query().to_vec().unwrap();
        let garbage = malformed_same_id();

        let futs = vec![(
            addr(1),
            Box::pin(delayed(garbage, Duration::ZERO))
                as Pin<Box<dyn Future<Output = Option<Vec<u8>>>>>,
        )];

        // 无法确认关联性的包不能兜底：宁可由调用方合成 SERVFAIL
        assert!(race_queries(&request, futs).await.is_none());
    }

    #[tokio::test]
    async fn test_race_queries_all_unusable_returns_none() {
        let request = a_query().to_vec().unwrap();
        let malformed = malformed_same_id();

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), delayed(malformed, Duration::from_millis(5))),
            (addr(2), Box::pin(async { None })),
        ];

        // 全部候选都无法确认关联性：返回 None，由调用方合成 SERVFAIL
        assert!(race_queries(&request, futs).await.is_none());
    }

    #[tokio::test]
    async fn test_race_queries_all_soft_failure_returns_first_soft_failure() {
        let request = a_query().to_vec().unwrap();
        let first = servfail_packet();
        let second = refused_packet();

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), delayed(first.clone(), Duration::from_millis(5))),
            (addr(2), delayed(second, Duration::from_millis(10))),
        ];

        // 全部软失败时返回第一个软失败应答（保留上游原始报文，而不是合成 SERVFAIL）
        assert_eq!(race_queries(&request, futs).await, Some(first));
    }

    #[tokio::test]
    async fn test_race_queries_soft_failure_with_all_others_failed_returns_soft_failure() {
        let request = a_query().to_vec().unwrap();
        let soft = servfail_packet();

        let futs: Vec<BoxedQuery> = vec![
            (addr(1), delayed(soft.clone(), Duration::from_millis(5))),
            (addr(2), Box::pin(async { None })),
        ];

        // 只有一个软失败、其余全部超时/报错时，仍然把软失败应答交回去
        assert_eq!(race_queries(&request, futs).await, Some(soft));
    }

    // ========== 真实 UDP socket 的竞速 ==========

    /// 启动一个真实 UDP 上游 mock：收到一次查询后按顺序回多个包（各自带延迟），
    /// 响应 ID 跟随请求 ID。用于模拟"先污染包、后干净包"这类多包上游。
    async fn spawn_mock_upstream_seq(responses: Vec<(Vec<u8>, Duration)>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_SIZE];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if len < 2 {
                    continue;
                }

                for (response, delay) in &responses {
                    if response.len() < 2 {
                        continue;
                    }

                    let mut resp = response.clone();
                    resp[0] = buf[0];
                    resp[1] = buf[1];

                    if !delay.is_zero() {
                        tokio::time::sleep(*delay).await;
                    }

                    let _ = socket.send_to(&resp, peer).await;
                }
            }
        });

        addr
    }

    /// 原样回包的 mock（不改写响应 ID），用于模拟 ID 对不上的无关报文
    async fn spawn_mock_upstream_raw(responses: Vec<(Vec<u8>, Duration)>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_SIZE];
            loop {
                let Ok((_, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                for (response, delay) in &responses {
                    if !delay.is_zero() {
                        tokio::time::sleep(*delay).await;
                    }
                    let _ = socket.send_to(response, peer).await;
                }
            }
        });

        addr
    }

    /// 第一次查询回一个事务 ID 不匹配的应答（让当前实现立即结束该次尝试），
    /// 之后只计数不回包。返回 (地址, 收到的查询数)。
    ///
    /// 用它制造「第一次快速失败、第二次静默」不依赖 ICMP 端口不可达。
    async fn spawn_mock_upstream_fail_then_silent() -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_in_task = hits.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_SIZE];
            let mut answered = false;
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                hits_in_task.fetch_add(1, Ordering::Relaxed);
                if !answered && len >= 2 {
                    answered = true;
                    let mut resp = ok_packet();
                    // 破坏事务 ID：query_upstream_once 会立即返回 Err
                    resp[0] = buf[0] ^ 0xFF;
                    resp[1] = buf[1] ^ 0xFF;
                    let _ = socket.send_to(&resp, peer).await;
                }
            }
        });

        (addr, hits)
    }

    /// 只回一个包的 mock
    async fn spawn_mock_upstream(response: Vec<u8>, delay: Duration) -> SocketAddr {
        spawn_mock_upstream_seq(vec![(response, delay)]).await
    }

    fn make_race_fut(request: Vec<u8>, upstream: SocketAddr, timeout: Duration) -> BoxedQuery {
        (
            upstream,
            Box::pin(async move { query_upstream_once(&request, &upstream, timeout).await.ok() }),
        )
    }

    #[tokio::test]
    async fn test_race_real_udp_clean_answer_beats_fast_servfail_and_aborts_loser() {
        let request = a_query().to_vec().unwrap();
        let timeout = Duration::from_secs(2);

        // 上游1：立刻回 SERVFAIL
        let fast_servfail = spawn_mock_upstream(servfail_packet(), Duration::ZERO).await;
        // 上游2：60ms 后回正常答案
        let slow_clean = spawn_mock_upstream(ok_packet(), Duration::from_millis(60)).await;
        // 上游3：黑洞，30s 后才回
        let black_hole = spawn_mock_upstream(ok_packet(), Duration::from_secs(30)).await;

        let futs = vec![
            make_race_fut(request.clone(), fast_servfail, timeout),
            make_race_fut(request.clone(), slow_clean, timeout),
            make_race_fut(request.clone(), black_hole, timeout),
        ];

        let started = Instant::now();
        let resp = race_queries(&request, futs)
            .await
            .expect("must get an answer");
        let elapsed = started.elapsed();

        assert_eq!(
            Message::from_vec(&resp).unwrap().response_code(),
            ResponseCode::NoError
        );
        // 黑洞上游被 abort，不能被它的 30s 拖住
        assert!(elapsed < Duration::from_secs(1), "elapsed={elapsed:?}");
    }

    #[tokio::test]
    async fn test_race_real_udp_all_soft_failure_returns_soft_failure() {
        let request = a_query().to_vec().unwrap();
        let timeout = Duration::from_secs(2);

        let servfail = spawn_mock_upstream(servfail_packet(), Duration::ZERO).await;
        let refused = spawn_mock_upstream(refused_packet(), Duration::from_millis(20)).await;

        let futs = vec![
            make_race_fut(request.clone(), servfail, timeout),
            make_race_fut(request.clone(), refused, timeout),
        ];

        let resp = race_queries(&request, futs)
            .await
            .expect("soft failure still yields a packet");

        assert_eq!(classify_answer(&request, &resp), RaceVerdict::SoftFailure);
    }

    #[tokio::test]
    async fn test_race_real_udp_malformed_packet_does_not_beat_later_clean_answer() {
        let request = a_query().to_vec().unwrap();
        let timeout = Duration::from_secs(2);

        // 上游1：立刻回同 ID 的畸形包；上游2：60ms 后回正常答案
        let fast_malformed = spawn_mock_upstream(malformed_same_id(), Duration::ZERO).await;
        let slow_clean = spawn_mock_upstream(ok_packet(), Duration::from_millis(60)).await;

        let futs = vec![
            make_race_fut(request.clone(), fast_malformed, timeout),
            make_race_fut(request.clone(), slow_clean, timeout),
        ];

        let resp = race_queries(&request, futs)
            .await
            .expect("must get an answer");

        assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
        assert_eq!(resp, ok_packet());
    }

    /// 国外路径的污染过滤循环必须与竞速协同：
    /// 一个上游先发污染包、后发干净包，另一个上游直接回干净包
    #[tokio::test]
    async fn test_foreign_query_filtered_races_with_pollution_checking() {
        let request = aaaa_query().to_vec().unwrap();
        let timeout = Duration::from_secs(2);

        let checker = std::sync::Arc::new(PollutionChecker {
            v4: HashSet::new(),
            v6: HashSet::new(),
            max_packets: 5,
        });

        // GFW 特征污染包：2001::/16 且中间 10 字节全零
        let polluted = build_aaaa_response(
            &aaaa_query(),
            Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1),
            60,
        );
        assert_eq!(checker.check(&polluted), PollutionResult::Polluted);

        // 上游1：先污染包，40ms 后再回干净包
        let clean_a = build_aaaa_response(
            &aaaa_query(),
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111),
            60,
        );
        let upstream_a = spawn_mock_upstream_seq(vec![
            (polluted, Duration::ZERO),
            (clean_a, Duration::from_millis(40)),
        ])
        .await;

        // 上游2：10ms 后回另一个干净包，应该由它胜出
        let clean_b = build_aaaa_response(
            &aaaa_query(),
            Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x2222),
            60,
        );
        let upstream_b = spawn_mock_upstream(clean_b.clone(), Duration::from_millis(10)).await;

        async fn probe(
            request: Vec<u8>,
            upstream: SocketAddr,
            checker: std::sync::Arc<PollutionChecker>,
            timeout: Duration,
        ) -> Option<Vec<u8>> {
            foreign_query_filtered(&request, &upstream, timeout, "example.com", &checker).await
        }

        let futs = vec![
            (
                upstream_a,
                probe(request.clone(), upstream_a, checker.clone(), timeout),
            ),
            (
                upstream_b,
                probe(request.clone(), upstream_b, checker.clone(), timeout),
            ),
        ];

        let resp = race_queries(&request, futs)
            .await
            .expect("must get an answer");

        // 污染包既不能判胜，也不能成为兜底结果；胜者是更快的干净应答
        assert_eq!(resp, clean_b);
        assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
    }

    /// 一条 A 应答塞满 600 条记录，总长超过 RECV_BUF_SIZE
    fn oversized_packet() -> Vec<u8> {
        let query = a_query();
        let name = query.queries()[0].name().clone();
        let mut msg = Message::new();
        msg.set_id(query.id());
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        msg.add_query(query.queries()[0].clone());

        for i in 0..600u32 {
            let mut answer = Record::new();
            answer.set_name(name.clone());
            answer.set_record_type(RecordType::A);
            answer.set_ttl(60);
            answer.set_data(Some(RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::from(
                i.to_be_bytes(),
            )))));
            msg.add_answer(answer);
        }

        let bytes = msg.to_vec().unwrap();
        assert!(bytes.len() > RECV_BUF_SIZE, "len={}", bytes.len());
        bytes
    }

    #[tokio::test]
    async fn test_query_upstream_once_rejects_truncated_response() {
        let request = a_query().to_vec().unwrap();
        let upstream = spawn_mock_upstream(oversized_packet(), Duration::ZERO).await;

        let err = query_upstream_once(&request, &upstream, Duration::from_secs(2))
            .await
            .expect_err("oversized answer must not be accepted as a valid answer");
        assert!(err.contains("truncated"), "{err}");
    }

    #[tokio::test]
    async fn test_foreign_query_filtered_rejects_truncated_response() {
        let request = a_query().to_vec().unwrap();
        let upstream = spawn_mock_upstream(oversized_packet(), Duration::ZERO).await;
        let checker = PollutionChecker {
            v4: HashSet::new(),
            v6: HashSet::new(),
            max_packets: 5,
        };

        // 截断包既不能当干净结果返回，也不该等到超时：立刻放弃这个上游
        let started = Instant::now();
        let resp = foreign_query_filtered(
            &request,
            &upstream,
            Duration::from_millis(500),
            "example.com",
            &checker,
        )
        .await;
        let elapsed = started.elapsed();

        assert!(resp.is_none(), "truncated answer must be rejected");
        assert!(
            elapsed < Duration::from_millis(200),
            "should give up immediately, elapsed={elapsed:?}"
        );
    }

    /// ID 对不上的超大包是无关报文：应当被忽略，而不是让本次查询提前放弃
    #[tokio::test]
    async fn test_foreign_query_filtered_ignores_oversized_mismatched_id() {
        let request = a_query().to_vec().unwrap();

        // 超大 + ID 故意不匹配
        let mut oversized_wrong_id = oversized_packet();
        oversized_wrong_id[0] = 0xFF;
        oversized_wrong_id[1] = 0xFF;

        let clean = ok_packet();
        let upstream = spawn_mock_upstream_raw(vec![
            (oversized_wrong_id, Duration::ZERO),
            (clean.clone(), Duration::from_millis(20)),
        ])
        .await;

        let checker = PollutionChecker {
            v4: HashSet::new(),
            v6: HashSet::new(),
            max_packets: 5,
        };

        let resp = foreign_query_filtered(
            &request,
            &upstream,
            Duration::from_secs(2),
            "example.com",
            &checker,
        )
        .await
        .expect("a mismatched oversized packet must not abort the lookup");

        assert_eq!(resp, clean);
    }

    // ========== decide_domestic_address（纯判定） ==========

    fn ip4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, last))
    }

    #[test]
    fn test_decide_address_nodata_trusted() {
        assert!(decide_domestic_address(
            ResponseCode::NoError,
            false,
            None,
            true,
            |_| panic!("NODATA 分支不应查询地址")
        ));
    }

    #[test]
    fn test_decide_address_nodata_untrusted() {
        assert!(!decide_domestic_address(
            ResponseCode::NoError,
            false,
            None,
            false,
            |_| panic!("NODATA 分支不应查询地址")
        ));
    }

    #[test]
    fn test_decide_address_keeps_accepted_ip() {
        assert!(decide_domestic_address(
            ResponseCode::NoError,
            true,
            Some(ip4(1)),
            false,
            |ip| ip == ip4(1)
        ));
    }

    #[test]
    fn test_decide_address_rejects_unaccepted_ip() {
        assert!(!decide_domestic_address(
            ResponseCode::NoError,
            true,
            Some(ip4(2)),
            false,
            |ip| ip == ip4(1)
        ));
    }

    #[test]
    fn test_decide_address_nxdomain_falls_back_to_foreign() {
        // NXDOMAIN 不是 NoError：即使配了 trust_domestic_nodata_reply 也不能信任
        assert!(!decide_domestic_address(
            ResponseCode::NXDomain,
            false,
            None,
            true,
            |_| true
        ));
    }

    #[test]
    fn test_decide_address_servfail_falls_back_to_foreign() {
        assert!(!decide_domestic_address(
            ResponseCode::ServFail,
            false,
            None,
            true,
            |_| true
        ));
    }

    #[test]
    fn test_decide_address_nxdomain_with_ip_falls_back() {
        // NXDOMAIN 即便带着一个「可接受」的地址也不能采纳
        assert!(!decide_domestic_address(
            ResponseCode::NXDomain,
            true,
            Some(ip4(1)),
            true,
            |_| true
        ));
    }

    #[test]
    fn test_decide_address_servfail_with_ip_falls_back() {
        assert!(!decide_domestic_address(
            ResponseCode::ServFail,
            true,
            Some(ip4(1)),
            true,
            |_| true
        ));
    }

    #[test]
    fn test_decide_address_record_without_ip() {
        // 有该类型的记录但取不出地址：不能采用
        assert!(!decide_domestic_address(
            ResponseCode::NoError,
            true,
            None,
            true,
            |_| true
        ));
    }

    // ========== decide_domestic_https（纯判定） ==========

    #[test]
    fn test_decide_https_no_hints_kept() {
        // HTTPS 应答常常只带 alpn、不含地址提示，这属于正常结果
        assert!(decide_domestic_https(
            ResponseCode::NoError,
            &[],
            |_| panic!("无 hints 时不应查询地址")
        ));
    }

    #[test]
    fn test_decide_https_all_hints_accepted() {
        assert!(decide_domestic_https(
            ResponseCode::NoError,
            &[ip4(1), ip4(2)],
            |_| true
        ));
    }

    #[test]
    fn test_decide_https_one_hint_rejected() {
        // 任一 hint 被污染/非国内就要转国外
        assert!(!decide_domestic_https(
            ResponseCode::NoError,
            &[ip4(1), ip4(2)],
            |ip| ip == ip4(1)
        ));
    }

    #[test]
    fn test_decide_https_nxdomain_no_hints_falls_back() {
        // NXDOMAIN 是「名字不存在」，按 RFC 2308 可能被缓存到整个名字上，
        // 连累同名的 A/AAAA —— 必须转国外，不能当成「没有 HTTPS 记录」
        assert!(!decide_domestic_https(
            ResponseCode::NXDomain,
            &[],
            |_| panic!("非 NoError 时不应查询地址")
        ));
    }

    #[test]
    fn test_decide_https_refused_falls_back() {
        assert!(!decide_domestic_https(
            ResponseCode::Refused,
            &[],
            |_| panic!("上游故障时不应查询地址")
        ));
    }

    #[test]
    fn test_decide_https_formerr_falls_back() {
        // 其他异常 RCODE 也不能采纳
        assert!(!decide_domestic_https(
            ResponseCode::FormErr,
            &[],
            |_| panic!("异常 RCODE 不应查询地址")
        ));
    }

    #[test]
    fn test_decide_https_servfail_falls_back() {
        assert!(!decide_domestic_https(
            ResponseCode::ServFail,
            &[],
            |_| panic!("非 NoError 时不应查询地址")
        ));
    }

    #[test]
    fn test_decide_https_nxdomain_with_hints_falls_back() {
        // NXDOMAIN 带 hints 属畸形应答，转国外
        assert!(!decide_domestic_https(
            ResponseCode::NXDomain,
            &[ip4(1)],
            |_| true
        ));
    }

    // ========== send_dns_query 的重试预算 ==========

    /// 重试不能把总耗时拖出 timeout：第一次尝试立即失败（上游回了事务 ID 不匹配的
    /// 应答），退避之后第二次尝试只能用剩余预算。若复用完整 timeout，总耗时约为
    /// timeout + 退避时间。
    #[tokio::test]
    async fn test_send_dns_query_retry_stays_within_timeout() {
        let request = a_query().to_vec().unwrap();
        let (upstream, hits) = spawn_mock_upstream_fail_then_silent().await;

        // 比退避（2s）多一点，保证第一次快速失败后仍有预算做第二次尝试
        let timeout = Duration::from_millis(2500);
        let started = Instant::now();
        let resp = send_dns_query(&request, &upstream, timeout).await;
        let elapsed = started.elapsed();

        assert!(resp.is_none(), "silent upstream must yield None");
        // 上游确实收到了第二个查询包——只靠耗时断言无法区分「重试了」和
        // 「第一次尝试自己等满了预算」
        assert!(
            hits.load(Ordering::Relaxed) >= 2,
            "retry must actually send a second query, hits={}",
            hits.load(Ordering::Relaxed)
        );
        // 应经历过 2s 退避 + 第二次尝试
        assert!(
            elapsed >= Duration::from_secs(2),
            "expected a retry after backoff, elapsed={elapsed:?}"
        );
        // 旧实现会在 2s 退避后再等满整个 timeout（约 4.5s）
        assert!(
            elapsed < Duration::from_millis(3500),
            "retry must stay within timeout budget, elapsed={elapsed:?}"
        );
    }

    /// timeout 比退避（2s）还短时不该再重试：旧实现会 sleep 到 deadline，
    /// 然后带着零预算发出第二个包，把真实错误（ID 不匹配）盖成 timeout。
    #[tokio::test]
    async fn test_send_dns_query_skips_unaffordable_retry() {
        let request = a_query().to_vec().unwrap();
        let (upstream, hits) = spawn_mock_upstream_fail_then_silent().await;

        let started = Instant::now();
        let resp = send_dns_query(&request, &upstream, Duration::from_millis(500)).await;
        let elapsed = started.elapsed();

        assert!(resp.is_none());
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "负担不起退避时不该发第二个包"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "must not sleep a backoff it cannot afford, elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_send_dns_query_returns_answer_on_first_try() {
        let request = a_query().to_vec().unwrap();
        let upstream = spawn_mock_upstream(ok_packet(), Duration::ZERO).await;

        let started = Instant::now();
        let resp = send_dns_query(&request, &upstream, Duration::from_secs(2))
            .await
            .expect("mock upstream answers immediately");
        assert_eq!(classify_answer(&request, &resp), RaceVerdict::Usable);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn test_race_real_udp_all_timeout_returns_none() {
        let request = a_query().to_vec().unwrap();
        let timeout = Duration::from_millis(150);

        let black_hole = spawn_mock_upstream(ok_packet(), Duration::from_secs(30)).await;
        let futs = vec![make_race_fut(request.clone(), black_hole, timeout)];

        let started = Instant::now();
        assert!(race_queries(&request, futs).await.is_none());
        assert!(started.elapsed() >= Duration::from_millis(120));
    }
}
