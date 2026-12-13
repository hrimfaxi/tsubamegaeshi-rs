use crate::config::UpstreamSettings;
use crate::dns;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// UDP 应答的接收缓冲，取 DNS 报文长度字段能表达的最大值（65535）。
///
/// 客户端可以在 EDNS 里声明更大的 UDP 载荷，上游也可能回一个超过 4096 字节、
/// 不带 TC 的合法应答。缓冲区不够时 `recv()` 会静默丢掉尾部（内核不会替 DNS
/// 置 TC），于是既不会触发 TCP 重查，解析也大概率失败。
const MAX_UDP_RESPONSE: usize = u16::MAX as usize;

#[derive(Debug)]
pub enum UpstreamError {
    /// 上游在超时内没有给出可用应答
    Timeout,
    /// 建连 / 收发失败
    Io(io::Error),
    /// 应答与本次查询对不上，或 TCP 长度前缀畸形
    BadResponse,
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "上游超时"),
            Self::Io(e) => write!(f, "上游 IO 错误: {e}"),
            Self::BadResponse => write!(f, "上游应答无效"),
        }
    }
}

/// `--probe` 的单次探测结果
pub struct ProbeOutcome {
    pub elapsed: Duration,
    pub result: Result<Vec<u8>, UpstreamError>,
}

pub struct Upstream {
    settings: UpstreamSettings,
}

impl Upstream {
    pub fn new(settings: UpstreamSettings) -> Self {
        Self { settings }
    }

    /// 转发一次查询。UDP 应答带 TC 标志且开启 `tcp_fallback` 时改用 TCP 重查。
    ///
    /// 并发上限不在这里：`upstream.max_inflight` 由 HTTP 层按**请求**持有，
    /// 这样慢速上传的请求体也会计入名额（见 `http::App`）。
    pub async fn query(&self, request: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        let deadline = Instant::now() + self.settings.timeout;

        let response = self.query_udp(request, deadline).await?;
        if dns::is_truncated(&response) && self.settings.tcp_fallback {
            tracing::debug!("上游应答被截断，改用 TCP 重查");
            return self.query_tcp(request, deadline).await;
        }
        Ok(response)
    }

    /// 分别跑一次 UDP 与 TCP（不做 TC 判断），用于 `--probe` 的部署检查。
    ///
    /// 两次探测各用独立预算：共用一个截止时间的话，UDP 吃满预算后 TCP 会直接
    /// 报超时、根本没尝试连接，把「UDP 慢」误报成「TCP 不通」。
    /// 正常转发里的 TC 重查仍然共用同一个请求预算。
    pub async fn probe(&self, request: &[u8]) -> (ProbeOutcome, ProbeOutcome) {
        let started = Instant::now();
        let udp = self
            .query_udp(request, Instant::now() + self.settings.timeout)
            .await;
        let udp = ProbeOutcome {
            elapsed: started.elapsed(),
            result: udp,
        };

        let started = Instant::now();
        let tcp = self
            .query_tcp(request, Instant::now() + self.settings.timeout)
            .await;
        (
            udp,
            ProbeOutcome {
                elapsed: started.elapsed(),
                result: tcp,
            },
        )
    }

    async fn query_udp(&self, request: &[u8], deadline: Instant) -> Result<Vec<u8>, UpstreamError> {
        // 每次查询用独立的已连接 socket，不复用：
        // RFC 8484 §4.1 建议 DoH 客户端把 DNS ID 固定为 0，于是「同域名 + 同 ID」
        // 是常态而不是巧合。复用 socket 时，上一轮超时后迟到的应答会被内核投递到
        // 同一个 socket，与本次请求的 ID/问题段完全一致，无法区分。
        // 独立 socket 换一个临时端口，迟到应答投递到已关闭的端口，内核直接丢弃。
        let bind: SocketAddr = if self.settings.addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        // 建连与发送同样受查询截止时间约束，否则它们能在许可外无限期挂住
        let socket = before(deadline, UdpSocket::bind(bind)).await?;
        before(deadline, socket.connect(self.settings.addr)).await?;
        before(deadline, socket.send(request)).await?;

        let mut buf = vec![0u8; MAX_UDP_RESPONSE];
        loop {
            let read = before(deadline, socket.recv(&mut buf)).await?;
            let response = &buf[..read];
            if is_ours(request, response) {
                return Ok(response.to_vec());
            }
            // 已连接的 socket 只收上游的包，这里兜的是「上游一次回多个包」的情况
            tracing::debug!("丢弃与本次查询不匹配的 UDP 应答（{} 字节）", read);
        }
    }

    async fn query_tcp(&self, request: &[u8], deadline: Instant) -> Result<Vec<u8>, UpstreamError> {
        let mut stream = before(deadline, TcpStream::connect(self.settings.addr)).await?;

        let length = u16::try_from(request.len()).map_err(|_| UpstreamError::BadResponse)?;
        let mut framed = Vec::with_capacity(request.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(request);
        before(deadline, stream.write_all(&framed)).await?;

        let length = before(deadline, stream.read_u16()).await? as usize;
        if length < dns::HEADER_LEN {
            return Err(UpstreamError::BadResponse);
        }
        let mut response = vec![0u8; length];
        before(deadline, stream.read_exact(&mut response)).await?;
        if !is_ours(request, &response) {
            return Err(UpstreamError::BadResponse);
        }
        Ok(response)
    }
}

/// 应答必须能确认属于本次查询：QR 置位、事务 ID 与问题段都对得上。
fn is_ours(request: &[u8], response: &[u8]) -> bool {
    response.len() >= dns::HEADER_LEN
        && dns::is_response(response)
        && dns::transaction_id(response) == dns::transaction_id(request)
        && dns::question_matches(request, response)
}

async fn before<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> Result<T, UpstreamError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(UpstreamError::Timeout)?;
    match timeout(remaining, future).await {
        Err(_) => Err(UpstreamError::Timeout),
        Ok(Err(e)) => Err(UpstreamError::Io(e)),
        Ok(Ok(value)) => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;

    fn settings(addr: SocketAddr, timeout_ms: u64) -> UpstreamSettings {
        UpstreamSettings {
            addr,
            timeout: Duration::from_millis(timeout_ms),
            tcp_fallback: true,
            max_inflight: 4,
        }
    }

    fn query_packet(name: &str, id: u16) -> Vec<u8> {
        use hickory_proto::op::{Message, MessageType, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut message = Message::new();
        message
            .set_id(id)
            .set_message_type(MessageType::Query)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        message.to_vec().unwrap()
    }

    fn as_response(mut packet: Vec<u8>, truncated: bool) -> Vec<u8> {
        packet[2] |= 0x80;
        if truncated {
            packet[2] |= 0x02;
        }
        packet
    }

    /// 构造一个超过 4096 字节、不带 TC 标志的合法应答
    fn large_answer(request: &[u8], records: u16) -> Vec<u8> {
        use hickory_proto::op::MessageType;
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};

        let mut message = hickory_proto::op::Message::from_vec(request).unwrap();
        message.set_message_type(MessageType::Response);
        let name = message.query().unwrap().name().clone();
        for index in 0..records {
            let ip = std::net::Ipv4Addr::new(10, 0, (index >> 8) as u8, (index & 0xFF) as u8);
            message.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(ip))));
        }
        message.to_vec().unwrap()
    }

    /// 把查询原样变成带一条 A 记录的应答，用 IP 区分不同轮次的答案
    fn answer_with_ip(request: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut packet = as_response(request.to_vec(), false);
        packet[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        packet.extend_from_slice(&[
            0xC0, 0x0C, // 指向 offset 12 的名字
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLENGTH
        ]);
        packet.extend_from_slice(&ip);
        packet
    }

    /// 起一个 mock UDP 上游：每次收到请求就交给 `reply` 决定回什么。
    async fn mock_udp<F>(reply: F) -> SocketAddr
    where
        F: Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static,
    {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                for packet in reply(&buf[..n]) {
                    let _ = socket.send_to(&packet, peer).await;
                }
            }
        });
        addr
    }

    /// 绑一对**同端口**的 UDP/TCP mock 上游。
    ///
    /// UDP 与 TCP 的端口空间各自独立，所以 `bind(":0")` 抽到的端口号**通常**能
    /// 再给 TCP 用；但那个号在 TCP 侧可能已被占住（并行测试的监听、上一轮连接留
    /// 下的 TIME_WAIT），此时 `TcpListener::bind` 直接 EADDRINUSE。UDP 端口是随机
    /// 抽的，换一个重试即可。
    async fn bind_udp_tcp_pair() -> (UdpSocket, TcpListener, SocketAddr) {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(addr).await {
                return (udp, tcp, addr);
            }
        }
        panic!("50 次都没能在同一个端口号上同时绑到 UDP 与 TCP");
    }

    /// 上面那个 helper 的**前提**：UDP 与 TCP 的端口空间独立（所以同一个端口号
    /// 能一边 UDP 一边 TCP），但 TCP 侧自己不许有两个监听者（所以同端口配对会失败、
    /// 必须换端口重试）。前提破了这个 helper 就该跟着改。
    #[tokio::test]
    async fn udp_can_share_a_port_number_with_a_tcp_listener() {
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = busy.local_addr().unwrap();

        let udp = UdpSocket::bind(addr).await.unwrap();
        assert_eq!(udp.local_addr().unwrap(), addr, "UDP 侧应能绑同一个端口号");

        assert!(
            TcpListener::bind(addr).await.is_err(),
            "TCP 侧同端口号第二个监听者必须失败"
        );
    }

    #[tokio::test]
    async fn forwards_udp_query_and_returns_answer() {
        let addr = mock_udp(|request| vec![as_response(request.to_vec(), false)]).await;
        let upstream = Upstream::new(settings(addr, 1000));
        let request = query_packet("example.com", 0x4321);
        let response = upstream.query(&request).await.expect("应收到应答");
        assert_eq!(dns::transaction_id(&response), Some(0x4321));
        assert!(dns::is_response(&response));
        assert!(!dns::is_truncated(&response));
    }

    #[tokio::test]
    async fn large_udp_answer_is_not_cut_by_the_receive_buffer() {
        // 300 条 A 记录 ≈ 4.8KB，超过旧的 4096 缓冲且不带 TC
        let addr = mock_udp(|request| vec![large_answer(request, 300)]).await;
        let upstream = Upstream::new(settings(addr, 1000));

        let response = upstream
            .query(&query_packet("example.com", 7))
            .await
            .expect("应收到完整应答");
        assert!(
            response.len() > 4096,
            "应答应超过 4096 字节，实际 {}",
            response.len()
        );
        assert!(!dns::is_truncated(&response), "应答本身没有 TC 标志");
        let info = dns::inspect(&response).expect("完整应答应可解析");
        assert_eq!(info.records, 300);
    }

    #[tokio::test]
    async fn ignores_stray_response_before_matching_one() {
        let addr = mock_udp(|request| {
            let mut stray = request.to_vec();
            stray[0] ^= 0xFF; // 事务 ID 对不上
            vec![
                as_response(stray, false),
                as_response(request.to_vec(), false),
            ]
        })
        .await;
        let upstream = Upstream::new(settings(addr, 1000));
        let request = query_packet("example.com", 0x0102);
        let response = upstream
            .query(&request)
            .await
            .expect("应忽略杂包并拿到应答");
        assert_eq!(dns::transaction_id(&response), Some(0x0102));
    }

    #[tokio::test]
    async fn ignores_response_with_other_question() {
        let addr = mock_udp(|_request| {
            let mut wrong_question = query_packet("other.example", 0x0102);
            wrong_question[2] |= 0x80;
            vec![as_response(wrong_question, false)]
        })
        .await;
        let upstream = Upstream::new(settings(addr, 200));
        let request = query_packet("example.com", 0x0102);
        let err = upstream.query(&request).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err}");
    }

    #[tokio::test]
    async fn truncated_udp_answer_triggers_tcp_retry() {
        let (udp, tcp, addr) = bind_udp_tcp_pair().await;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let truncated = as_response(buf[..n].to_vec(), true);
            udp.send_to(&truncated, peer).await.unwrap();
        });
        tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            let mut request = vec![0u8; length];
            stream.read_exact(&mut request).await.unwrap();
            let response = as_response(request, false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&response).await.unwrap();
        });

        let upstream = Upstream::new(settings(addr, 1000));
        let request = query_packet("big.example.com", 0x0A0B);
        let response = upstream.query(&request).await.expect("TCP 重查应成功");
        assert!(!dns::is_truncated(&response), "TCP 应答不应带 TC 标志");
        assert_eq!(dns::transaction_id(&response), Some(0x0A0B));
    }

    #[tokio::test]
    async fn tcp_failure_reports_bad_gateway_error() {
        // 自己占住同端口的 TCP，避免「无监听者」依赖端口空闲
        let (udp, tcp, addr) = bind_udp_tcp_pair().await;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&as_response(buf[..n].to_vec(), true), peer)
                .await
                .unwrap();
        });
        tokio::spawn(async move {
            // 接受连接后立刻关闭，模拟 TCP 重查失败
            let (stream, _) = tcp.accept().await.unwrap();
            drop(stream);
        });

        let upstream = Upstream::new(settings(addr, 500));
        let request = query_packet("big.example.com", 1);
        let err = upstream.query(&request).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Io(_)), "{err}");
    }

    #[tokio::test]
    async fn probe_reports_udp_and_tcp_separately() {
        // UDP 有 mock 应答，TCP 无人监听（燕返 的实际形态）
        let addr = mock_udp(|request| vec![as_response(request.to_vec(), false)]).await;
        let upstream = Upstream::new(settings(addr, 500));

        let (udp, tcp) = upstream.probe(&query_packet("example.com", 0)).await;
        assert!(udp.result.is_ok(), "{:?}", udp.result.err());
        assert!(tcp.result.is_err(), "TCP 未监听时探测应报告失败");
    }

    #[tokio::test]
    async fn probe_uses_independent_deadlines_for_udp_and_tcp() {
        // UDP 收到但不回（吃满整段预算），TCP 正常应答
        let (udp, tcp, addr) = bind_udp_tcp_pair().await;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while udp.recv_from(&mut buf).await.is_ok() {}
        });
        tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            let mut request = vec![0u8; length];
            stream.read_exact(&mut request).await.unwrap();
            let response = as_response(request, false);
            stream
                .write_all(&(response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&response).await.unwrap();
        });

        let upstream = Upstream::new(settings(addr, 200));
        let (udp, tcp) = upstream.probe(&query_packet("example.com", 0)).await;
        assert!(
            matches!(udp.result, Err(UpstreamError::Timeout)),
            "UDP 应超时"
        );
        assert!(
            tcp.result.is_ok(),
            "UDP 吃满预算后 TCP 仍应独立探测: {:?}",
            tcp.result.err()
        );
    }

    #[tokio::test]
    async fn silent_upstream_times_out() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = socket.recv_from(&mut buf).await;
            // 收到但不回
            std::future::pending::<()>().await;
        });

        let upstream = Upstream::new(settings(addr, 150));
        let started = Instant::now();
        let err = upstream
            .query(&query_packet("example.com", 5))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(140));
    }

    #[tokio::test]
    async fn every_query_uses_a_fresh_socket() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));

        let server = Arc::clone(&socket);
        let ports = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                ports.lock().unwrap().push(peer.port());
                let _ = server
                    .send_to(&as_response(buf[..n].to_vec(), false), peer)
                    .await;
            }
        });

        let upstream = Upstream::new(settings(addr, 1000));
        for id in 0..4u16 {
            upstream
                .query(&query_packet("example.com", id))
                .await
                .unwrap();
        }

        let ports = seen.lock().unwrap();
        assert_eq!(ports.len(), 4);
        let unique: std::collections::HashSet<_> = ports.iter().collect();
        assert_eq!(unique.len(), 4, "每次查询应使用独立 socket：{ports:?}");
    }

    /// 按「等第二次查询到达 → 先发旧答案 → 再发新答案」的顺序回复。
    ///
    /// 用信号量编排而不是固定 sleep：靠时间猜顺序的话，第二次查询往往在旧答案
    /// 发出之前就完成了，测试即使面对有 bug 的实现也会通过。
    async fn spawn_ordered_upstream(server: Arc<UdpSocket>) {
        use tokio::sync::Notify;

        let second_arrived = Arc::new(Notify::new());
        let old_sent = Arc::new(Notify::new());

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut round = 0;
            while let Ok((n, peer)) = server.recv_from(&mut buf).await {
                round += 1;
                let request = buf[..n].to_vec();
                let server = Arc::clone(&server);
                let arrived = Arc::clone(&second_arrived);
                let sent = Arc::clone(&old_sent);
                tokio::spawn(async move {
                    if round == 1 {
                        // 一直等到第二次查询已经发出，才回「旧」答案
                        arrived.notified().await;
                        let _ = server
                            .send_to(&answer_with_ip(&request, [1, 1, 1, 1]), peer)
                            .await;
                        sent.notify_one();
                    } else {
                        sent.notified().await;
                        let _ = server
                            .send_to(&answer_with_ip(&request, [2, 2, 2, 2]), peer)
                            .await;
                    }
                });
                if round == 2 {
                    second_arrived.notify_one();
                }
            }
        });
    }

    #[tokio::test]
    async fn late_answer_from_previous_query_does_not_leak_into_next() {
        // RFC 8484 建议客户端把 ID 固定为 0，所以「同域名 + 同 ID」是常态。
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        spawn_ordered_upstream(Arc::clone(&socket)).await;

        let upstream = Upstream::new(settings(addr, 250));
        let request = query_packet("example.com", 0);
        assert!(
            matches!(upstream.query(&request).await, Err(UpstreamError::Timeout)),
            "第一次查询应超时"
        );

        let response = upstream
            .query(&request)
            .await
            .expect("第二次查询应拿到自己的应答");
        assert_eq!(
            &response[response.len() - 4..],
            &[2, 2, 2, 2],
            "不能把上一次查询的迟到应答当成结果"
        );
    }

    /// 上面那个测试的判别力证明：同样的编排下，两次查询共用 socket 时
    /// 先收到的就是上一次的迟到应答。去掉复用正是为了消掉这条路径。
    #[tokio::test]
    async fn shared_socket_would_return_the_late_answer() {
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = server.local_addr().unwrap();
        spawn_ordered_upstream(Arc::clone(&server)).await;

        // 手工模拟旧实现：两次查询共用一个已连接 socket
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let request = query_packet("example.com", 0);

        client.send(&request).await.unwrap();
        let mut buf = vec![0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(250), client.recv(&mut buf))
                .await
                .is_err(),
            "第一次查询应超时（旧答案要等第二次查询发出才回）"
        );

        client.send(&request).await.unwrap();
        let read = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf))
            .await
            .expect("应收到应答")
            .unwrap();
        assert_eq!(
            &buf[read - 4..read],
            &[1, 1, 1, 1],
            "共用 socket 时先到的是上一次查询的迟到应答"
        );
    }
}
