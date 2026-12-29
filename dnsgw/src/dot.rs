//! DoT（DNS over TLS，RFC 7858）监听。
//!
//! 与 DoH 共用同一份证书、同一个上游、同一个 `max_inflight` 许可与同一套日志字段；
//! 区别只是把 HTTP 换成「TLS 上的 2 字节长度前缀 + DNS 报文」。
//! Android 的「私人 DNS」填主机名走的正是这条。

use crate::dns;
use crate::http::App;
use axum_server::tls_rustls::RustlsConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// 连接空闲多久关闭。客户端（Android / stubby）会长期复用连接，给得宽松些。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// accept 失败后等多久再重试。与 axum-server 的 DoH accept 循环取同一个值。
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// accept 出错后退避一次。返回 false 表示这段时间里收到了关闭信号。
///
/// accept 失败（典型是 fd 耗尽时的 EMFILE）时监听套接字仍然可读，不退避就会
/// 立刻再次失败，形成 100% CPU 的自旋并刷满日志——同进程的 DoH 也会被拖慢。
async fn backoff_after_accept_error(shutdown: &Notify) -> bool {
    tokio::select! {
        _ = shutdown.notified() => false,
        _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => true,
    }
}

pub async fn serve(
    listener: TcpListener,
    config: RustlsConfig,
    app: Arc<App>,
    shutdown: Arc<Notify>,
) -> anyhow::Result<()> {
    // 连接数上限复用 max_inflight：空闲连接也占 fd 与内存
    let connections = Arc::new(Semaphore::new(app.max_inflight()));
    let mut connection_tasks = tokio::task::JoinSet::new();
    // 外部 shutdown 用 Notify + notify_one：只存一个许可，多个等待者直接等
    // shutdown.notified() 会抢许可、只醒一个。这里派一个唯一的转发任务消费许可，
    // 改由 watch 频道广播给 accept 循环与所有连接；notify_one 提前发送也不会丢。
    let (stop_tx, stop_rx) = watch::channel(false);
    let forward_shutdown = Arc::clone(&shutdown);
    let forwarder = tokio::spawn(async move {
        forward_shutdown.notified().await;
        stop_tx.send_replace(true);
    });
    let mut accept_stop = stop_rx.clone();
    tracing::info!(
        listen = %listener.local_addr()?,
        max_connections = app.max_inflight(),
        "DoT 已启动"
    );

    loop {
        while let Some(result) = connection_tasks.try_join_next() {
            if let Err(error) = result {
                tracing::debug!("DoT 连接任务异常结束: {error}");
            }
        }

        let (stream, peer) = tokio::select! {
            _ = accept_stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!("DoT accept 失败: {error}");
                    if !backoff_after_accept_error(&shutdown).await {
                        break;
                    }
                    continue;
                }
            },
        };

        // DoT 没有 HTTP 头：Basic 认证与 secret_path 对它无效，IP 白名单是唯一的
        // 访问控制手段（配置校验保证开了 basic 就一定配了白名单）
        if !app.allows(peer.ip()) {
            tracing::debug!(client = %peer.ip(), "来源 IP 不在白名单，拒绝 DoT 连接");
            continue;
        }

        let Ok(permit) = connections.clone().try_acquire_owned() else {
            tracing::warn!(client = %peer.ip(), "DoT 连接数已达上限，直接关闭");
            continue;
        };
        // 一问一答的小报文：关掉 Nagle，别让延迟 ACK 拖慢响应
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(client = %peer.ip(), "设置 TCP_NODELAY 失败: {error}");
        }

        // 每个连接取当前证书：SIGHUP 重载后新连接自动用新证书。
        // 每连接派生 DoT 专用 TLS 配置：共用证书、清空 ALPN（原因见 dot_server_config）
        let acceptor = TlsAcceptor::from(dot_server_config(config.get_inner()));
        let app = Arc::clone(&app);
        let mut hs_stop = stop_rx.clone();
        let conn_stop = stop_rx.clone();
        connection_tasks.spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = hs_stop.changed() => {}
                result = timeout(IDLE_TIMEOUT, acceptor.accept(stream)) => match result {
                    Ok(Ok(tls)) => handle_connection(tls, app, peer, conn_stop).await,
                    Ok(Err(error)) => tracing::debug!(client = %peer.ip(), "DoT 握手失败: {error}"),
                    Err(_) => tracing::debug!(client = %peer.ip(), "DoT 握手超时"),
                }
            }
        });
    }

    // accept_stop 能变 true 说明 stop_tx.send_replace(true) 已执行完，forwarder 必已结束
    let _ = forwarder.await;
    tracing::info!("DoT 停止接受新连接，等待在途连接完成");
    while let Some(result) = connection_tasks.join_next().await {
        if let Err(error) = result {
            tracing::debug!("DoT 连接任务异常结束: {error}");
        }
    }
    tracing::info!("DoT 已退出");
    Ok(())
}

async fn handle_connection(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    app: Arc<App>,
    peer: SocketAddr,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        // 在途查询已在上一轮完整回完；进入下一次空闲读取前先看关闭标志，不再干等 IDLE_TIMEOUT
        if *stop_rx.borrow_and_update() {
            return;
        }
        // 2 字节长度前缀（RFC 7858 §3.3）
        let mut length = [0u8; 2];
        tokio::select! {
            _ = stop_rx.changed() => return,
            result = timeout(IDLE_TIMEOUT, stream.read_exact(&mut length)) => match result {
                Ok(Ok(_)) => {}
                _ => return, // 空闲超时或对端关闭
            }
        }
        let length = u16::from_be_bytes(length) as usize;
        if length < dns::HEADER_LEN {
            tracing::debug!(client = %peer.ip(), length, "DoT 报文长度非法，关闭连接");
            return;
        }

        let mut request = vec![0u8; length];
        // 只认 Ok(Ok(_))：客户端发了一半就断开时是 Ok(Err(..))，
        // 不能拿半截缓冲区去做校验和转发
        // 尚未发到上游，收到关闭信号可直接断开；一旦进入 app.query 就完整回完在途查询
        tokio::select! {
            _ = stop_rx.changed() => return,
            result = timeout(IDLE_TIMEOUT, stream.read_exact(&mut request)) => match result {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    tracing::debug!(client = %peer.ip(), "DoT 读取报文失败: {error}");
                    return;
                }
                Err(_) => {
                    tracing::debug!(client = %peer.ip(), "DoT 读取报文超时");
                    return;
                }
            }
        }

        let started = Instant::now();
        if let Err(reason) = dns::validate_query(&request) {
            // 构造不出对应的问题段就没法回 FORMERR，直接断开
            tracing::debug!(client = %peer.ip(), reason, "DoT 查询被拒绝，关闭连接");
            return;
        }

        let response = match app.query(&request).await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(proto = %"dot", client = %peer.ip(), error, "DoT 上游失败");
                match dns::servfail(&request) {
                    Some(response) => response,
                    None => return,
                }
            }
        };

        log_query(&response, peer, started);

        let mut framed = Vec::with_capacity(response.len() + 2);
        framed.extend_from_slice(&(response.len() as u16).to_be_bytes());
        framed.extend_from_slice(&response);
        match timeout(IDLE_TIMEOUT, stream.write_all(&framed)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(client = %peer.ip(), "DoT 写回应答失败: {error}");
                return;
            }
            Err(_) => {
                tracing::debug!(client = %peer.ip(), "DoT 写回应答超时");
                return;
            }
        }
    }
}

/// 从 DoH 的 TLS 配置派生 DoT 用的那份：证书与重载来源共用，**清掉 ALPN**
///
/// RFC 7858 不定义 ALPN；RFC 8310 §8.1 只是说 DoT 双方 MAY 用协议 ID `dot`。
/// 而 rustls 的行为是：服务端配了 alpn_protocols 而客户端声明了列表且无交集时，
/// 直接回 no_application_protocol 拒绝握手。实测真实客户端会带非 `dot` 的 ALPN
/// （阿里云那台上 117.71.57.240 连续被拒、握手失败），DoT 端口因此不可用。
///
/// 清空 alpn_protocols 后：客户端不带 ALPN 或带任何值都能连上，只是不协商协议。
/// 不要为了「只暴露 dot」把它填回去——DoT 靠端口和证书识别，不靠 ALPN。
fn dot_server_config(base: Arc<rustls::ServerConfig>) -> Arc<rustls::ServerConfig> {
    let mut config = (*base).clone();
    config.alpn_protocols = Vec::new();
    Arc::new(config)
}

/// 与 DoH 的访问日志同一套字段（DoT 没有 HTTP 状态码，用 rcode 表达结果）
fn log_query(response: &[u8], peer: SocketAddr, started: Instant) {
    let info = dns::inspect(response);
    tracing::info!(
        proto = %"dot",
        client = %peer.ip(),
        rcode = info.as_ref().and_then(|info| info.rcode).unwrap_or("-"),
        bytes = response.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "请求"
    );
    if tracing::enabled!(tracing::Level::DEBUG) {
        tracing::debug!(
            proto = %"dot",
            qname = info
                .as_ref()
                .and_then(|info| info.qname.as_deref())
                .unwrap_or("-"),
            "查询详情"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{app_settings, client_config, query_packet, test_pki, write_temp_file};
    use tokio::net::UdpSocket;
    use tokio_rustls::TlsConnector;

    fn settings(upstream: SocketAddr) -> crate::config::Settings {
        app_settings(upstream, 500, false, 8)
    }

    /// 起一个会回一条 A 记录的 UDP 上游
    async fn answering_upstream() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let mut message = hickory_proto::op::Message::from_vec(&buf[..n]).unwrap();
                message
                    .set_message_type(hickory_proto::op::MessageType::Response)
                    .set_response_code(hickory_proto::op::ResponseCode::NoError);
                let name = message.query().unwrap().name().clone();
                message.add_answer(hickory_proto::rr::Record::from_rdata(
                    name,
                    60,
                    hickory_proto::rr::RData::A("1.2.3.4".parse().unwrap()),
                ));
                let _ = socket.send_to(&message.to_vec().unwrap(), peer).await;
            }
        });
        addr
    }

    /// 会计数的上游：用来断言畸形/截断的请求没有发出去
    async fn counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        (addr, hits)
    }

    /// 只计数、不应答的上游：让请求卡在上游等待上。
    /// 收到第一条查询时通知一次，测试据此判断「名额已被占住」而不是靠 sleep 猜。
    async fn silent_counting_upstream()
    -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>, Arc<Notify>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_seen = Arc::new(Notify::new());
        let counter = Arc::clone(&hits);
        let notifier = Arc::clone(&first_seen);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while socket.recv_from(&mut buf).await.is_ok() {
                if counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    // notify_one 会把许可存下来，测试之后才来取也不会错过；
                    // notify_waiters 只唤醒「此刻已在等待」的人。
                    notifier.notify_one();
                }
            }
        });
        (addr, hits, first_seen)
    }

    async fn silent_upstream() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while socket.recv_from(&mut buf).await.is_ok() {}
        });
        addr
    }

    /// 起 DoT 监听，返回地址
    async fn start_dot(settings: crate::config::Settings, tag: &str) -> (SocketAddr, Vec<u8>) {
        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file(&format!("{tag}-cert"), "pem", &cert_pem);
        let key = write_temp_file(&format!("{tag}-key"), "pem", &key_pem);
        let files = crate::config::TlsFiles {
            cert_file: cert.clone(),
            key_file: key.clone(),
        };
        let config = crate::http::build_tls_config(&files).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(App::new(&settings));
        let shutdown = Arc::new(Notify::new());
        tokio::spawn(async move {
            let _ = serve(listener, config, app, shutdown).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
        (addr, ca.as_ref().to_vec())
    }

    /// 建一条 DoT 连接（握手完成），返回 (流, 协商到的 ALPN)
    async fn dot_connect(
        addr: SocketAddr,
        ca: Vec<u8>,
        alpn: Vec<Vec<u8>>,
    ) -> std::io::Result<(tokio_rustls::client::TlsStream<TcpStream>, Option<Vec<u8>>)> {
        let ca = rustls::pki_types::CertificateDer::from(ca);
        let mut client = client_config(ca);
        client.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(client));
        let stream = TcpStream::connect(addr).await?;
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream,
            )
            .await?;
        let negotiated = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
        Ok((tls, negotiated))
    }

    /// 在已建立的连接上发一条查询并读回应答
    async fn exchange(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
        request: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        let mut framed = Vec::with_capacity(request.len() + 2);
        framed.extend_from_slice(&(request.len() as u16).to_be_bytes());
        framed.extend_from_slice(request);
        tls.write_all(&framed).await?;

        let mut length = [0u8; 2];
        tls.read_exact(&mut length).await?;
        let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
        tls.read_exact(&mut response).await?;
        Ok(response)
    }

    /// 发一条 DoT 查询，返回 (原始应答, 协商到的 ALPN)
    async fn dot_query_with_alpn(
        addr: SocketAddr,
        ca: Vec<u8>,
        request: &[u8],
        alpn: Vec<Vec<u8>>,
    ) -> std::io::Result<(Vec<u8>, Option<Vec<u8>>)> {
        let (mut tls, negotiated) = dot_connect(addr, ca, alpn).await?;
        let response = exchange(&mut tls, request).await?;
        Ok((response, negotiated))
    }

    /// 默认带 ALPN `dot` 的查询
    async fn dot_query(addr: SocketAddr, ca: Vec<u8>, request: &[u8]) -> std::io::Result<Vec<u8>> {
        dot_query_with_alpn(addr, ca, request, vec![b"dot".to_vec()])
            .await
            .map(|(response, _)| response)
    }

    #[tokio::test]
    async fn answers_over_dot() {
        let (addr, ca) = start_dot(settings(answering_upstream().await), "dot-answer").await;
        let response = dot_query(addr, ca, &query_packet("example.com", 0x2468))
            .await
            .expect("DoT 查询应成功");

        assert_eq!(dns::transaction_id(&response), Some(0x2468));
        let info = dns::inspect(&response).expect("应答应可解析");
        assert_eq!(info.rcode, Some("NOERROR"));
        assert_eq!(info.records, 1);
    }

    /// 客户端（Android / stubby）会长期复用一条连接，服务端不能答完就断
    #[tokio::test]
    async fn one_connection_serves_multiple_queries() {
        let (addr, ca) = start_dot(settings(answering_upstream().await), "dot-reuse").await;
        let (mut tls, _) = dot_connect(addr, ca, vec![b"dot".to_vec()])
            .await
            .expect("握手应成功");

        let first = exchange(&mut tls, &query_packet("example.com", 0x1111))
            .await
            .expect("同一条连接上的第一条查询应成功");
        assert_eq!(dns::transaction_id(&first), Some(0x1111));

        let second = exchange(&mut tls, &query_packet("example.net", 0x2222))
            .await
            .expect("同一条连接上的第二条查询应成功");
        assert_eq!(dns::transaction_id(&second), Some(0x2222));
        assert_eq!(dns::transaction_id(&first), Some(0x1111), "ID 不能串");
        assert_eq!(
            dns::inspect(&second).map(|info| info.rcode),
            Some(Some("NOERROR"))
        );
    }

    /// 连接数上限复用 max_inflight：占满后新连接直接关掉，不排队
    #[tokio::test]
    async fn connections_beyond_the_limit_are_closed() {
        let mut config = settings(answering_upstream().await);
        config.upstream.max_inflight = 1;
        let (addr, ca) = start_dot(config, "dot-conn-limit").await;

        // 第一条连接握手成功即占住唯一名额
        let (mut first, _) = dot_connect(addr, ca.clone(), vec![b"dot".to_vec()])
            .await
            .expect("第一条连接应被接受");
        exchange(&mut first, &query_packet("example.com", 1))
            .await
            .expect("占住名额的连接应能查询");

        // 第二条：名额没了，服务端在握手前就关连接
        dot_connect(addr, ca, vec![b"dot".to_vec()])
            .await
            .expect_err("超出连接上限时应被拒绝");

        // 拒绝第二条不能把第一条带下去，也不能泄漏名额
        exchange(&mut first, &query_packet("example.org", 2))
            .await
            .expect("原有连接应仍然可用");
    }

    /// accept 失败后必须真的等一会儿再重试，且退避能被关闭信号打断
    #[tokio::test]
    async fn accept_error_backs_off_and_still_honours_shutdown() {
        // 无关闭信号：等满退避时间才返回「继续循环」
        let idle = Notify::new();
        let started = Instant::now();
        assert!(
            backoff_after_accept_error(&idle).await,
            "没有关闭信号时应继续接受连接"
        );
        assert!(
            started.elapsed() >= ACCEPT_ERROR_BACKOFF,
            "accept 失败后必须退避，否则 fd 耗尽时会自旋"
        );

        // 有关闭信号：返回「该退出」而不是「继续循环」。
        // 这里不设墙钟上界：CI 若把线程挂起超过一个退避间隔就会误红。返回值
        // 已经够判别——没有这条分支的实现会等满 sleep 并返回 true，断言必红。
        let closing = Notify::new();
        closing.notify_one();
        assert!(!backoff_after_accept_error(&closing).await, "应退出循环");
    }

    /// 关闭信号早于监听任务开始等待时也不能丢
    ///
    /// 循环在「等连接」与「退避」之间换的是两个不同的 future，信号若是
    /// notify_waiters 发的，落在两者之间就消失，监听会继续接受连接。
    /// notify_one 会把许可存下来，所以这里先发信号再起 serve，必须立刻退出。
    #[tokio::test]
    async fn shutdown_sent_before_the_loop_starts_is_not_lost() {
        let (cert_pem, key_pem, _ca) = test_pki("localhost");
        let cert = write_temp_file("dot-early-shutdown-cert", "pem", &cert_pem);
        let key = write_temp_file("dot-early-shutdown-key", "pem", &key_pem);
        let config = crate::http::build_tls_config(&crate::config::TlsFiles {
            cert_file: cert.clone(),
            key_file: key.clone(),
        })
        .await
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(App::new(&settings(silent_upstream().await)));

        // 先发信号，再让 serve 进入循环
        let shutdown = Arc::new(Notify::new());
        shutdown.notify_one();

        tokio::time::timeout(
            Duration::from_secs(2),
            serve(listener, config, Arc::clone(&app), shutdown),
        )
        .await
        .expect("关闭信号不该丢：serve 应立即返回")
        .expect("serve 应正常退出");

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "serve 返回后监听应已关闭"
        );
    }

    /// 关闭时必须在途连接处理完（或客户端断开）才退出，不能立刻把连接丢掉
    #[tokio::test]
    async fn shutdown_waits_for_in_flight_connection() {
        let (upstream, _hits, first_seen) = silent_counting_upstream().await;
        let mut config = settings(upstream);
        config.upstream.timeout = Duration::from_millis(500);

        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file("dot-drain-cert", "pem", &cert_pem);
        let key = write_temp_file("dot-drain-key", "pem", &key_pem);
        let tls_config = crate::http::build_tls_config(&crate::config::TlsFiles {
            cert_file: cert.clone(),
            key_file: key.clone(),
        })
        .await
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(App::new(&config));
        let shutdown = Arc::new(Notify::new());
        let mut task = tokio::spawn(serve(listener, tls_config, app, shutdown.clone()));

        let (mut conn, _) = dot_connect(addr, ca.as_ref().to_vec(), Vec::new())
            .await
            .unwrap();
        let request = query_packet("example.com", 9);
        let query = tokio::spawn(async move {
            let response = exchange(&mut conn, &request).await;
            (response, conn)
        });
        tokio::time::timeout(Duration::from_secs(5), first_seen.notified())
            .await
            .expect("查询应到达上游");

        shutdown.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err(),
            "在途连接还没处理完时 serve 不应返回"
        );

        let (response, conn) = query.await.unwrap();
        let response = response.expect("在途查询应收到应答而不是断连");
        assert_eq!(dns::inspect(&response).unwrap().rcode, Some("SERVFAIL"));

        drop(conn);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("客户端断开后 serve 应退出")
            .unwrap()
            .unwrap();

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    /// 多个客户端保持空闲长连接时，收到关闭信号应立即收尾，不等 30 秒 IDLE_TIMEOUT、
    /// 也不需要客户端先断开（单 notify_one 许可广播到全部连接）
    #[tokio::test]
    async fn idle_connections_close_promptly_on_shutdown() {
        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file("dot-idle-stop-cert", "pem", &cert_pem);
        let key = write_temp_file("dot-idle-stop-key", "pem", &key_pem);
        let tls_config = crate::http::build_tls_config(&crate::config::TlsFiles {
            cert_file: cert.clone(),
            key_file: key.clone(),
        })
        .await
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Arc::new(App::new(&settings(answering_upstream().await)));
        let shutdown = Arc::new(Notify::new());
        let mut task = tokio::spawn(serve(listener, tls_config, app, shutdown.clone()));

        let mut conns = Vec::new();
        for _ in 0..3 {
            let (conn, _) = tokio::time::timeout(
                Duration::from_secs(2),
                dot_connect(addr, ca.as_ref().to_vec(), Vec::new()),
            )
            .await
            .expect("空闲连接握手不应超时")
            .unwrap();
            conns.push(conn);
        }
        // 第一条连接先跑通一次查询，确认连接确实可用
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            exchange(&mut conns[0], &query_packet("example.com", 77)),
        )
        .await
        .expect("已有连接上的查询应有回应")
        .unwrap();
        assert_eq!(dns::inspect(&resp).unwrap().rcode, Some("NOERROR"));

        shutdown.notify_one();
        // 测试保持 3 个连接都不断开：serve 仍须在远小于 IDLE_TIMEOUT(30s) 内退出
        tokio::time::timeout(Duration::from_secs(2), &mut task)
            .await
            .expect("空闲长连接不应阻塞关闭")
            .unwrap()
            .unwrap();

        drop(conns);
        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[tokio::test]
    async fn upstream_failure_becomes_servfail() {
        let (addr, ca) = start_dot(settings(silent_upstream().await), "dot-servfail").await;
        let response = dot_query(addr, ca, &query_packet("example.com", 7))
            .await
            .expect("上游失败时应收到 SERVFAIL 而不是断连");

        assert_eq!(dns::transaction_id(&response), Some(7));
        let info = dns::inspect(&response).expect("应答应可解析");
        assert_eq!(info.rcode, Some("SERVFAIL"));
        assert_eq!(info.records, 0);
    }

    #[tokio::test]
    async fn accepts_clients_with_any_or_no_alpn() {
        let (addr, ca) = start_dot(settings(answering_upstream().await), "dot-alpn").await;
        let request = query_packet("example.com", 1);

        // 不带 ALPN：最常见的真实客户端（Android 私人 DNS）
        let (response, negotiated) = dot_query_with_alpn(addr, ca.clone(), &request, Vec::new())
            .await
            .expect("不带 ALPN 的客户端必须能连上");
        assert_eq!(negotiated, None, "不协商任何 ALPN");
        assert_eq!(dns::transaction_id(&response), Some(1));

        // 声明 dot：能连上（服务端不声明列表，所以不会回选 dot）
        let (response, negotiated) =
            dot_query_with_alpn(addr, ca.clone(), &request, vec![b"dot".to_vec()])
                .await
                .expect("声明 dot 的客户端应能连上");
        assert_eq!(negotiated, None);
        assert_eq!(dns::transaction_id(&response), Some(1));

        // 声明别的协议：也必须能连上。rustls 在服务端配了列表且无交集时会直接回
        // no_application_protocol，实测真实客户端带的就是非 dot 的 ALPN。
        let (response, _) = dot_query_with_alpn(
            addr,
            ca,
            &request,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .await
        .expect("DoT 不能因为客户端声明了别的 ALPN 就拒绝握手");
        assert_eq!(dns::transaction_id(&response), Some(1));
    }

    #[tokio::test]
    async fn rejects_clients_outside_the_allowlist() {
        let mut config = settings(answering_upstream().await);
        config.auth.allowed_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        let (addr, ca) = start_dot(config, "dot-acl").await;

        // 127.0.0.1 不在白名单里：连接应被直接关掉
        let result = dot_query(addr, ca, &query_packet("example.com", 1)).await;
        assert!(result.is_err(), "白名单外的客户端不该能用 DoT: {result:?}");
    }

    #[tokio::test]
    async fn allowlist_covers_loopback_when_configured() {
        let mut config = settings(answering_upstream().await);
        config.auth.allowed_cidrs = vec!["127.0.0.1/32".parse().unwrap()];
        let (addr, ca) = start_dot(config, "dot-acl-ok").await;

        let response = dot_query(addr, ca, &query_packet("example.com", 0x55))
            .await
            .expect("白名单内应正常应答");
        assert_eq!(dns::transaction_id(&response), Some(0x55));
    }

    /// DoH 与 DoT 共用同一个 App（同一份许可）：一边占满，另一边也该被挡
    #[tokio::test]
    async fn doh_and_dot_share_the_inflight_limit() {
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncWriteExt;

        let (upstream, hits, first_seen) = silent_counting_upstream().await;
        let mut config = settings(upstream);
        // 给足余量：DoT 查询时 DoH 那条必须还占着名额
        config.upstream.timeout = Duration::from_secs(10);
        config.upstream.max_inflight = 1;

        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file("dot-share-cert", "pem", &cert_pem);
        let key = write_temp_file("dot-share-key", "pem", &key_pem);
        let tls_config = crate::http::build_tls_config(&crate::config::TlsFiles {
            cert_file: cert.clone(),
            key_file: key.clone(),
        })
        .await
        .unwrap();

        // 走生产的装配路径：一个 App 由 assemble 建出，DoT 监听也在那里拉起。
        // 若哪天生产代码改成两边各建一个 App，这个测试就会失败。
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        let (app, _dot_task) = crate::http::assemble(
            &config,
            Some(tls_config),
            Some(dot_listener),
            Arc::new(Notify::new()),
        );

        tokio::spawn(async move {
            let _ = axum::serve(
                http_listener,
                crate::http::router_with(app).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // 用一个 DoH 请求占住唯一名额：上游沉默，它会一直等到超时
        use base64::Engine as _;
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query_packet("example.com", 1));
        let mut doh_conn = TcpStream::connect(http_addr).await.unwrap();
        doh_conn
            .write_all(
                format!("GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        // 等上游真的收到这条查询，而不是睡固定时间猜名额还在
        tokio::time::timeout(Duration::from_secs(5), first_seen.notified())
            .await
            .expect("DoH 查询应到达上游");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "DoH 请求应已到达上游");

        // DoT 这时候拿不到名额：回 SERVFAIL，且不往上游再发一条
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            dot_query(dot_addr, ca.to_vec(), &query_packet("example.com", 2)),
        )
        .await
        .expect("DoT 查询不应挂住")
        .expect("名额被占时应回 SERVFAIL 而不是断连");
        let info = dns::inspect(&response).expect("应答应可解析");
        assert_eq!(info.rcode, Some("SERVFAIL"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "名额被 DoH 占着时 DoT 不该再发一条到上游"
        );

        drop(doh_conn);
        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[tokio::test]
    async fn truncated_frame_is_not_forwarded() {
        let (upstream, hits) = counting_upstream().await;
        let (addr, ca) = start_dot(settings(upstream), "dot-truncated").await;

        let ca = rustls::pki_types::CertificateDer::from(ca);
        let connector = TlsConnector::from(Arc::new(client_config(ca)));
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream,
            )
            .await
            .unwrap();

        // 长度前缀多报 11 字节：缓冲区会被填成「完整查询 + 尾部补零」，
        // 只判超时的话这半截数据仍能通过查询校验并被转发出去
        let query = query_packet("example.com", 0x1234);
        let mut framed = ((query.len() + 11) as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        tls.write_all(&framed).await.unwrap();
        drop(tls);

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "截断的帧不该发往上游"
        );
    }

    #[tokio::test]
    async fn malformed_query_closes_the_connection() {
        let (addr, ca) = start_dot(settings(answering_upstream().await), "dot-malformed").await;

        // 握手与发送都要先断言成功，否则「握手失败」也会让下面的 is_err 通过
        let ca = rustls::pki_types::CertificateDer::from(ca);
        let connector = TlsConnector::from(Arc::new(client_config(ca)));
        let stream = TcpStream::connect(addr).await.expect("TCP 应能连上");
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                stream,
            )
            .await
            .expect("TLS 握手应成功");

        // 12 字节头部、QDCOUNT = 0
        let mut framed = 12u16.to_be_bytes().to_vec();
        framed.extend_from_slice(&[0u8; 12]);
        tls.write_all(&framed).await.expect("写入应成功");

        let mut length = [0u8; 2];
        assert!(
            tls.read_exact(&mut length).await.is_err(),
            "畸形查询应直接断开连接"
        );
    }
}
