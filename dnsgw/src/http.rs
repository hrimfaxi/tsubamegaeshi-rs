use crate::auth::{self, Denial};
use crate::config::Settings;
use crate::dns;
use crate::forward::{Upstream, UpstreamError};
use anyhow::Context;
use axum::Router;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const DNS_MESSAGE: &str = "application/dns-message";

pub struct App {
    settings: Settings,
    upstream: Upstream,
    /// 同时在途的请求上限（= `upstream.max_inflight`）。
    ///
    /// 许可按**请求**持有而不是按上游查询：POST 先读请求体再转发，只限制上游
    /// 那一段的话，慢速上传既不占名额也不返回 503，能把连接和内存占满。
    requests: Arc<Semaphore>,
}

impl App {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            upstream: Upstream::new(settings.upstream.clone()),
            requests: Arc::new(Semaphore::new(settings.upstream.max_inflight)),
            settings: settings.clone(),
        }
    }

    /// 同时在途请求上限。DoT 的连接数上限也用它。
    pub(crate) fn max_inflight(&self) -> usize {
        self.settings.upstream.max_inflight
    }

    /// 来源 IP 是否放行（DoT 没有 HTTP 头，只能靠这一层做访问控制）
    pub(crate) fn allows(&self, ip: std::net::IpAddr) -> bool {
        self.settings.auth.allows(ip)
    }

    /// 转发一次查询，占用一个在途名额（DoT 与 DoH 共用同一个上限）。
    pub(crate) async fn query(&self, request: &[u8]) -> Result<Vec<u8>, String> {
        let _permit = self
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| "在途请求已达 max_inflight".to_string())?;
        self.upstream
            .query(request)
            .await
            .map_err(|error| error.to_string())
    }
}

/// 绑定监听端口并启动服务，直到收到 SIGINT / SIGTERM。
pub async fn serve(settings: Settings) -> anyhow::Result<()> {
    log_startup(&settings);

    // DoH 与 DoT 共用这一份 TLS 配置：SIGHUP 重载一次，两种协议同时生效
    let config = match &settings.tls {
        Some(tls) => Some(build_tls_config(tls).await?),
        None => None,
    };
    // 先绑再起任务：端口被占用能在启动阶段直接报出来
    let dot_listener = match settings.dot {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("绑定 dot.listen {addr} 失败"))?,
        ),
        None => None,
    };

    let shutdown = Arc::new(tokio::sync::Notify::new());
    let drain_deadline = Arc::new(tokio::sync::OnceCell::new());
    let grace = graceful_shutdown_timeout(&settings);
    let (app, dot_task) = assemble(
        &settings,
        config.clone(),
        dot_listener,
        Arc::clone(&shutdown),
    );

    let result = match (settings.tls.clone(), config) {
        (Some(tls), Some(config)) => {
            serve_tls(
                settings,
                tls,
                app,
                config,
                grace,
                Arc::clone(&shutdown),
                Arc::clone(&drain_deadline),
            )
            .await
        }
        _ => {
            serve_plaintext(
                settings,
                app,
                Arc::clone(&shutdown),
                Arc::clone(&drain_deadline),
            )
            .await
        }
    };
    // 通知 DoT 停止接受新连接并等待在途连接收尾。信号处理器里已提前通知过一次
    //（让 DoH 与 DoT 并行 drain），这里再发一次作为兜底。
    // 用 notify_one 而不是 notify_waiters：DoT 循环在「等连接」与「退避」之间
    // 换的是两个不同的 future，通知若落在两者之间，notify_waiters 会直接丢掉，
    // DoT 就会继续接受连接。notify_one 把许可存下来，下一次等待立刻返回。
    // 这里只有一个消费者（dot::serve），所以存一个许可正好。
    shutdown.notify_one();
    if let Some(dot_task) = dot_task {
        // 与 DoH 共享同一个 drain 截止时刻：DoH 若已耗掉大部分 grace，DoT 只花剩余预算，
        // 不再从 DoH 退出时重新起一个完整 grace（否则停机最长可达 2*grace）
        wait_dot_task(dot_task, drain_deadline.get().copied(), grace).await;
    }
    result
}

async fn wait_dot_task(
    dot_task: tokio::task::JoinHandle<()>,
    deadline: Option<tokio::time::Instant>,
    grace: Duration,
) {
    let result = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, dot_task).await,
        None => tokio::time::timeout(grace, dot_task).await,
    };
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!("DoT 任务异常退出: {error}"),
        Err(_) => tracing::warn!(
            grace_ms = grace.as_millis() as u64,
            "DoT 优雅退出超时，强制关闭剩余连接"
        ),
    }
}

/// 组装运行期状态：**一个** `App` 供 DoH 与 DoT 共用，DoT 监听也在这里拉起。
///
/// 生产与测试都走这条路径，这样「两种协议共享同一份并发许可」是被测试锁住的
/// 装配行为，而不是靠测试自己拼装出来的假设。
pub(crate) fn assemble(
    settings: &Settings,
    config: Option<axum_server::tls_rustls::RustlsConfig>,
    dot_listener: Option<TcpListener>,
    shutdown: Arc<tokio::sync::Notify>,
) -> (Arc<App>, Option<tokio::task::JoinHandle<()>>) {
    let app = Arc::new(App::new(settings));

    let dot_task = dot_listener.map(|listener| {
        let config = config.expect("validate() 保证 dot.listen 只在启用 TLS 时存在");
        let dot_app = Arc::clone(&app);
        tokio::spawn(async move {
            if let Err(error) = crate::dot::serve(listener, config, dot_app, shutdown).await {
                tracing::error!("DoT 监听退出: {error}");
            }
        })
    });

    (app, dot_task)
}

fn log_startup(settings: &Settings) {
    // secret_path 本身就是凭据（知道路径即可免 Basic），日志只记是否启用
    tracing::info!(
        listen = %settings.listen,
        tls = settings.tls.is_some(),
        dot = settings.dot.map(|addr| addr.to_string()).unwrap_or_else(|| "-".to_string()),
        cert = settings.tls.as_ref().map(|tls| tls.cert_file.display().to_string()).unwrap_or_else(|| "-".to_string()),
        path = %settings.path,
        secret_path_enabled = settings.secret_path.is_some(),
        upstream = %settings.upstream.addr,
        timeout_ms = settings.upstream.timeout.as_millis() as u64,
        tcp_fallback = settings.upstream.tcp_fallback,
        auth = ?settings.auth.mode,
        "dnsgw 已启动"
    );

    // 只说明 allowed_cidrs 检查的是哪一层，不按 TLS 开关推断拓扑：
    // 前面可能有四层负载均衡器转发 TCP，此时对端仍是那台代理
    if settings.auth.ip_filter_enabled() {
        tracing::info!(
            "auth.allowed_cidrs 只检查 TCP 对端地址；若前面有代理转发、对端是代理，\
             客户端网段限制请配在代理侧，且不要信任客户端可自设的 X-Forwarded-For"
        );
    }
}

/// 优雅退出宽限：读请求体 + 上游查询的完整预算，再留 5 秒收尾
fn graceful_shutdown_timeout(settings: &Settings) -> Duration {
    settings.body_read_timeout + settings.upstream.timeout + Duration::from_secs(5)
}

async fn serve_plaintext(
    settings: Settings,
    app: Arc<App>,
    dot_shutdown: Arc<tokio::sync::Notify>,
    drain_deadline: Arc<tokio::sync::OnceCell<tokio::time::Instant>>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(settings.listen).await?;
    let grace = graceful_shutdown_timeout(&settings);
    let signalled = Arc::new(tokio::sync::Notify::new());
    let notify_signal = Arc::clone(&signalled);
    let serve = axum::serve(
        listener,
        router_with(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = drain_deadline.set(tokio::time::Instant::now() + grace);
        dot_shutdown.notify_one();
        notify_signal.notify_one();
    })
    .into_future();
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => result?,
        _ = async {
            signalled.notified().await;
            tokio::time::sleep(grace).await;
        } => {
            tracing::warn!(
                grace_ms = grace.as_millis() as u64,
                "优雅退出超时，强制关闭剩余连接"
            );
        }
    }

    tracing::info!("dnsgw 已退出");
    Ok(())
}

/// 内置 TLS：acme.sh 产出的 fullchain + key 直接可用（PEM，EC 或 RSA 均可）。
async fn serve_tls(
    settings: Settings,
    tls: crate::config::TlsFiles,
    app: Arc<App>,
    config: axum_server::tls_rustls::RustlsConfig,
    grace: Duration,
    dot_shutdown: Arc<tokio::sync::Notify>,
    drain_deadline: Arc<tokio::sync::OnceCell<tokio::time::Instant>>,
) -> anyhow::Result<()> {
    // 先绑再建服务：端口占用能在启动阶段直接报出来
    let listener = std::net::TcpListener::bind(settings.listen)?;
    listener.set_nonblocking(true)?;

    let handle = axum_server::Handle::new();
    tokio::spawn(serve_signals(
        handle.clone(),
        config.clone(),
        tls,
        grace,
        dot_shutdown,
        drain_deadline,
    ));

    // TCP_NODELAY：hyper 会把响应头与正文分两次写，小应答在 Nagle + 延迟 ACK
    // 下会多等接近一个 RTT（实测 DoH 中位 7.75ms vs DoT 3.92ms，差的就是这一下）
    let acceptor = axum_server::tls_rustls::RustlsAcceptor::new(config.clone())
        .acceptor(axum_server::accept::NoDelayAcceptor::new());
    axum_server::from_tcp_rustls(listener, config)
        .acceptor(acceptor)
        .handle(handle)
        .serve(router_with(app).into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    tracing::info!("dnsgw 已退出");
    Ok(())
}

/// `axum-server` 用的是 `tls-rustls-no-provider`，crypto provider 要自己装。
///
/// 选 ring 而不是 aws-lc-rs：后者需要 cmake + C 工具链，且支持的交叉目标更少
/// （CI 要编 armv7 / i686）。代价是 ring 没有后量子密钥交换，rustls 0.23.48
/// 起把它的 `default_provider` 标了 deprecated——这里明确接受这个取舍。
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub(crate) fn install_crypto_provider() {
    // 重复安装会返回 Err，忽略即可
    let _ = ring_crypto_provider().install_default();
}

/// 建 TLS 配置。`--check` 也走这里，好让「证书与私钥不配对」在预检阶段暴露。
pub(crate) async fn build_tls_config(
    tls: &crate::config::TlsFiles,
) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig> {
    install_crypto_provider();
    axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert_file, &tls.key_file)
        .await
        .with_context(|| {
            format!(
                "加载 TLS 证书失败（cert {}, key {}）",
                tls.cert_file.display(),
                tls.key_file.display()
            )
        })
}

/// SIGINT / SIGTERM 优雅退出；SIGHUP 重载证书（acme.sh 续签后 `systemctl reload`）。
async fn serve_signals(
    handle: axum_server::Handle,
    config: axum_server::tls_rustls::RustlsConfig,
    tls: crate::config::TlsFiles,
    grace: Duration,
    dot_shutdown: Arc<tokio::sync::Notify>,
    drain_deadline: Arc<tokio::sync::OnceCell<tokio::time::Instant>>,
) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt()).ok();
    let mut terminate = signal(SignalKind::terminate()).ok();
    let mut hangup = signal(SignalKind::hangup()).ok();

    loop {
        tokio::select! {
            _ = next_signal(&mut interrupt) => {
                tracing::info!("收到 SIGINT");
                break;
            }
            _ = next_signal(&mut terminate) => {
                tracing::info!("收到 SIGTERM");
                break;
            }
            _ = next_signal(&mut hangup) => {
                match config.reload_from_pem_file(&tls.cert_file, &tls.key_file).await {
                    Ok(()) => tracing::info!(
                        cert = %tls.cert_file.display(),
                        "TLS 证书已重载，新连接使用新证书"
                    ),
                    Err(error) => tracing::error!(
                        "TLS 证书重载失败，继续使用旧证书: {error}"
                    ),
                }
            }
        }
    }

    tracing::info!(
        grace_ms = grace.as_millis() as u64,
        "开始优雅退出，等待在途请求完成"
    );
    let _ = drain_deadline.set(tokio::time::Instant::now() + grace);
    dot_shutdown.notify_one();
    handle.graceful_shutdown(Some(grace));
}

/// 信号流不可用时永久挂起，不影响其它分支
async fn next_signal(stream: &mut Option<tokio::signal::unix::Signal>) -> bool {
    match stream {
        Some(stream) => stream.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

/// 测试用：从 Settings 直接建路由
#[cfg(test)]
pub fn router(settings: Settings) -> Router {
    router_with(Arc::new(App::new(&settings)))
}

pub fn router_with(state: Arc<App>) -> Router {
    let settings = &state.settings;
    let mut router = Router::new().route(&settings.path, dns_route());
    if let Some(secret_path) = &settings.secret_path {
        router = router.route(secret_path, dns_route());
    }

    router
        .layer(middleware::from_fn_with_state(state.clone(), authorize))
        .with_state(state)
}

/// HEAD 显式拒绝：`get()` 默认会顺带处理 HEAD，与「非 GET/POST 一律 405」冲突。
fn dns_route() -> axum::routing::MethodRouter<Arc<App>> {
    get(handle_get).post(handle_post).head(method_not_allowed)
}

async fn method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

async fn authorize(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let path = request.uri().path();
    let is_doh_path =
        path == app.settings.path || app.settings.secret_path.as_deref() == Some(path);

    // 鉴权先判：满载时的 503 不该把 403 / 401 / 404 顶掉，否则调用方与监控
    // 会按文档的状态码语义误判。鉴权只看请求头，代价很低。
    // 只有主路径要求凭据：秘密路径免凭据，未知路径直接交给路由返回 404。
    let require_basic = path == app.settings.path;
    let denial = auth::authorize(
        &app.settings.auth,
        peer.ip(),
        request.headers(),
        require_basic,
    )
    .err();

    let response = match denial {
        Some(Denial::IpNotAllowed) => {
            tracing::debug!(client = %peer.ip(), "来源 IP 不在白名单");
            StatusCode::FORBIDDEN.into_response()
        }
        Some(Denial::Unauthorized) => {
            tracing::debug!(client = %peer.ip(), "Basic 鉴权失败");
            let mut response = StatusCode::UNAUTHORIZED.into_response();
            if app.settings.auth.www_authenticate {
                response.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"dnsgw\""),
                );
            }
            response
        }
        None => {
            // 名额按请求持有，覆盖读请求体阶段；只对真正的 DoH 路径占名额，
            // 未知路径留给路由返回 404。满载直接拒绝，不排队。
            let _permit = if is_doh_path {
                match app.requests.clone().try_acquire_owned() {
                    Ok(permit) => Some(permit),
                    Err(_) => {
                        tracing::warn!(client = %peer.ip(), "在途请求已达 max_inflight，直接拒绝");
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                }
            } else {
                None
            };
            next.run(request).await
        }
    };

    // 访问日志放在中间件里，404 / 405 / 413 这类不进 handler 的请求也能记到。
    // 只记状态码与耗时，不记域名。
    tracing::info!(
        proto = %"doh",
        client = %peer.ip(),
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "请求"
    );
    response
}

#[derive(Deserialize)]
struct DnsParams {
    dns: Option<String>,
}

async fn handle_get(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(params): Query<DnsParams>,
) -> Response {
    let Some(raw) = params.dns else {
        return failure(peer, StatusCode::BAD_REQUEST, "缺少 dns 查询参数");
    };
    match dns::decode_dns_param(&raw) {
        Ok(payload) => respond(app, peer, payload).await,
        Err(reason) => failure(peer, StatusCode::BAD_REQUEST, &reason),
    }
}

async fn handle_post(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let is_dns_message = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(DNS_MESSAGE));
    if !is_dns_message {
        return failure(
            peer,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type 必须是 application/dns-message",
        );
    }
    // 自己读 body 而不用 Bytes 提取器：越界时返回不带正文的 413，
    // 而不是 axum 默认那句会暴露实现细节的错误文本。
    // 读体也必须有截止时间：慢速上传否则会一直占着名额与内存。
    let limit = app.settings.max_body_bytes;
    match tokio::time::timeout(
        app.settings.body_read_timeout,
        axum::body::to_bytes(body, limit),
    )
    .await
    {
        Ok(Ok(body)) => respond(app, peer, body.to_vec()).await,
        Ok(Err(_)) => failure(
            peer,
            StatusCode::PAYLOAD_TOO_LARGE,
            "DNS 报文超过 server.max_body_bytes",
        ),
        Err(_) => failure(
            peer,
            StatusCode::REQUEST_TIMEOUT,
            "读取请求体超时（server.body_read_timeout_ms）",
        ),
    }
}

async fn respond(app: Arc<App>, peer: SocketAddr, request: Vec<u8>) -> Response {
    if request.len() > app.settings.max_body_bytes {
        return failure(
            peer,
            StatusCode::PAYLOAD_TOO_LARGE,
            "DNS 报文超过 server.max_body_bytes",
        );
    }
    if request.len() < dns::HEADER_LEN {
        return failure(peer, StatusCode::BAD_REQUEST, "DNS 报文短于 12 字节头部");
    }
    // 畸形请求不要发往上游：既占上游槽位，也让「应答关联」无从谈起
    if let Err(reason) = dns::validate_query(&request) {
        return failure(peer, StatusCode::BAD_REQUEST, &reason);
    }

    match app.upstream.query(&request).await {
        Ok(response) => {
            let Some(info) = dns::inspect(&response) else {
                return failure(peer, StatusCode::BAD_GATEWAY, "上游应答无法解析");
            };
            let max_age = info.min_ttl.unwrap_or(0);

            if tracing::enabled!(tracing::Level::DEBUG) {
                tracing::debug!(
                    qname = info.qname.as_deref().unwrap_or("-"),
                    rcode = info.rcode.unwrap_or("-"),
                    max_age,
                    bytes = response.len(),
                    "dns 查询详情"
                );
            }

            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
            // private：DNS 应答是给单个客户端的，不能被共享缓存（反代 / CDN）复用。
            // 不用 no-store 是因为那会连客户端自己的缓存一起禁掉，每个查询都要打回网关。
            // 例外是最终仍带 TC 的应答：客户端拿到的是不完整结果（DoH 客户端也没法改走
            // TCP 重查），缓存它只会让不完整结果留得更久，所以这类一律 no-store。
            headers.insert(
                CACHE_CONTROL,
                if dns::is_truncated(&response) {
                    HeaderValue::from_static("private, no-store")
                } else {
                    HeaderValue::from_str(&format!("private, max-age={max_age}"))
                        .unwrap_or_else(|_| HeaderValue::from_static("private, max-age=0"))
                },
            );
            (headers, response).into_response()
        }
        Err(error) => {
            let status = match error {
                UpstreamError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::BAD_GATEWAY,
            };
            failure(peer, status, &error.to_string())
        }
    }
}

/// 失败出口：状态码由中间件的访问日志统一记录，这里只补一条原因，不回显任何服务信息。
fn failure(peer: SocketAddr, status: StatusCode, reason: &str) -> Response {
    tracing::warn!(
        client = %peer.ip(),
        status = status.as_u16(),
        reason,
        "请求失败"
    );
    status.into_response()
}

async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => tracing::warn!("无法监听 SIGTERM: {e}"),
        }
    };
    // 明文模式没有证书可重载，但要吃掉 SIGHUP：默认动作是终止进程，
    // 否则 `systemctl reload` 会把服务直接杀掉
    let hangup = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(mut signal) => loop {
                signal.recv().await;
                tracing::info!("收到 SIGHUP：明文模式没有证书可重载，忽略");
            },
            Err(e) => {
                tracing::warn!("无法监听 SIGHUP: {e}");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = interrupt => tracing::info!("收到 SIGINT"),
        _ = terminate => tracing::info!("收到 SIGTERM"),
        _ = hangup => {}
    }
    tracing::info!("开始优雅退出，等待在途请求完成");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthMode;
    use crate::testutil::{app_settings, client_config, query_packet};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    fn answer_packet(request: &[u8], ttl: Option<u32>) -> Vec<u8> {
        let mut message = Message::from_vec(request).unwrap();
        message
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        if let Some(ttl) = ttl {
            let name = message.query().unwrap().name().clone();
            message.add_answer(Record::from_rdata(
                name,
                ttl,
                RData::A("1.2.3.4".parse().unwrap()),
            ));
        }
        message.to_vec().unwrap()
    }

    async fn mock_upstream_with<F>(build: F) -> SocketAddr
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let response = build(&buf[..n]);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        addr
    }

    /// 带计数的 mock 上游，用来断言畸形请求没有被转发出去
    async fn counting_upstream(
        ttl: Option<u32>,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits = Arc::clone(&counter);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                hits.fetch_add(1, Ordering::SeqCst);
                let response = answer_packet(&buf[..n], ttl);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        (addr, counter)
    }

    /// mock 上游：按 `ttl` 回一条 A 记录；`ttl = None` 回空应答。
    async fn mock_upstream(ttl: Option<u32>) -> SocketAddr {
        mock_upstream_with(move |request| answer_packet(request, ttl)).await
    }

    /// 带 TC 标志、但仍有记录的应答（TTL 300）
    fn truncated_answer_packet(request: &[u8]) -> Vec<u8> {
        let mut packet = answer_packet(request, Some(300));
        packet[2] |= 0x02; // TC
        packet
    }

    /// NXDOMAIN + Authority 里的 SOA（TTL 300、MINIMUM 60）
    fn negative_packet(request: &[u8]) -> Vec<u8> {
        use hickory_proto::rr::rdata::SOA;

        let mut message = Message::from_vec(request).unwrap();
        message
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NXDomain);
        let name = message.query().unwrap().name().clone();
        message.add_name_server(Record::from_rdata(
            name,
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
        message.to_vec().unwrap()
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

    fn settings(upstream: SocketAddr) -> Settings {
        app_settings(upstream, 1000, true, 4)
    }

    async fn start(settings: Settings) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(settings);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        addr
    }

    #[derive(Debug)]
    struct HttpResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl HttpResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        }
    }

    async fn send(addr: SocketAddr, raw: Vec<u8>) -> HttpResponse {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(&raw).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();

        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("响应缺少头部结束标记");
        let head = String::from_utf8_lossy(&response[..split]).to_string();
        let body = response[split + 4..].to_vec();

        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
            })
            .collect();

        HttpResponse {
            status,
            headers,
            body,
        }
    }

    async fn get(addr: SocketAddr, path: &str) -> HttpResponse {
        let raw = format!("GET {path} HTTP/1.1\r\nHost: doh\r\nConnection: close\r\n\r\n");
        send(addr, raw.into_bytes()).await
    }

    async fn post(addr: SocketAddr, path: &str, content_type: &str, body: &[u8]) -> HttpResponse {
        let mut raw = format!(
            "POST {path} HTTP/1.1\r\nHost: doh\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        send(addr, raw).await
    }

    fn encoded_query(name: &str) -> String {
        URL_SAFE_NO_PAD.encode(query_packet(name, 0x1000))
    }

    // ---------- 内置 TLS ----------

    /// 独占创建临时文件（测试里的证书 / 私钥用）
    fn write_temp_file(tag: &str, extension: &str, content: &str) -> std::path::PathBuf {
        use std::io::Write;

        let path =
            std::env::temp_dir().join(format!("dnsgw-{tag}-{}.{extension}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("临时文件已存在，换一个 tag");
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    /// 现场生成一套测试 PKI：自签 CA + 由它签的叶证书（返回叶证书、私钥、CA 的 DER）
    fn test_pki(common_name: &str) -> (String, String, rustls::pki_types::CertificateDer<'static>) {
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

    /// 起一个 TLS 实例，返回地址与配置（配置用来模拟 SIGHUP 重载）
    async fn start_tls(
        settings: Settings,
        cert: &std::path::Path,
        key: &std::path::Path,
    ) -> (SocketAddr, axum_server::tls_rustls::RustlsConfig) {
        let files = crate::config::TlsFiles {
            cert_file: cert.to_path_buf(),
            key_file: key.to_path_buf(),
        };
        let config = build_tls_config(&files).await.unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let app = router(settings);
        let serving = config.clone();
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, serving)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });

        (addr, config)
    }

    /// 发一个 HTTPS 请求；ALPN 可指定，返回 (状态码, 头, 正文, 协商到的 ALPN)
    async fn tls_request(
        addr: SocketAddr,
        client: rustls::ClientConfig,
        alpn: Vec<Vec<u8>>,
        path: &str,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Option<Vec<u8>>), String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsConnector;

        let mut client = client;
        client.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(client));
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| e.to_string())?;
        let negotiated = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|protocol| protocol.to_vec());

        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.map_err(|e| e.to_string())?;

        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or("响应缺少头部结束标记")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or("状态行非法")?;
        let headers = lines
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_string()))
            })
            .collect();
        Ok((status, headers, raw[split + 4..].to_vec(), negotiated))
    }

    #[test]
    fn graceful_timeout_covers_body_and_upstream_budget() {
        let s = settings("127.0.0.1:5353".parse().unwrap());
        let grace = graceful_shutdown_timeout(&s);
        assert!(grace > s.body_read_timeout + s.upstream.timeout);
        assert_eq!(
            grace,
            s.body_read_timeout + s.upstream.timeout + Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn dot_wait_uses_shared_deadline_not_fresh_grace() {
        // 模拟 DoH 已把 grace 用掉大半：共享 deadline 只剩 50ms，而传入的 grace 是 30s。
        // 若错误地重新起一份完整 grace，下面外层 1s 超时就会触发失败。
        let stuck = tokio::spawn(std::future::pending::<()>());
        tokio::time::timeout(
            Duration::from_secs(1),
            wait_dot_task(
                stuck,
                Some(tokio::time::Instant::now() + Duration::from_millis(50)),
                Duration::from_secs(30),
            ),
        )
        .await
        .expect("DoT 等待必须受共享 drain deadline 约束，不能重新起一份完整 grace");

        // 无共享 deadline（非信号异常退出兜底）时正常完成的任务应立即通过
        let quick = tokio::spawn(async move {});
        tokio::time::timeout(
            Duration::from_secs(1),
            wait_dot_task(quick, None, Duration::from_secs(5)),
        )
        .await
        .expect("无 deadline 兜底路径应正常等待完成");
    }

    #[tokio::test]
    async fn tls_mode_serves_doh_over_https() {
        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file("tls-cert", "pem", &cert_pem);
        let key = write_temp_file("tls-key", "pem", &key_pem);
        let (addr, _config) = start_tls(settings(mock_upstream(Some(60)).await), &cert, &key).await;

        let path = format!("/dns-query?dns={}", encoded_query("example.com"));
        let (status, headers, body, alpn) =
            tls_request(addr, client_config(ca), vec![b"http/1.1".to_vec()], &path)
                .await
                .expect("TLS 握手与请求都应成功");

        assert_eq!(status, 200);
        assert_eq!(
            headers
                .iter()
                .find(|(key, _)| key == "content-type")
                .map(|(_, value)| value.as_str()),
            Some("application/dns-message")
        );
        assert_eq!(dns::transaction_id(&body), Some(0x1000));
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[tokio::test]
    async fn tls_offers_http2_via_alpn() {
        let (cert_pem, key_pem, ca) = test_pki("localhost");
        let cert = write_temp_file("tls-alpn-cert", "pem", &cert_pem);
        let key = write_temp_file("tls-alpn-key", "pem", &key_pem);
        let (addr, _config) = start_tls(settings(mock_upstream(Some(60)).await), &cert, &key).await;

        let (_, _, _, alpn) = tls_request(
            addr,
            client_config(ca),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "/dns-query",
        )
        .await
        .expect("握手应成功");

        assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()), "应协商到 HTTP/2");

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[tokio::test]
    async fn reload_swaps_the_served_certificate() {
        // 两套互不相干的 PKI，用来判断服务端到底用的是哪张证书
        let (cert_a, key_a, ca_a) = test_pki("localhost");
        let (cert_b, key_b, ca_b) = test_pki("localhost");
        let cert = write_temp_file("tls-reload-cert", "pem", &cert_a);
        let key = write_temp_file("tls-reload-key", "pem", &key_a);
        let (addr, config) = start_tls(settings(mock_upstream(Some(60)).await), &cert, &key).await;
        let path = format!("/dns-query?dns={}", encoded_query("example.com"));

        assert!(
            tls_request(
                addr,
                client_config(ca_a.clone()),
                vec![b"http/1.1".to_vec()],
                &path
            )
            .await
            .is_ok(),
            "换证书前，信任 CA A 的客户端应能连上"
        );

        // 续签过程中会先写证书、后写私钥。中间这一刻重载必须失败，
        // 且服务要继续用旧证书，不能把自己搞挂
        std::fs::write(&cert, &cert_b).unwrap();
        assert!(
            config.reload_from_pem_file(&cert, &key).await.is_err(),
            "证书与私钥不配对时重载应失败"
        );
        let (status, _, body, _) = tls_request(
            addr,
            client_config(ca_a.clone()),
            vec![b"http/1.1".to_vec()],
            &path,
        )
        .await
        .expect("重载失败后仍应能用旧证书完成 TLS + DoH");
        assert_eq!(status, 200, "重载失败后 DoH 仍应正常服务");
        assert_eq!(dns::transaction_id(&body), Some(0x1000));

        // 私钥也换掉之后，重载成功
        std::fs::write(&key, &key_b).unwrap();
        config.reload_from_pem_file(&cert, &key).await.unwrap();

        assert!(
            tls_request(addr, client_config(ca_a), vec![b"http/1.1".to_vec()], &path)
                .await
                .is_err(),
            "换证书后，只信任 CA A 的客户端应握手失败"
        );
        assert!(
            tls_request(addr, client_config(ca_b), vec![b"http/1.1".to_vec()], &path)
                .await
                .is_ok(),
            "换证书后，信任 CA B 的客户端应能连上"
        );

        std::fs::remove_file(&cert).ok();
        std::fs::remove_file(&key).ok();
    }

    #[tokio::test]
    async fn get_returns_dns_message_with_min_ttl_cache_control() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;
        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;

        assert_eq!(response.status, 200);
        assert_eq!(
            response.header("content-type"),
            Some("application/dns-message")
        );
        assert_eq!(
            response.header("cache-control"),
            Some("private, max-age=60")
        );
        assert_eq!(dns::transaction_id(&response.body), Some(0x1000));
    }

    #[tokio::test]
    async fn post_returns_dns_message() {
        let addr = start(settings(mock_upstream(Some(300)).await)).await;
        let response = post(
            addr,
            "/dns-query",
            "application/dns-message",
            &query_packet("example.com", 0x2000),
        )
        .await;

        assert_eq!(response.status, 200);
        assert_eq!(
            response.header("cache-control"),
            Some("private, max-age=300")
        );
        assert_eq!(dns::transaction_id(&response.body), Some(0x2000));
    }

    #[tokio::test]
    async fn content_type_with_charset_is_accepted() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;
        let response = post(
            addr,
            "/dns-query",
            "Application/DNS-Message; charset=binary",
            &query_packet("example.com", 1),
        )
        .await;
        assert_eq!(response.status, 200);
    }

    #[tokio::test]
    async fn wrong_content_type_is_415() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;
        let response = post(
            addr,
            "/dns-query",
            "application/octet-stream",
            &query_packet("example.com", 1),
        )
        .await;
        assert_eq!(response.status, 415);
        assert!(response.body.is_empty());
    }

    #[tokio::test]
    async fn empty_answer_yields_zero_max_age() {
        let addr = start(settings(mock_upstream(None).await)).await;
        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 200);
        assert_eq!(response.header("cache-control"), Some("private, max-age=0"));
    }

    #[tokio::test]
    async fn truncated_answer_is_not_cacheable() {
        // 关掉 TCP 回退时截断应答会原样返回：private 只挡共享缓存，
        // 客户端自己仍会缓存这份不完整结果，所以必须 no-store
        let mut config = settings(mock_upstream_with(truncated_answer_packet).await);
        config.upstream.tcp_fallback = false;
        let addr = start(config).await;

        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 200);
        assert!(dns::is_truncated(&response.body), "测试前提：应答带 TC");
        assert_eq!(
            response.header("cache-control"),
            Some("private, no-store"),
            "截断应答不能被缓存"
        );
    }

    #[tokio::test]
    async fn negative_answer_caps_cache_by_soa_minimum() {
        let addr = start(settings(mock_upstream_with(negative_packet).await)).await;
        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 200);
        // SOA 记录 TTL 是 300，但否定应答寿命按 MINIMUM=60 封顶
        assert_eq!(
            response.header("cache-control"),
            Some("private, max-age=60")
        );
    }

    #[tokio::test]
    async fn malformed_get_parameters_are_400() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;

        for path in [
            "/dns-query".to_string(),
            "/dns-query?dns=".to_string(),
            "/dns-query?dns=AAAA+AAA".to_string(),
            // 带 = 填充的 base64
            format!(
                "/dns-query?dns={}",
                base64::engine::general_purpose::STANDARD.encode(query_packet("example.com", 1))
            ),
            // 合法 base64url 但只有 4 字节
            format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode([0u8; 4])),
        ] {
            let response = get(addr, &path).await;
            assert_eq!(response.status, 400, "{path}");
        }
    }

    #[tokio::test]
    async fn oversized_payload_is_413() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.max_body_bytes = 64;
        let addr = start(config).await;

        let response = post(addr, "/dns-query", "application/dns-message", &[0u8; 100]).await;
        assert_eq!(response.status, 413);

        // GET 走解码后长度检查
        let response = get(
            addr,
            &format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode([0u8; 100])),
        )
        .await;
        assert_eq!(response.status, 413);
    }

    #[tokio::test]
    async fn malformed_query_is_400_and_never_reaches_upstream() {
        use std::sync::atomic::Ordering;

        let (upstream, hits) = counting_upstream(Some(60)).await;
        let addr = start(settings(upstream)).await;

        // 12 字节头部，QDCOUNT = 0
        let response = post(addr, "/dns-query", "application/dns-message", &[0u8; 12]).await;
        assert_eq!(response.status, 400);

        // 一个应答报文当查询发过来（QR = 1）
        let mut reply = query_packet("example.com", 1);
        reply[2] |= 0x80;
        let response = post(addr, "/dns-query", "application/dns-message", &reply).await;
        assert_eq!(response.status, 400);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "畸形请求不应发往上游");
    }

    #[tokio::test]
    async fn unknown_path_is_404() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;
        for path in ["/", "/dns-query-x", "/dns-query/extra"] {
            assert_eq!(get(addr, path).await.status, 404, "{path}");
        }
    }

    #[tokio::test]
    async fn head_and_other_methods_are_405() {
        let addr = start(settings(mock_upstream(Some(60)).await)).await;

        let head = send(
            addr,
            b"HEAD /dns-query HTTP/1.1\r\nHost: doh\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;
        assert_eq!(head.status, 405);

        for method in ["PUT", "DELETE", "OPTIONS"] {
            let raw =
                format!("{method} /dns-query HTTP/1.1\r\nHost: doh\r\nConnection: close\r\n\r\n");
            assert_eq!(send(addr, raw.into_bytes()).await.status, 405, "{method}");
        }
    }

    #[tokio::test]
    async fn upstream_timeout_is_504() {
        let mut config = settings(silent_upstream().await);
        config.upstream.timeout = Duration::from_millis(100);
        let addr = start(config).await;

        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 504);
    }

    #[tokio::test]
    async fn saturated_requests_are_503() {
        let mut config = settings(silent_upstream().await);
        config.upstream.timeout = Duration::from_millis(1000);
        config.upstream.max_inflight = 1;
        let addr = start(config).await;

        let path = format!("/dns-query?dns={}", encoded_query("example.com"));
        let first = {
            let path = path.clone();
            tokio::spawn(async move { get(addr, &path).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;

        let response = get(addr, &path).await;
        assert_eq!(response.status, 503);
        assert!(response.body.is_empty(), "503 不应带正文");

        assert_eq!(first.await.unwrap().status, 504);
    }

    /// 只发请求头、不发 body：请求会卡在读体阶段
    async fn open_slow_post(addr: SocketAddr, extra_header: &str) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /dns-query HTTP/1.1\r\nHost: doh\r\n{extra_header}\
             Content-Type: application/dns-message\r\nContent-Length: 100\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream
    }

    #[tokio::test]
    async fn slow_request_body_counts_against_the_limit() {
        // 许可按请求持有，所以「卡在读体阶段」的请求也要占名额；
        // 只限制上游那一段的话，慢速上传既不占名额也不会被 503
        let mut config = settings(mock_upstream(Some(60)).await);
        config.upstream.max_inflight = 1;
        let addr = start(config).await;

        let slow = open_slow_post(addr, "").await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 503, "读请求体也应计入 max_inflight");
        drop(slow);
    }

    #[tokio::test]
    async fn saturation_does_not_override_auth_and_routing() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.upstream.max_inflight = 1;
        config.auth.mode = AuthMode::Basic;
        config.auth.username = "admin".to_string();
        config.auth.password = "s3cret".to_string();
        let addr = start(config).await;

        // 带凭据的慢 POST 占住唯一名额
        let credentials = base64::engine::general_purpose::STANDARD.encode("admin:s3cret");
        let slow = open_slow_post(addr, &format!("Authorization: Basic {credentials}\r\n")).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // 未知路径仍是 404，缺凭据仍是 401，都轮不到 503
        assert_eq!(get(addr, "/nope").await.status, 404);
        let path = format!("/dns-query?dns={}", encoded_query("example.com"));
        assert_eq!(get(addr, &path).await.status, 401);

        // 凭据齐全的主路径才吃到 503
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: doh\r\nConnection: close\r\nAuthorization: Basic {credentials}\r\n\r\n"
        );
        assert_eq!(send(addr, raw.into_bytes()).await.status, 503);

        drop(slow);
    }

    #[tokio::test]
    async fn slow_request_body_times_out() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.body_read_timeout = Duration::from_millis(150);
        let addr = start(config).await;

        let mut slow = open_slow_post(addr, "").await;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut response))
            .await
            .expect("应在读体超时后返回")
            .unwrap();
        let status_line = String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        assert!(status_line.contains("408"), "应返回 408: {status_line}");
    }

    #[tokio::test]
    async fn basic_auth_guards_the_main_path() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.auth.mode = AuthMode::Basic;
        config.auth.username = "admin".to_string();
        config.auth.password = "s3cret".to_string();
        let addr = start(config).await;

        let path = format!("/dns-query?dns={}", encoded_query("example.com"));
        let unauthorized = get(addr, &path).await;
        assert_eq!(unauthorized.status, 401);
        assert!(
            unauthorized.header("www-authenticate").is_none(),
            "默认不回 WWW-Authenticate"
        );

        let credentials = base64::engine::general_purpose::STANDARD.encode("admin:s3cret");
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: doh\r\nConnection: close\r\nAuthorization: Basic {credentials}\r\n\r\n"
        );
        assert_eq!(send(addr, raw.into_bytes()).await.status, 200);
    }

    #[tokio::test]
    async fn secret_path_skips_basic_auth() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.auth.mode = AuthMode::Basic;
        config.auth.username = "admin".to_string();
        config.auth.password = "s3cret".to_string();
        config.secret_path = Some("/dns-query-9f8a7b6c".to_string());
        let addr = start(config).await;

        let response = get(
            addr,
            &format!("/dns-query-9f8a7b6c?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 200);

        // 主路径仍然要求凭据
        assert_eq!(
            get(
                addr,
                &format!("/dns-query?dns={}", encoded_query("example.com"))
            )
            .await
            .status,
            401
        );
    }

    #[tokio::test]
    async fn malformed_upstream_answer_is_502() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                // 头部与问题段都对得上，但 ANCOUNT 声称有记录却没给出内容
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply[6] = 0;
                reply[7] = 1;
                let _ = socket.send_to(&reply, peer).await;
            }
        });

        let addr = start(settings(addr)).await;
        let response = get(
            addr,
            &format!("/dns-query?dns={}", encoded_query("example.com")),
        )
        .await;
        assert_eq!(response.status, 502);
    }

    #[tokio::test]
    async fn unknown_path_is_404_even_when_basic_auth_is_on() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.auth.mode = AuthMode::Basic;
        config.auth.username = "admin".to_string();
        config.auth.password = "s3cret".to_string();
        config.secret_path = Some("/dns-query-9f8a7b6c".to_string());
        let addr = start(config).await;

        // 未带凭据访问未知路径：应是 404，不能因为鉴权先命中而泄露 401
        assert_eq!(get(addr, "/nope").await.status, 404);
        assert_eq!(get(addr, "/").await.status, 404);
    }

    #[tokio::test]
    async fn oversized_payload_has_no_body() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.max_body_bytes = 64;
        let addr = start(config).await;

        let response = post(addr, "/dns-query", "application/dns-message", &[0u8; 100]).await;
        assert_eq!(response.status, 413);
        assert!(response.body.is_empty(), "413 不应带任何正文");
    }

    #[tokio::test]
    async fn ip_outside_whitelist_is_403() {
        let mut config = settings(mock_upstream(Some(60)).await);
        config.auth.allowed_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        let addr = start(config).await;

        let path = format!("/dns-query?dns={}", encoded_query("example.com"));
        assert_eq!(get(addr, &path).await.status, 403);
        assert_eq!(get(addr, "/dns-query").await.status, 403);
    }
}
