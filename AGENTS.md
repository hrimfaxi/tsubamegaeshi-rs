# AGENTS.md

## 概述

燕返 (Tsubame Gaeshi) — 轻量级 DNS 分流工具，专为 OpenWrt 设计，Rust 实现。单二进制，无 C 依赖，无 OpenSSL。

仓库是 workspace，含两个包：根包 `tsubamegaeshi-rs`（DNS 分流主程序）与 `dnsgw/`（DoH / DoT 前置网关，见下文「dnsgw」一节）。

## 构建与测试

```bash
cargo build                          # debug 构建（只构建根包）
cargo build --release                # 体积优化 (opt-level "z", LTO, strip, panic=abort)
cargo test                           # 运行根包的单元测试（各模块内联 #[cfg(test)]）
cargo test -- <module_name>          # 运行单个模块的测试，如 `cargo test -- cache`
cargo test --workspace               # 根包 + dnsgw 一起测
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check           # 格式检查
sh scripts/test_update_restart.sh    # 更新脚本 restart 分支的测试（不走 cargo）
sh scripts/test_linux_install.sh     # systemd 安装脚本的离线测试（不走 cargo）
```

`contrib/` 里的 shell 只有一处带测试：`scripts/test_update_restart.sh` 用假的 `systemctl` / `service` 驱动 `update_tsubamegaeshi_files.sh` 里真实的 `restart_service`，断言退出码与输出。改那个函数就顺手跑一遍——它覆盖的是「脚本报了成功但服务没重启」这类只能靠日志看出来的错。

`scripts/linux_install.sh`（systemd 一键安装）另有一份离线测试 `scripts/test_linux_install.sh`：不联网、不碰 `/`，安装全落在 `--root` 沙箱里、二进制用桩。它盯两件事——内嵌的模板单元必须和 `contrib/etc/systemd/system/tsubamegaeshi-rs@.service` **逐字节一致**（改单元要改两处，测试会拦），以及架构 → 产物名的映射。安装脚本一律下 **musl 静态**产物，不做 libc 判定。

`cargo build` / `cargo test` 不带 `--workspace` 时**只作用于根包**，OpenWrt 脚本与 Makefile 因此不会顺带构建 `dnsgw`。CI 用的是 `--all`（即 `--workspace`），两边都会跑到——**但 MIPS 目标除外**：`dnsgw` 依赖 rustls/ring，ring 的 perlasm 只有 x86 / x86_64 / arm / aarch64 四个后端，**MIPS 明确不支持**（aws-lc-rs 同样不支持，且目标覆盖更窄），所以那四个矩阵项只构建 / lint 根包（见 `release.yml` 的 `packages` 字段）。OpenWrt 上只部署主程序，不部署 `dnsgw`。

OpenWrt MIPS 目标交叉编译使用 `cross`（见 `Cross.toml`），日常开发不需要。

### OpenWrt 交叉编译与部署

`openwrt-build.sh` 是唯一的实现，`openwrt-{aarch64,x86_64,ramips}.sh` 只是三行 wrapper：

```bash
./openwrt-aarch64.sh            # 没配目标路由器时用 gum 选（只编译不部署也可）
./openwrt-aarch64.sh <路由器>   # 指定这一次的目标
./openwrt-aarch64.sh select     # 重选 SDK 与目标路由器
```

- SDK 不写死在脚本里：扫 `$SDK_ROOT`（默认 `~/temp`）下所有 `openwrt-sdk-*`，按 `staging_dir/toolchain-*` 目录名判架构，选定结果缓存在本机的 `.sdk-<arch>.conf`。ramips 走 `cross +nightly -Z build-std`，不用 SDK。
- 目标路由器按架构分别记在本机的 `.deploy.conf`（`TARGET_aarch64` / `TARGET_x86_64` / `TARGET_ramips`），候选默认取 `~/.ssh/config` 的 Host 别名。`.deploy.conf` 与 `.sdk-*.conf` 都不入库，字段见 `.deploy.conf.example`。
- `Cargo.toml` 的 release profile 已 `strip = true`，脚本不再跑外部 strip；upx 在 cargo 产物的**副本**（`*.deploy`）上压，避免硬链接与「AlreadyPacked」把失败伪装成跳过。
- 部署只覆盖 `/usr/bin/tsubamegaeshi-rs` 和 `/usr/libexec/*.sh`，然后 `service tsubamegaeshi-rs restart`；`/etc/tsubamegaeshi-rs/` 下的配置与数据不动。

## Rust 工具链

- **Edition 2024**（`Cargo.toml` 第 4 行）— 要求 rustc >= 1.85
- 稳定版工具链，不使用 nightly 特性

## 架构

单线程 accept + tokio 逐请求 spawn 模型。所有源码在 `src/`。

| 模块 | 职责 |
|---|---|
| `main.rs` | CLI、配置加载、组装、启动/关闭 |
| `server.rs` | 核心 DNS 服务器：接收循环、路由逻辑、上游查询、GeoIP 判断 |
| `dns_utils.rs` | DNS 报文构造（A、AAAA、HTTPS/SVCB、NODATA、SERVFAIL）、TTL 提取、ID 重写 |
| `cache.rs` | LRU 缓存，TTL 感知过期，异步 mutex |
| `domain_utils.rs` | 域名规范化（`canonical_domain`）、后缀匹配、强制列表检查 |
| `pollution.rs` | DNS 污染检测：GFW IPv6 特征（2001::、Facebook 2a03:2880）、自定义 IP 列表、原始包 IP 提取 |
| `gfwlist.rs` | GFWList Base64 解码 → 布隆过滤器域名检查 |
| `adblock.rs` | AdBlock Plus 规则解码 → HashSet 精确集合匹配（无布隆；`adblock_fp_rate` 仅作旧配置兼容保留） |
| `mark_sites.rs` | nftables 自动标记：已解析 IP 通过 `/usr/sbin/nft` CLI 添加到 nft set |
| `task_guard.rs` | 任务生命周期管理，CancellationToken，带超时的优雅关闭 |
| `config.rs` | TOML 配置结构体，校验规则 |

### 请求流程（server.rs:997 `handle_request`）

1. 解析 DNS 报文，提取查询类型（A/AAAA/HTTPS/其他）
2. AAAA 被禁用？→ NODATA
3. Hosts 覆盖？→ 返回预设 IP
4. AdBlock 命中？→ 0.0.0.0 / :: / NODATA
5. 缓存命中？→ 返回缓存结果（ID 重写）
6. 静态规则：special_suffixes → force_domestic → force_foreign → GFWList 布隆
7. 默认路径：并发查国内上游（竞速，软失败不判胜）→ 检查结果（污染/GeoIP）→ 回退到国外上游（同样竞速 + 带污染检测）

## 关键注意事项

- **hickory-proto HTTPS/SVCB 序列化问题**：`RecordType::HTTPS` + `RData::SVCB` 调用 `to_vec()` 会 panic。`pollution.rs` 中的测试使用手写原始字节数组（`https_raw_packet()`）。不要尝试用 hickory 的 `Record` API 构造 HTTPS 响应来测试。
- **MarkSites 使用子串匹配**，不是后缀匹配（`mark_sites.rs:108`）。`"google"` 模式会匹配 `"notgoogle.com"`，这是有意设计。
- **nft 二进制路径硬编码**为 `/usr/sbin/nft`（`mark_sites.rs:45,64`）。
- **`pollution.rs:65` 的 `FB_COMBOS` 数组必须保持有序**——使用 `binary_search` 查找。添加新的 Facebook 污染前缀时，按升序插入。
- **缓存 key** 为 `(domain: String, qtype: u16)` — domain 必须已经规范化（小写、无尾部点号）。
- **`foreign_query`** 每次查询使用独立的临时 UDP socket（不是共享监听 socket），以支持多接收污染过滤循环。
- **上游是列表**：`special_upstream` / `domestic_upstream` / `foreign_upstream` 用 `OneOrMany`（字符串或数组），`main.rs` 经 `parse_upstreams()` 归一化为非空 `Vec<SocketAddr>`。多个上游时由 `race_queries()` 并发竞速：先返回有效应答的胜出，其余 future 直接 drop（abort，临时 socket 关闭）。
- **判胜条件是"有效应答"**（`classify_answer()` → `RaceVerdict`）：报文必须能完整解析、`MessageType::Response`、ID 与问题段（qtype + query_class + 小写化后的 name）都与请求一致，才算 `Usable`；`ServFail` / `Refused` → `SoftFailure`；能收但解析不了/不是应答 → `Unusable`；ID 或问题段对不上 → `Irrelevant`。
- **`classify_answer()` 的判定顺序是"关联性 → RCODE"**：ID / 问题段校验必须排在 RCODE 分类之前，否则一个 ID 或问题段对不上的 SERVFAIL 会被误标为 `SoftFailure`（两者都不判胜，但四态语义和测试预期会不一致）。
- **fallback 语义**：没有任何 `Usable` 应答时返回最先到达的 fallback 报文（保留上游原始 RCODE，而非合成 SERVFAIL）；一个 fallback 都没有（全部超时/socket 错误）才返回 `None`，由调用方合成 SERVFAIL。所以 `race_queries` 必须拿到原始 request 才能判胜。
- **只有 `SoftFailure` 能兜底**：SERVFAIL / REFUSED 与请求对得上，只是上游自己失败，转发它保留真实 RCODE。`Unusable`（解析不了、不是应答）与 `Irrelevant`（ID 或问题段不符）都无法确认属于本次查询，一律丢弃——转发它们等于把来路不明的报文交给客户端（上游把请求原样回送时尤其明显），此时由调用方合成 SERVFAIL。单上游也走 `race_queries`，不能绕过 `classify_answer`（`send_dns_query` 只校验事务 ID）。
- **`foreign_query_filtered()`**（server.rs，自由函数）是国外上游的多包接收 + 污染过滤循环，`foreign_query_inner()` 只做"污染检查是否开启"的分支；抽成自由函数是为了能在测试里与竞速组合（`test_foreign_query_filtered_races_with_pollution_checking`）。
- **`query_upstream_once()`**（server.rs，自由函数）是单次「发一次收一次」的查询，`send_dns_query()` 的重试循环与竞速路径共用；它拿 `timeout` 参数而不是 `self.timeout`，因此可以在测试里直接对真实 UDP mock 上游使用。
- **`in_flight` 计数器**（server.rs:77 字段，读取在 `run()`）使用 relaxed 原子序 + RAII guard 递减——防止 tproxy 成环时打满服务器。
- **IPv6 双栈绑定**（server.rs:1309）使用 `socket2` 的 `set_only_v6(false)` 在同一 socket 上同时接受 v4 和 v6。

## dnsgw（DoH / DoT 前置网关）

`dnsgw/` 是独立 crate（workspace 成员），把上游本地分流器（`127.0.0.1:5336`）封装成 RFC 8484 DoH / RFC 7858 DoT 服务。引入 `axum` / `hyper` 等依赖，因此**刻意不放在根包里**，根二进制的编译图不受影响。

| 模块 | 职责 |
|---|---|
| `main.rs` | CLI（`--config` / `--listen` / `--path` / `--upstream` / `--log-level` / `--check`）、配置加载与 CLI 覆盖 |
| `config.rs` | TOML 结构体 + `validate()` 归一化成 `Settings`（字符串解析成 `SocketAddr` / `Duration` / `IpNet`） |
| `http.rs` | axum 路由、鉴权中间件、GET/POST 处理、访问日志、优雅退出 |
| `forward.rs` | UDP socket 池、应答关联校验、TC → TCP 重查、超时映射 |
| `dns.rs` | base64url 解码、问题段比对、最小 TTL 提取 |
| `auth.rs` | Basic 凭据校验（长度安全的比较）与 CIDR 白名单 |

- **两种运行模式**：内置 TLS（`[tls] enabled = true`，rustls + ALPN `h2`/`http/1.1`，可直接绑公网地址），或明文回环 + 反代终止 TLS（`server.listen` 非回环时 `validate()` 直接拒绝——明文模式下 Basic 凭据与 DNS 查询都是裸的）。
- **DoT（RFC 7858）可选并存**：`[dot] listen = "0.0.0.0:853"`（必须同时启用 `[tls]`，共用同一份证书）。实现在 `dot.rs`：TLS 握手后按 2 字节长度前缀收发 DNS 报文（**这份 TLS 配置不声明 ALPN**：RFC 7858 不定义它，RFC 8310 只说 MAY 用 `dot`，而 rustls 在服务端配了列表、客户端声明了列表且无交集时会直接回 `no_application_protocol` 拒握手——实测真实客户端就带非 `dot` 的 ALPN，DoT 端口因此不可用；清空后带不带、带什么都能连），转发走 `App::query()`——与 DoH 共用同一个上游和同一个 `max_inflight` 许可。每个连接用 `config.get_inner()` 取当前证书，所以 SIGHUP 重载对两种协议同时生效。上游失败时回 SERVFAIL（`dns::servfail()`）而不是断连；畸形查询直接断开。空闲 30 秒关闭；停机信号到来时经内部 `watch` 广播给所有连接（外部 `shutdown: Arc<Notify>` 仍只被唯一转发任务以 `notify_one` 消费，兼容提前发许可语义），打断空闲读取与握手中连接、让已在途的上游查询完整回完后再退出，drain 预算与 DoH 共享同一个截止时刻。并发连接数上限复用 `max_inflight`。日志与 DoH 同一套字段（`proto=dot` + `rcode` 代替 HTTP 状态码）。**访问控制只有 `allowed_cidrs`**：DoT 没有 HTTP 头，Basic 认证与 `secret_path` 对它不生效，所以在 accept 阶段就按对端 IP 过滤；`auth.mode = "basic"` 又没配 `allowed_cidrs` 时 `validate()` 直接拒绝启动，避免「以为有鉴权、实际是公开解析器」。反过来这层没有兜底：`auth.mode = "none"` + 空 `allowed_cidrs` 时应用层不限来源——**任何能连到该端口的客户端都能查**；端口若对公网可达就是公开解析器（DoH 的 `secret_path` 在这里帮不上）。只自用要配 `allowed_cidrs` 或用防火墙限源，`config.example.toml` 的 `[dot]` 段已写明。注意「应用层不限来源」与「网络层允许公网接入」是两件事：只绑内网地址且没有公网转发的部署，公网是连不进来的。
- **证书按 acme.sh 的产物设计**：PEM 证书链 + PEM 私钥，EC（acme.sh `--ecc` 默认）与 RSA 都支持。`--cert` / `--key` 可覆盖配置里的路径，便于 systemd 把 `LoadCredential` 交付的副本传进来。`--check` 会真的建一次 `RustlsConfig`，所以「证书与私钥不配对 / PEM 损坏」在预检阶段就暴露。
- **crypto provider 用 ring**（`install_crypto_provider()`）：`axum-server` 用的是 `tls-rustls-no-provider`，provider 要自己装。不选 aws-lc-rs 是因为它需要 cmake、支持的交叉目标更少；代价是 ring 没有后量子密钥交换，而且 ring 自己的汇编也要 C 交叉工具链（CI 里 `cross` 提供，MIPS 目标直接不支持），rustls 0.23.48 起把 `ring::default_provider` 标了 deprecated，代码里显式 `#[allow(deprecated)]` 并注明取舍。
- **SIGHUP 重载证书**：`serve_signals()` 在 SIGINT / SIGTERM 之外还监听 SIGHUP，收到就 `reload_from_pem_file` 重建配置并原子替换（新连接用新证书，已有连接不受影响）；重载失败只记 error、继续用旧证书。明文模式下也吃掉 SIGHUP（否则 `systemctl reload` 的默认动作会直接杀掉进程），只打一条日志说没有证书可重载。
- **注意 LoadCredential 与重载的关系**：凭据是**启动时**的快照，acme.sh 续签后 SIGHUP 只会重读旧快照，所以示例单元用 `--reloadcmd "systemctl restart dnsgw"`；只有直接读磁盘文件时才用 SIGHUP 做零中断续签。
- **状态码语义**：`GET`/`POST` 之外的任何方法（含 `HEAD`，axum 的 `get()` 默认会顺带处理 HEAD，因此显式 `.head()` 顶掉）→ 405；路径不匹配 → 404；Content-Type 不符 → 415；报文短于 12 字节或不是单问题查询 → 400；超过 `max_body_bytes` → 413（正文为空，不带 axum 的默认错误文本）；读请求体超时（`server.body_read_timeout_ms`）→ 408；上游超时 → 504；上游不可达 / 应答无效 → 502；在途请求达到 `upstream.max_inflight` → 503（立即拒绝，不排队）。**判定顺序是「鉴权 → 过载保护 → 路由」**：满载的 503 只作用于真正的 DoH 路径，不会把 403 / 401 / 404 顶掉——否则调用方与监控会按文档语义误判。但**过载保护在路由之前**，所以已通过鉴权的 DoH 路径上满载时 **503 优先于 405**（方法判断要靠路由，中间件不重复实现一遍）：实测满载时带正确凭据的 `HEAD` / `PUT /dns-query` 都返回 503 而不是 405。
- **`server.path` / `secret_path` 只接受字面量字符**（字母、数字、`- _ . ~ /`）。axum 把 `{name}` 当捕获模式、`:name` / `*name` 在注册路由时 panic；而鉴权中间件是拿配置字符串与请求路径做**字面**比较来决定 `require_basic` 的，一旦配置成模式，真实路径与之不等 → Basic 鉴权被整条绕过。别为了「支持参数路径」放宽这个白名单。另外校验报错对 `secret_path` 只报字段名与规则，**不回显原值和其中的字符**——它本身就是凭据，一次笔误不能把它写进 stderr / journal。`Config::load` 的 TOML 解析错误同样不能原样透出：toml 的 `Display` 会带出错行的源码片段，类型错误还会把值放进引号里回显（`password = 123456` 漏写引号就是这条路径）。因此只保留「文件名:行:列」，**连 `message()` 都不输出**——它会在类型错误里按 Debug 形式回显值，含转义引号时按引号配对过滤会漏出尾部（实测 `timeout_ms = "fake\"secret-tail"` 能漏出 `secret-tail`）。位置足以让运维自己看那一行。
- **`auth.allowed_cidrs` 过滤的是 TCP 对端地址**，对端是谁取决于链路：直连（或转发保留源地址）时是客户端，**若转发后看到的是代理地址**，那就是那台代理。**不要按 `tls.enabled` 推断拓扑**——dnsgw 自己终止 TLS 不代表对端就是客户端。看到的是代理地址时，客户端网段限制要配在代理侧（不要信任客户端可自设的 `X-Forwarded-For`）。白名单**不必**覆盖监听地址（运行时比的是 TCP 对端，反代完全可能从别的地址连入，例如 listen `127.0.0.2` 而反代从 `127.0.0.1` 连），因此既不做启动期硬校验，也不按监听地址发条件告警——启动时任何「白名单 vs 监听地址」的推断都会误报正常配置、漏报真正的全 403 配置，只保留一条「过滤的是 TCP 对端」的通用告警。
- **鉴权只作用于主路径**：中间件里 `require_basic = path == server.path`。未知路径必须放行给路由回 404，否则未带凭据的探测会得到 401，等于暴露「这里有鉴权服务」。IP 白名单则对所有路径生效。
- **`Cache-Control` 取 Answer / Authority / Additional 的最小 TTL，但跳过 OPT 记录**——OPT 的 TTL 字段装的是扩展 RCODE / 版本 / DO 标志，计入最小值会让几乎所有带 EDNS 的应答变成 `max-age=0`。
- **否定应答按 RFC 2308 §5 用 SOA `MINIMUM` 封顶**：寿命是 `min(SOA TTL, SOA MINIMUM)`，只看记录 TTL 会把否定结果缓存过久（域名恢复后客户端还看旧答案）。判定条件是「Answer 为空 **或** RCODE 为 NXDOMAIN **或** Answer 里没有所问类型的记录」。前两条不够：RFC 2308 §2.1 允许 NXDOMAIN 的 Answer 段带 CNAME；而 NODATA（别名目标缺少所问类型的记录）也是 Answer 非空 + Authority 有 SOA，只看 Answer 是否为空会把这类否定结果按 CNAME 的 TTL 缓存过久。
- **`Cache-Control` 一律带 `private`**：DNS 应答只属于单个客户端，不能被共享缓存（反代 / CDN）复用。没用 `no-store` 是因为那会连客户端本地缓存一起禁掉，每个查询都要打回网关。**例外**：最终仍带 TC 的应答发 `private, no-store`——客户端拿到的是不完整结果（DoH 客户端也没法改走 TCP 重查），`private` 挡不住它自己的缓存，缓存下来只会让不完整结果留得更久。
- **每次查询用独立的已连接 UDP socket，不复用**：RFC 8484 §4.1 建议 DoH 客户端把 DNS ID 固定为 0，于是「同域名 + 同 ID」是常态。复用 socket 时上一轮超时后迟到的应答会被内核投递到同一个 socket，与本次请求的 ID/问题段完全一致，无从区分；独立 socket 换临时端口，迟到应答投递到已关闭端口被内核丢弃。并发上限 `upstream.max_inflight` 由 **HTTP 中间件按请求持有**（`http::App.requests`），不是按上游查询：POST 先读请求体再转发，若只限制上游那一段，慢速上传既不占名额也不会被 503，能把连接和内存占满。许可因此覆盖「读请求体 + UDP + TCP 全流程」，且只对 `server.path` / `secret_path` 占名额（未知路径直接交给路由返回 404）。`Upstream::query` 自己不再做并发限制。请求头读取超时与连接数上限仍属反代职责（`axum::serve` 不暴露 hyper 的 `header_read_timeout`）。
- **UDP 接收缓冲取 65535**（`u16::MAX`，DNS 报文长度字段的上限）。客户端可以在 EDNS 里声明更大的载荷，上游也可能回一个超过 4096 字节、不带 TC 的合法应答；缓冲不够时 `recv()` 静默丢掉尾部、内核不会替 DNS 置 TC，于是既不触发 TCP 重查、解析也大概率失败（表现为 502）。
- **已知协议偏差：RFC 8484 §6 要求 `MUST ignore` 客户端在 EDNS 里声明的 UDP 载荷大小，我们目前是原样转发**（不改写请求里的 OPT）。所以上游可能按客户端声明的较小值截断：同一条 DoH 查询会因为那个值拿不到完整应答，对 UDP-only 的燕返 来说只能截断着回去。**别把这条描述成合规**——发布说明里要写明这是当前限制。扩大接收缓冲只解决了网关本地截断，与 §6 无关；要满足 §6 得改转发行为（抬到 65535 或删掉该值），而且即便如此 UDP-only 上游仍可能自己截断，那时只能靠上游监听 TCP + 显式打开 `tcp_fallback`。
- **请求先校验再转发**：`dns::validate_query()` 用 hickory 解析，要求 QR=0 且恰好一个问题，否则 400 且不发往上游（畸形请求既占上游槽位，也让应答关联无从谈起）。
- **应答关联校验**：复用 socket 会收到上一个请求的迟到应答，因此要求 QR 置位 + 事务 ID 一致 + 问题段**原始字节**相同（名字部分大小写不敏感，qtype/qclass 精确比较），不匹配就继续等；TCP 路径同样校验。问题段不能用「拼成点分字符串」比较——标签里允许出现 `.` 字节，`a.b` 单标签与 `a`+`b` 双标签会撞成同一个名字。
- **systemd 单元用 `LoadCredential=` 交付配置**：配置里有 Basic 密码与 `secret_path`，属于凭据。源文件保持 `root:root 0600`，systemd 会复制一份到 `%d`（凭据目录）供 `DynamicUser` 读取；配置由主程序启动时校验。**不要加 `ExecStartPre=--check`**：预检失败同样算服务失败，照样触发 `Restart=on-failure`，只是把校验做两遍。另外**别指望默认限速能停住重试**：`RestartSec=2` 下 6 次尝试已经跨过默认的 10 秒窗口，实测 26 秒内重启 11 次仍在 auto-restart。要限制就显式设 `StartLimitIntervalSec` / `StartLimitBurst` 并实测。
- **日志**：访问日志在中间件里打（状态码 + 耗时 + 客户端 IP，**不含域名**），404/405/413 这类不进 handler 的请求也能记到；域名与 RCODE 只在 `debug` 级别额外输出一行。

- **超时预算必须大于上游分流器「整条请求」的预算**：燕返 对每个请求的硬上限是 `query_timeout_sec * 3`（`server.rs` 的 `timeout(server.timeout * 3, ...)`，默认 10 秒 → **30 秒**），期间可能先耗尽国内上游预算再回退国外。所以 `upstream.timeout_ms` 默认 31000，只按单次预算（10s）设会提前丢掉本可成功的回退结果。反代侧读超时还要再大一些（例如 35s）。（本机那台常驻实例的上游指向一个已停掉的 mock，实测 `example.com` 要跑满 8 秒才回 SERVFAIL——那是它在重试死上游，不是真实线路的延迟。）
- **`tcp_fallback` 默认关闭**：燕返 只有 UDP 监听（`src/` 里没有任何 `TcpListener`），TC 之后走 TCP 必然 `Connection refused`，默认打开等于把截断应答变成 502。上游换成 unbound / dnsmasq 这类同时监听 TCP 的实现时才打开。

```bash
cargo build -p dnsgw --release
./target/release/dnsgw --config dnsgw/config.example.toml --check    # 只校验配置
./target/release/dnsgw --config dnsgw/config.example.toml --probe    # 部署检查：真发一次查询
```

`--probe [DOMAIN]` 分别跑一次 UDP 与 TCP 并打印耗时 / RCODE / 记录条数，用来确认超时预算够不够、TCP 重查是不是真的可用（上游没监听 TCP 时会直接给出提示）。退出码来自**一次真实的 `Upstream::query`**（UDP；带 TC 且开了回退时改走 TCP，两段共用一个预算）——即「现在真发一个查询会不会成功」。下面两行 `诊断 UDP` / `诊断 TCP` 是分开跑的、各用独立预算，只用来区分「UDP 慢」和「TCP 不通」，**不参与判定**：两条传输分别通过不代表同一次生产请求能在预算内跑完（例如 UDP 第 25 秒才回截断、TCP 再花 10 秒）。SERVFAIL 之类的真实应答算连通；应答仍带 TC 时会额外提示客户端拿不到完整结果。

## 配置

TOML 配置文件（默认 `config.toml`）。所有字段见 `config.rs`，校验规则见 `config::Config::validate()`。`contrib/` 目录包含示例配置和 OpenWrt init 脚本。`dnsgw` 的配置是独立的一份，见 `dnsgw/config.example.toml`。

## 开发纪律

- 补丁按难度从低到高排序，逐个修复，**必须用户说「继续」才能进入下一个**
- 每个功能/修复必须附带对应的单元测试
- 提交前必须保证 `cargo fmt --all && cargo clippy --workspace --all-targets && cargo test --workspace` 全部通过（workspace 化之后，不带 `--workspace` 只跑根包）
- **绝对禁止** `git commit -A` / `git commit -am`——必须显式 `git add` 指定文件后再提交，避免无关改动混入

## CI

`.github/workflows/release.yml` 在 push master、push `v*` tag、PR 时触发：每个目标平台依次跑
`cargo fmt --all -- --check`、`cargo clippy --all -- -D warnings`、`cargo test --all --release`（少数 MIPS
目标带 `skip-test`）、`cargo build --workspace --release`，然后收集产物；`v*` tag 发布正式 release，
master 发布 nightly（`latest` tag）。本地提交前跑的那三条命令与 CI 一致。

## 不存在的内容

- 无集成测试（Rust 侧所有测试为模块内联单元测试；唯一的跨文件测试是 `scripts/test_update_restart.sh`，测的是 shell）
- 无 `rustfmt.toml` 或 `clippy.toml`——使用默认配置
- 无 benchmark
