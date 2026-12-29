<div align="center">

# 燕返 (Tsubame Gaeshi)

**国内域名走国内 DNS，被墙域名走国外 DNS——结合 GeoIP 与 GFWList 自动分流。**

专为 OpenWrt 路由器设计的轻量级 DNS 分流工具。Rust 实现，单二进制 ~700KB，无 C 依赖，flash 空间紧张的小路由也能轻松放下。

[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhrimfaxi%2Ftsubamegaeshi-rs%2Fbadges%2Fcoverage.json)](https://github.com/hrimfaxi/tsubamegaeshi-rs/actions/workflows/coverage.yml)
![Platform](https://img.shields.io/badge/Platform-OpenWrt-blue)
![Language](https://img.shields.io/badge/Language-Rust-orange)
![Binary](https://img.shields.io/badge/Binary-~700KB-blueviolet)

[快速上手](#-快速上手) · [工作流程](#-工作流程) · [功能概览](#-功能概览) · [配置参考](#-配置参考) · [命令行](#-命令行) · [dnsgw 网关](#-dnsgw-网关) · [编译](#-编译)

</div>

---

## 背景

在 OpenWrt 上做 DNS 分流，[mosdns](https://github.com/IrineSistiana/mosdns) 是常见的选择，功能全面、插件丰富。不过它的二进制体积在 20MB 左右，对于 flash 空间紧张的设备不太友好。

燕返采用 Rust 实现，裁剪到实际需要的功能，UPX 压缩后约 700KB。它不追求大而全，只覆盖日常分流场景中最常用的那部分：

- **GeoIP 分流**：根据 IP 归属地自动选择国内/国外上游
- **GFWList 匹配**：布隆过滤器实现，内存占用小
- **DNS 污染检测**：识别并过滤 GFW 注入的伪造响应
- **广告屏蔽**：支持 AdBlock Plus 规则格式
- **本地域名转发**：`.lan`、`.home` 等后缀走指定上游
- **DNS 缓存**：LRU 缓存，TTL 自动过期
- **Hosts 覆盖**：支持多 IP 负载均衡
- **nftables 联动**：解析到的 IP 自动加入防火墙 set

> **为什么不用 geosite？** geosite 规则集包含数万条域名，加载到内存后占用可达数十 MB，对 flash 和 RAM 都紧张的小路由不友好。燕返选择 GFWList（布隆过滤器，内存占用可控）+ GeoIP 判断（数据库按需查询）的组合，实际分流效果相当，内存开销却小得多。

---

## 🚀 快速上手

### 0️⃣ 一键安装（systemd）

没有 OpenWrt / 想在自己机器上跑，一条命令装完——下载 musl 静态二进制（不依赖宿主机的 glibc 版本）、拉好 mmdb 与各类列表、生成配置、装模板单元并启动：

```bash
curl -fsSL https://raw.githubusercontent.com/hrimfaxi/tsubamegaeshi-rs/master/scripts/linux_install.sh | sudo sh
```

默认实例名 `config`，落地为 `tsubamegaeshi-rs@config.service` + `/etc/tsubamegaeshi-rs/config.toml`，**只监听 `127.0.0.1:5336`**——装完不会顺手对外开放一个 DNS 解析器。

- 已存在的配置和列表不会被覆盖，`--force` 才整份重新生成。
- 配置校验不通过就原地中止，新二进制和新配置都不会落到生产路径上。
- 多实例只隔离配置与服务名，二进制和模板单元是共享的。
- 监听地址、实例名、`--root` staging 等参数见脚本的 `--help`。

### 1️⃣ 准备文件

| 文件 | 必需？ | 说明 |
|---|:---:|---|
| `tsubamegaeshi-rs` | ✅ | 编译产出（或 UPX 压缩后）的二进制 |
| `GeoLite2-Country.mmdb` | ✅ | MaxMind GeoLite2 国家数据库，用于判断 IP 是否属于国内。启动时加载，缺失或损坏会直接退出 |
| `gfwlist.txt` | ➖ | Base64 编码的 GFWList 原文 |
| `adblock.txt` | ➖ | AdBlock Plus 格式的广告域名规则 |
| `ipv4.txt` / `ipv6.txt` | ➖ | 自定义污染 IP 列表（`max_polluted_packets` 大于 0 时才加载） |

建议统一放在 `/etc/tsubamegaeshi-rs/` 下。这些规则文件需要定期更新，可通过以下命令一键更新：

```bash
/usr/libexec/update_tsubamegaeshi_files.sh
```

OpenWrt 上可添加 crontab 定期执行（如每周日凌晨 3 点）：

```bash
echo '0 3 * * 0 /usr/libexec/update_tsubamegaeshi_files.sh' >> /etc/crontabs/root
/etc/init.d/cron restart
```

### 2️⃣ 最小配置

新建 `config.toml`，只填必填项即可跑起来：

```toml
listen            = "0.0.0.0:5336"

# 国内：阿里云 + 腾讯 DNSPod，各带 v4/v6
domestic_upstream = [
  "223.5.5.5",
  "119.29.29.29",
  "2400:3200::1",
  "2402:4e00::",
]

# 国际：Cloudflare + Google，各带 v4/v6
foreign_upstream = [
  "1.0.0.1",
  "8.8.8.8",
  "8.8.4.4",
  "1.1.1.1",
  "2606:4700:4700::1111",
  "2606:4700:4700::1001",
  "2001:4860:4860::8888",
  "2001:4860:4860::8844",
]

mmdb_path         = "/etc/tsubamegaeshi-rs/GeoLite2-Country.mmdb"
cache_size        = 4096
enable_ipv6_aaaa  = false
```

上例就是 `contrib/` 里随包发货的默认组合：国内固定在两家服务商上（阿里云 + 腾讯 DNSPod），国际用 Cloudflare + Google，两家都同时给出 IPv4 与 IPv6 地址——有些线路 IPv6 比 IPv4 快；没有 v6 出口的机器上 v6 上游会直接失败，不影响组内 v4 上游胜出。组内竞速意味着不需要替所有人挑一个"最快"的——哪家线路快就用哪家，`contrib/` 的 init 脚本也以同样的默认值生成配置。

### 3️⃣ 校验配置

```bash
# -T / --check：只检查配置合法性并打印解析后的配置（默认值已回填），不启动服务
./tsubamegaeshi-rs -c /etc/tsubamegaeshi-rs/config.toml -T
```

返回码为 0 表示合法；不合法会输出具体原因（如 `max_in_flight must be > 0`）。

### 4️⃣ 启动

```bash
./tsubamegaeshi-rs -c /etc/tsubamegaeshi-rs/config.toml
```

`Ctrl-C` 优雅退出（最多等待在途任务 5 秒）。

### 5️⃣ OpenWrt 部署

init 脚本自动将 dnsmasq 上游指向燕返，dnsmasq 继续占用 53 端口服务 DHCP 和本地域名：

```mermaid
flowchart LR
    CL["客户端<br/>（DHCP 默认 DNS = 路由器 :53）"] --> DM["dnsmasq :53<br/>本地域名 · DHCP"]
    DM -->|"上游"| TS["燕返 :5336<br/>（uci listen_port）"]
    TS -->|".lan / .home 等本地后缀"| DM
    TS -->|"国内域名"| CN["国内上游<br/>阿里云 + 腾讯"]
    TS -->|"其他 / 被墙域名"| FW["国外上游<br/>Cloudflare + Google<br/>（污染检测 + 竞速）"]
```

```bash
uci set tsubamegaeshi-rs.config.enabled=1
uci commit tsubamegaeshi-rs
/etc/init.d/tsubamegaeshi-rs enable
/etc/init.d/tsubamegaeshi-rs start
```

> 节名是 `config` 而不是 `service`，`enabled` 默认为 `0`：只跑 `start` 而不设 `enabled=1`，服务会静默不启动。

启动时自动完成：dnsmasq 上游指向 `127.0.0.1#<listen_port>`（默认 5336），关闭 dnsmasq 缓存和外部 DNS；停止时自动恢复原配置。

### 6️⃣ 验证

```bash
# 本地域名（通过 dnsmasq 转发）
dig @127.0.0.1 nas.lan

# 国内域名：应返回国内 IP（日志出现 [DOMESTIC-KEEP]）
dig @127.0.0.1 www.taobao.com

# GFWList 域名：应返回真实 IP（日志出现 [GFWLIST]）
dig @127.0.0.1 www.google.com

# AAAA 默认关闭：应返回 NODATA（NOERROR 且无记录）
dig @127.0.0.1 -t AAAA www.google.com

# 再查一次同样的域名：日志出现 [CACHE-HIT]
dig @127.0.0.1 www.taobao.com
```

### ⚠️ 常见坑

| 现象 / 场景 | 原因与对策 |
|---|---|
| 启动直接退出 | `mmdb_path` 是必填项，mmdb 文件缺失或损坏会拒绝启动 |
| 改配置不生效 | 没有热加载，改完 `config.toml` 重启进程生效 |
| hosts 里的 IP 写错 | `-T` 与启动都会拒绝，报 `hosts.ipv4.<域名>: invalid IP '...'`；走 uci 的 `hosts_ipv4` 节时同样以实际启动为准 |
| 日志刷屏 | `log_level` 缺省为 `info,tsubamegaeshi_rs=debug`，稳定运行后显式设为 `"info"` |
| marksite 不生效 | 需要系统装有 `/usr/sbin/nft` 且有执行权限；未配置 `[marksite]` 则完全不触碰 nftables |
| OpenWrt 上"网通了但客户端无法解析" | init 脚本未正确修改 dnsmasq 配置（检查 `/etc/config/dhcp` 中是否有与 `listen_port` 一致的 `server=127.0.0.1#5336`），或 dnsmasq 未 reload |

---

## 🔀 工作流程

每条 DNS 查询按以下顺序处理，命中即返回：

```mermaid
flowchart TD
    Q(["📥 收到 DNS 查询"]) --> P{"报文能解析？"}
    P -->|"否"| DROP["丢弃，不回包"]
    P -->|"是"| MQ{"只有一个 Question？"}
    MQ -->|"否"| SF1["返回 SERVFAIL"]
    MQ -->|"是"| T{"查询类型"}
    T -->|"MX / TXT / PTR 等"| NONA["按静态规则选上游（默认国内）<br/>不缓存、不做污染检测"]
    T -->|"A / AAAA / HTTPS"| V6{"AAAA 且已禁用？"}
    V6 -->|"是"| ND1["返回 NODATA"]
    V6 -->|"否"| H{"命中 hosts？"}
    H -->|"是"| HR["返回预设 IP（TTL=60）<br/>多 IP 随机排序<br/>地址族不匹配 → NODATA"]
    H -->|"否"| AD{"命中 AdBlock？"}
    AD -->|"是"| ADR["A → 0.0.0.0 / AAAA → ::<br/>HTTPS → NODATA（TTL=60）"]
    AD -->|"否"| C{"命中缓存？"}
    C -->|"是"| CR["返回缓存（重写事务 ID）"]
    C -->|"否"| S{"匹配 special_suffixes？"}
    S -->|"是"| SUP["转发 special 上游"]
    S -->|"否"| FD{"命中 force_domestic？"}
    FD -->|"是"| DUP["转发国内上游"]
    FD -->|"否"| FF{"命中 force_foreign？"}
    FF -->|"是"| FUP["转发国外上游（污染检测）"]
    FF -->|"否"| G{"GFWList 布隆命中？"}
    G -->|"是"| FUP
    G -->|"否"| DEF(["默认路径：先查国内<br/>再按类型评估"])

    classDef terminal fill:#e7f5ff,stroke:#339af0,color:#1864ab;
    classDef route fill:#fff4e6,stroke:#fd7e14,color:#d9480f;
    class DROP,SF1,ND1,HR,ADR,CR terminal;
    class NONA,SUP,DUP,FUP,DEF route;
```

> [!NOTE]
> **MX / TXT / CNAME / SRV / PTR 等非地址类查询**不走 hosts、AdBlock、缓存、GeoIP 与污染检测路径，也不触发 nft 打标。它们只按静态域名规则选择上游，顺序与 A 类查询一致：`special_suffixes` → `force_domestic` → `force_foreign` → GFWList，全部未命中时默认转发国内上游。命中 GFWList 或强制国外时直接走国外上游，同样不做污染检测。

### 默认路径：先查国内，再按类型评估

三种查询类型的评估规则各自独立：

```mermaid
flowchart TD
    DQ(["查询国内上游"]) --> OK{"有响应且能解析？"}
    OK -->|"超时 / 失败 / 无法解析"| F(["🌐 查国外上游（污染检测）"])
    OK -->|"是"| K{"查询类型"}

    K -->|"A"| A1{"NOERROR 但无 A 记录？"}
    A1 -->|"是（NODATA）"| TR{"trust_domestic_nodata_reply"}
    TR -->|"true"| KEEP(["✅ 采用国内结果"])
    TR -->|"false（默认）"| F
    A1 -->|"否"| A3{"首个 A 记录命中污染列表？"}
    A3 -->|"是"| F
    A3 -->|"否"| A4{"GeoIP 属于 domestic_countries？"}
    A4 -->|"是"| KEEP
    A4 -->|"否"| F

    K -->|"AAAA"| B1{"NOERROR 但无 AAAA 记录？"}
    B1 -->|"是（NODATA）"| TR
    B1 -->|"否"| B2{"首个 AAAA 命中污染特征 / 列表？"}
    B2 -->|"是"| F
    B2 -->|"否（AAAA 不做 GeoIP 判断）"| KEEP

    K -->|"HTTPS"| H1{"应答中有 IP hints？"}
    H1 -->|"无（含 NODATA）"| KEEP
    H1 -->|"有"| H2{"全部 hints 干净且属于国内？"}
    H2 -->|"是"| KEEP
    H2 -->|"否"| F

    classDef keep fill:#d3f9d8,stroke:#2f9e44,color:#2b8a3e;
    classDef foreign fill:#ffe3e3,stroke:#e03131,color:#c92a2a;
    class KEEP keep;
    class F foreign;
```

### 国外上游查询的污染检测

发出一次请求后循环接收 UDP 响应，直到拿到干净结果或放弃：

```mermaid
flowchart TD
    S(["向国外上游发送一次请求"]) --> R["接收 UDP 响应"]
    R --> C{"判定"}
    C -->|"干净"| RET(["✅ 立即采用"])
    C -->|"污染"| N["丢弃，计数 +1"]
    N --> M{"计数达到 max_polluted_packets（默认 5）？"}
    M -->|"否"| R
    M -->|"是"| SF(["❌ 返回 SERVFAIL"])
    C -->|"ID 不匹配 / 无法解析"| IG["直接丢弃（不占污染额度）"]
    IG --> R
    C -->|"整体超时"| SF
    C -->|"累计收包超过 max(4×上限, 16)"| SF
```

污染判定依据三类来源：

- 内置的 `2001::` 特征地址（`2001:` 开头且中间 10 字节全零）；
- 内置的 Facebook 污染地址（借用 Meta 前缀 `2a03:2880`、后 64 位固定为 `face:b00c:0:25de` 的 30 种组合）；
- 自定义 IPv4 / IPv6 列表（`ipv4_list` / `ipv6_list`）。

> [!NOTE]
> 大部分查询在缓存或静态规则阶段就解决了；只有无缓存、无规则命中的域名才会走「国内 + 必要时国外」的完整路径，GeoIP 判断也只在国内上游确实返回 A 记录时才执行。

---

## 🛡️ GFW 抗污染

燕返的污染检测机制可在一定程度上对抗中国大陆**部分区域**的默认 DNS 污染，但效果因地区而异（例如四川有效，青岛无效）。

### 原理

GFW 的 DNS 污染采用**抢答**（inject）策略——在真实响应到达之前抢先发送伪造的 DNS 响应包。燕返利用此特性：

- 向国外上游（如 `8.8.8.8`）发送查询后，**循环接收多个 UDP 响应**
- 借助内置的污染特征库（包含 `2001::` 地址、Facebook 污染前缀等）及自定义 IP 列表识别污染包
- 丢弃污染包，继续等待真实响应，直至收到干净结果或超过 `max_polluted_packets` 上限

由于 GFW 通常仅抢答而不会完全阻断外部 DNS 流量，真实响应往往能在若干轮污染包之后顺利到达。

> [!WARNING]
> 如果你所在地区的网络策略**过滤掉污染包**（而非仅抢答），或**完全封锁了 `8.8.8.8` 等国外 DNS 服务器**，则燕返的抗污染机制将失效。此时需要配合代理工具使用。

### 性能

- RTT 约 **~70ms**（实测数据，因地区和运营商而异）
- 直连国外 DNS 服务器，无需经由代理链路转发，延迟通常优于 xray-core 等方案（将 DNS 查询转发至远程 VPS）

### ⚠️ 隐私风险

**使用前请评估泄露风险**：燕返直连国外上游时，DNS 查询内容会以明文形式暴露给上游服务器（如 Google 的 `8.8.8.8`）。若上游服务器或网络路径不可信，可能存在域名查询记录泄露的风险。

如需避免 DNS 查询内容泄露，建议使用安全的端口转发工具对流量进行加密转发，例如 [xtp-rs](https://github.com/hrimfaxi/xtp-rs)。通过端口转发工具将本地 `127.0.0.1:5354` 转发至远程 DNS 服务器（如 `8.8.8.8:53`） 后，将燕返的 `foreign_upstream` 设为 `127.0.0.1:5354` 即可。

---

## ✨ 功能概览

### 分流路由

- **Special 后缀匹配**：匹配指定后缀的域名走独立上游，适合把 `.lan`、`.home` 等本地域名交给 dnsmasq 或内网 DNS。后缀会先做规范化（去点号、转小写），写 `.lan` 或 `lan` 效果相同
- **强制国内 / 强制国外**：基于后缀的域名列表（`bilibili.com` 同时覆盖其子域名），命中后跳过所有其他判断
- **GFWList 布隆过滤器**：读取 Base64 编码的 GFWList，只提取 `||domain` 形式的规则，用布隆过滤器做内存高效的域名匹配，误判率可配置（默认 0.1%）。匹配时逐层检查父域名，因此 `||google.com` 能覆盖 `www.google.com`
- **GeoIP 兜底**：默认路径下先查国内上游，A 记录属于配置的国家（默认中国大陆，通过 MaxMind GeoLite2 判断）则直接采用；否则再查国外上游

### IPv6

- 完整支持 AAAA 查询，A 和 AAAA 路由独立决策（AAAA 默认路径不做 GeoIP，只查污染）
- 内置识别两类 GFW 污染地址：`2001::` 特征地址、借用 Meta 前缀的 Facebook 污染地址
- 可通过 `enable_ipv6_aaaa = false` 完全关闭 AAAA 查询（直接返回 NODATA，常用于规避 IPv6 不通带来的各种问题）
- 可通过 `ipv4_only_domains` 只对指定域名关闭 IPv6（AAAA 与 HTTPS 查询都返回 NODATA），其余域名不受影响
- 监听地址为 IPv6 时自动启用双栈（`v6only=false`），一个端口同时服务 IPv4 和 IPv6 客户端

### HTTPS (SVCB)

- 支持 HTTPS (type 65) 查询，路由逻辑与 A/AAAA 一致
- Hosts 中的 IP 会作为 SVCB `ipv4hint` / `ipv6hint` 返回
- 国内上游返回的 HTTPS 记录中的全部 hints 都要通过污染检测和 GeoIP 校验，任何一个不合格即转查国外
- 命中 `ipv4_only_domains` 的域名不返回 HTTPS 记录（NODATA），客户端按 RFC 9460 回退到 A/AAAA；这同时去掉了记录里的 `ech`，SNI 回到明文

#### 为什么需要 `ipv4_only_domains`

透明代理的上游没有 IPv6 出口时，正常路径不受影响：明文 SNI 可被嗅探，代理按域名转发，由上游自己解析 A 记录。

问题出在启用 ECH 的站点：ClientHello 外层 SNI 是 cover name，代理嗅探不到真实域名，只能把目标当作 IP 字面量转发；客户端优先选 IPv6，于是交给上游的是一个 IPv6 字面量，连接必然失败。

如果客户端到本地代理的 TCP 连接已建立，而代理随后才发现 IPv6 上游不可达，客户端可能直接报错，而不是在 TCP 建连阶段尝试 IPv4。

把这些域名写进 `ipv4_only_domains` 后，客户端只拿得到 A 记录，同时 `ech` 消失、SNI 回到明文，代理重新能按域名转发。

```toml
ipv4_only_domains = ["example.com"]
```

> **启用条件：每一个被匹配到的主机名都必须有自己的可用 A 记录。** 名单条目按后缀匹配，`example.com` 会连同它所有子域名一起命中，所以要逐个确认子树里没有例外。HTTPS 记录除了地址提示，还能用 AliasMode 把客户端引到另一个服务端点；把这类域名、或本身只有 AAAA 的域名加进来，会让它从"能连"变成"完全连不上"。
>
> 已知局限：只影响实际经过本服务的查询（客户端全程走 DoH 时本程序不参与）；NODATA 是本地合成的，不带 NSEC/NSEC3 否定证明、也不继承上游的 AD 位，自行做 DNSSEC 验证的客户端可能拒绝；这些域名失去 `ech` 与 HTTP/3 的 `alpn` 提示，首次访问多一次 A 查询。

### 缓存

- 基于 LRU 的内存缓存，键为「域名 + 查询类型」，条目数可配置
- 正向缓存 NOERROR 且含所问类型应答记录、TTL 大于 0 的响应；TTL 取应答中所有记录的最小值，到期自动淘汰
- 否定缓存 NXDOMAIN 与 NODATA（NOERROR 但 Answer 里没有所问类型的记录）：寿命取 Authority 段 SOA 的 `min(记录 TTL, MINIMUM)` 并封顶 60 秒；没有 SOA 或算出来为 0 则不缓存。SERVFAIL / REFUSED 等其他错误不缓存
- 命中时重写 DNS 事务 ID 后回包，对客户端完全透明
- `cache_size = 0` 可整体关闭缓存

### Hosts

- 支持静态 IPv4 / IPv6 覆盖，写在配置文件中；一个域名可配多个 IP，应答时随机排序（简单的负载均衡），TTL 固定 60 秒
- 域名键做规范化处理（忽略大小写和首尾点号），规范化后重复的域名会在启动时报错
- 域名存在于 hosts 但找不到对应地址族时，返回 NODATA（而非 SERVFAIL）
- HTTPS 查询命中 hosts 时，返回包含 IP hints 的 SVCB 记录

### 广告屏蔽

- 支持加载 AdBlock 规则文件，识别 `||domain^`、`.domain` 和纯域名三种写法，自动跳过注释、`@@` 白名单和带 `$` 选项的规则
- 精确集合匹配（HashSet），**不存在误判**（也不再用布隆预筛）；旧配置里的 `adblock_fp_rate` 仅为兼容保留，不再影响行为
- 匹配逻辑同样逐层覆盖子域名
- A / AAAA 查询命中时返回空地址（`0.0.0.0` / `::`），HTTPS 查询返回 NODATA，TTL 均为 60 秒

### Marksite（nftables 自动标记）

- 将上游应答中解析出的 IP（A / AAAA / HTTPS hints）自动加入 nftables set，可用于防火墙标记或策略路由；hosts、AdBlock 和缓存命中的应答不参与打标
- 按域名**子串**匹配（注意：是 `contains`，不是后缀匹配——`google` 也能命中 `notgoogle.com`），规则不区分大小写
- 每个分组对应一张 nft 表，表名为 `tsubamegaeshi_<分组名>`；表内含 `spam_ips`（IPv4）和 `spam_ips6`（IPv6）两个 set
- nft set 使用 1 小时超时 + `timeout,dynamic` 标志，IP 到期自动清理；表和 set 在启动时幂等创建。**重复添加已存在的 IP 不会重置该 1 小时定时器**（内核返回已存在时程序直接跳过）
- **已知限制——缓存 TTL > 1h 时的标记空窗**：缓存命中的应答不打标，而 nft 元素寿命固定为 1 小时（不随重打续期）。若某个命中 marksite 规则的域名上游应答 TTL 超过 1 小时（如部分 CDN 记录 TTL 为 86400），首次未命中打标 1 小时后 nft 元素到期被清，但 DNS 缓存还没过期、命中缓存又不会重打，于是通常会出现约 `缓存TTL - 1h` 的标记失效窗口，直到 DNS 缓存过期重新走上游才会恢复（若中途缓存被 LRU 提前淘汰或服务重启后重新拉取上游，新缓存重新计满 TTL 而 nft 元素仍不续期，空窗还会更长、极端可接近完整缓存 TTL）。依赖这些 set 做分流/策略路由时，请确保相关域名上游 TTL 不超过 1 小时（或在上游/前置 DNS 处限制 TTL），或知悉该窗口；set 的 `1h` 当前写死在代码中，无配置项可调
- 并发 nft 调用受信号量限制（最多 4 个），在独立线程中执行；单次 nft 调用 5 秒超时、等信号量最多 2 秒超时，超时则跳过本次打标
- 应答先发给客户端再执行打标，nft 卡住不会拖住 DNS 响应
- 分组名只允许 ASCII 字母、数字、`_` 和 `-`

### 并发与超时

- `max_in_flight` 限制同时处理的请求数（默认 1024），防止 tproxy 成环时 CPU 打满；超出限制的请求直接丢弃
- 单次上游查询在 `query_timeout_sec` 预算内进行，快速失败会自动重试（间隔至多 2 秒）；每个请求另有 3 倍超时的硬上限
- 所有上游查询使用独立的临时 UDP socket，地址族跟随上游地址（IPv4 / IPv6 上游均可）
- 上游可以配多个（TOML 数组），此时并发向全部上游查询，**先返回有效应答的胜出，其余查询立即中止**（临时 socket 随之关闭）；单个上游仍可写成裸字符串，行为与旧版本一致
- 竞速下每个 in-flight 请求最多占用「上游个数」个临时 socket，fd 用量约为 `max_in_flight × 上游个数`（默认 1024 × 上游数），已超过 procd 默认的 `nofile=1024`；OpenWrt init 脚本因此固定了 `procd_set_param limits nofile="1048576 1048576"`
- 竞速只认可**有效应答**：报文必须能完整解析、确为应答，且 ID 与问题段（QNAME / QTYPE / QCLASS）都与请求一致；`SERVFAIL` / `REFUSED`（该上游自身有问题）和畸形包（链路有问题）都**不判胜**，会继续等其它上游
- 若所有上游都没给出有效应答，把最先到达的那个软失败/畸形报文原样交回客户端（保留上游真实 RCODE，而不是合成 `SERVFAIL`）；一个候选都没有（全部超时/报错）才合成 `SERVFAIL`

---

## ⚙️ 配置参考

### 配置项一览

| 配置项 | 必填 | 默认值 | 说明 |
|---|:---:|---|---|
| `listen` | ✅ | — | 监听地址；使用 IPv6 地址时自动双栈 |
| `special_suffixes` | ➖ | — | 转发到 special 上游的域名后缀（可为 `[]`）；不配置则关闭 special 分流 |
| `special_upstream` | ➖ | — | special 上游，单个字符串或数组。支持 `ip`、`ip:port`、`[v6]:port`、裸 IPv6，省略端口默认 53 |
| `domestic_upstream` | ✅ | — | 国内上游（语法同上，数组表示组内并发竞速）。随包默认 `223.5.5.5` + `119.29.29.29` + `2400:3200::1` + `2402:4e00::` |
| `foreign_upstream` | ✅ | — | 国外上游（语法同上，数组表示组内并发竞速）。随包默认 `1.0.0.1` + `8.8.8.8` + `8.8.4.4` + `1.1.1.1` + 对应的 4 个 IPv6 地址 |
| `mmdb_path` | ✅ | — | MaxMind GeoLite2 国家库路径，启动时加载，缺失/损坏直接退出 |
| `cache_size` | ✅ | — | 缓存条目数；`0` 关闭缓存 |
| `enable_ipv6_aaaa` | ✅ | — | `false` 时 AAAA 查询直接返回 NODATA |
| `ipv4_only_domains` | ➖ | — | 这些域名只暴露 IPv4：AAAA 与 HTTPS 查询返回 NODATA（后缀匹配，覆盖子域名） |
| `query_timeout_sec` | ➖ | `10` | 单次上游查询超时（秒），必须 > 0 |
| `max_in_flight` | ➖ | `1024` | 最大并发请求数，超限丢弃，必须 > 0 |
| `log_level` | ➖ | `info,tsubamegaeshi_rs=debug` | EnvFilter 语法；maxminddb 恒压到 warn |
| `gfwlist_path` | ➖ | — | Base64 编码 GFWList；不配置则关闭该功能 |
| `gfbloom_fp_rate` | ➖ | `0.001` | 布隆误判率，(0, 1) 开区间 |
| `adblock_path` | ➖ | — | AdBlock Plus 格式规则；不配置则关闭 |
| `adblock_fp_rate` | ➖ | `0.001` | 兼容保留（已改为纯精确集合匹配，此项被解析但不再起作用） |
| `ipv4_list` | ➖ | `/etc/tsubamegaeshi-rs/ipv4.txt` | 污染 IPv4 列表 |
| `ipv6_list` | ➖ | `/etc/tsubamegaeshi-rs/ipv6.txt` | 污染 IPv6 列表 |
| `max_polluted_packets` | ➖ | `5` | 国外查询最多丢弃的污染包数；`0` 完全关闭污染检测（列表也不再加载） |
| `domestic_countries` | ➖ | `["CN"]` | GeoIP 国家代码列表，不区分大小写 |
| `trust_domestic_nodata_reply` | ➖ | `false` | 是否信任国内上游 A/AAAA 的 NODATA 结果 |
| `force_foreign_domains` | ➖ | — | 强制走国外的域名（后缀匹配，覆盖子域名） |
| `force_domestic_domains` | ➖ | — | 强制走国内的域名（后缀匹配，覆盖子域名） |
| `hosts` | ➖ | — | 静态 IPv4 / IPv6 覆盖，每域名支持多 IP |
| `marksite` | ➖ | — | nftables 自动标记分组 |

### 完整示例

```toml
# config.toml

# ---------- 基本 ----------
listen = "0.0.0.0:5336"               # 【必填】监听地址，也支持 "[::]:5336"（双栈）

# ---------- 上游服务器 ----------
# 支持 "ip"、"ip:port"、"[v6]:port"、裸 IPv6 四种写法，省略端口时默认 53
# 单个可以写成 "223.5.5.5"，多个写成数组：组内并发查询，先返回合格答案的胜出，其余中止
# 【必填】国内组：阿里云 + 腾讯 DNSPod，各带 v4/v6
domestic_upstream  = [
  "223.5.5.5",
  "119.29.29.29",
  "2400:3200::1",
  "2402:4e00::",
]
# 【必填】国际组：Cloudflare + Google，各带 v4/v6
foreign_upstream   = [
  "1.0.0.1",
  "8.8.8.8",
  "8.8.4.4",
  "1.1.1.1",
  "2606:4700:4700::1111",
  "2606:4700:4700::1001",
  "2001:4860:4860::8888",
  "2001:4860:4860::8844",
]
# special_upstream = "127.0.0.1:5354"   # 通常指向本地 dnsmasq

# ---------- Special 后缀 ----------【可选】
# 以这些后缀结尾的域名转发到 special_upstream
# special_suffixes = [
#     ".lan",
#     ".home",
# ]

# ---------- GeoIP ----------【必填】
mmdb_path = "/etc/tsubamegaeshi-rs/GeoLite2-Country.mmdb"

# ---------- 缓存 ----------【必填】
cache_size = 4096                     # 0 表示关闭缓存

# ---------- IPv6 ----------【必填】
enable_ipv6_aaaa = false              # 设为 true 启用 AAAA 查询

# 只对指定域名关闭 IPv6（AAAA 与 HTTPS 查询返回 NODATA），其余域名不受影响。
# 即使 enable_ipv6_aaaa = false（AAAA 已全局关闭），此名单仍会抑制命中域名的 HTTPS 应答。
# 用于上游代理无 IPv6 出口、且客户端用 ECH 隐藏了 SNI 的站点。
# 前提：后缀匹配覆盖子域名，每个被匹配到的主机名（含子域名）都必须有自己的可用 A 记录。
# ipv4_only_domains = ["example.com"]

# ---------- 超时与并发 ----------
# query_timeout_sec = 10              # 单次上游查询超时（秒），默认 10，必须 > 0
# max_in_flight = 1024                # 最大并发请求数，默认 1024，必须 > 0

# ---------- 日志 ----------
# 支持 tracing-subscriber 的 EnvFilter 语法；
# 缺省默认为 "info,tsubamegaeshi_rs=debug"（本程序的 debug 日志全开），
# maxminddb 组件始终被压到 warn。日志输出不带时间戳，方便交给 syslog/procd 管理。
# log_level = "info"

# ---------- GFWList ----------
# gfwlist_path    = "/etc/tsubamegaeshi-rs/gfwlist.txt"   # Base64 编码；不配置则关闭该功能
# gfbloom_fp_rate = 0.001                                  # 布隆误判率，默认 0.001（0, 1）开区间

# ---------- AdBlock ----------
# adblock_path    = "/etc/tsubamegaeshi-rs/adblock.txt"    # AdBlock Plus 格式；不配置则关闭
# adblock_fp_rate = 0.001                                  # 兼容保留，已不影响行为（可不写）

# ---------- 污染检测 ----------
# ipv4_list            = "/etc/tsubamegaeshi-rs/ipv4.txt"  # 污染 IPv4 列表（默认值即此路径）
# ipv6_list            = "/etc/tsubamegaeshi-rs/ipv6.txt"  # 污染 IPv6 列表（默认值即此路径）
# max_polluted_packets = 5                                  # 国外查询最多丢弃的污染包数，默认 5；0 完全关闭污染检测（列表也不再加载）

# ---------- 国内判断 ----------
# domestic_countries = ["CN"]          # GeoIP 国家代码列表，默认 ["CN"]，不区分大小写
# trust_domestic_nodata_reply = false  # 是否信任国内上游 A/AAAA 的 NODATA 结果，默认 false

# ---------- 强制路由 ----------
force_foreign_domains = [
    "google.com",
    "twitter.com",
    "youtube.com",
]

force_domestic_domains = [
    "bilibili.com",
    "jd.com",
]

# ---------- Hosts ----------
# 值可以是单个字符串，也可以是字符串数组（多 IP 随机应答）
# 含 "." 的域名 key 必须加引号，否则 TOML 会解析成嵌套表
[hosts.ipv4]
"nas.home"    = "192.168.1.100"
"printer.lan" = ["192.168.1.200", "192.168.1.201"]

[hosts.ipv6]
"nas.home"    = "fd00::100"

# ---------- Marksite（nftables 自动标记）----------
# 分组名 = nft 表名后缀，实际表名为 tsubamegaeshi_social / tsubamegaeshi_ads
[marksite]
social = ["facebook.com", "instagram.com", "tiktok.com"]
ads    = ["doubleclick.net", "googlesyndication.com"]
```

启动时会做配置校验，不合法直接报错退出，包括：`max_in_flight` / `query_timeout_sec` 为 0、上游列表为空、布隆误判率不在 (0, 1) 开区间、marksite 分组名含非法字符、hosts 条目为空 / IP 语法非法 / 规范化后重复。可以用 `-T` 在不启动服务的情况下预检。

### 规则文件格式

| 文件 | 识别规则 | 自动忽略 | 加载失败时 |
|---|---|---|---|
| `gfwlist_path` | 整文件 Base64 解码后按行解析，只提取 `\|\|domain` 形式的规则 | `!` 注释、`@@` 白名单、单竖线 URL 规则、含 `*` 的通配规则 | 记 error 日志，功能关闭，程序继续运行 |
| `adblock_path` | 明文按行解析，识别 `\|\|domain^`、`.domain`、纯域名三种形式 | `!` 注释、`[...]` 段标、`@@` 白名单、带 `$` 选项的规则 | 同上 |
| `ipv4_list` / `ipv6_list` | 每行一个 IP | 空行、`#` 整行或行尾注释、非法 IP | 仅告警，按空列表处理，不影响启动 |

---

## ⌨️ 命令行

```
燕返 - Lightweight DNS splitter

用法: tsubamegaeshi-rs [OPTIONS]

选项:
  -c, --config <CONFIG>  配置文件路径 [默认: config.toml]
  -T, --check            只检查配置合法性，然后退出（返回 0 表示合法）；
                         合法时打印解析后的配置（未显式填写的默认值已回填）
```

---

## 🌐 dnsgw 网关

`dnsgw/` 是仓库里的第二个包（独立 crate），把本机的燕返封装成 **DoH（RFC 8484）** 与 **DoT（RFC 7858）** 服务，供手机、浏览器这类只认这两种协议的客户端使用。

它不参与根二进制的编译图：不带 `--workspace` 的 `cargo build` 只构建燕返，要用 dnsgw 得显式指定。

```bash
cargo build -p dnsgw --release
./target/release/dnsgw --config dnsgw/config.example.toml --check    # 只校验配置
./target/release/dnsgw --config dnsgw/config.example.toml --probe    # 部署检查：真发一次查询
```

**两种运行模式**：

- **内置 TLS**（`[tls] enabled = true`）：直接绑公网地址。证书按 acme.sh 的产物设计——PEM 证书链 + PEM 私钥，EC 与 RSA 都支持。SIGHUP 重载证书，新连接用新证书，已有连接不受影响。
- **明文回环 + 反代终止 TLS**：`server.listen` 非回环地址时配置校验直接拒绝启动——明文模式下 Basic 凭据与 DNS 查询都是裸的。

**DoT 可选并存**（`[dot] listen`，必须同时启用 `[tls]`，共用同一份证书）。DoT 没有 HTTP 头，**访问控制只有 `allowed_cidrs`**：Basic 认证与 `secret_path` 对它不生效。`auth.mode = "basic"` 又没配 `allowed_cidrs` 时配置校验直接拒绝启动；反过来 `auth.mode = "none"` + 空 `allowed_cidrs` 就是公开解析器，只自用请配白名单或防火墙限源。

**超时预算要比燕返的整条请求预算更大**：燕返对每个请求的硬上限是 `query_timeout_sec * 3`（默认 30 秒），期间可能先耗尽国内上游预算再回退国外。所以 `upstream.timeout_ms` 默认 31000，只按单次预算（10s）设会提前丢掉本可成功的回退结果。

**已知限制**：

- RFC 8484 §6 要求 `MUST ignore` 客户端在 EDNS 里声明的 UDP 载荷大小，目前是原样转发，上游可能按客户端声明的较小值截断。
- `tcp_fallback` 默认关闭——燕返只监听 UDP，应答带 TC 之后走 TCP 必然连接被拒，默认打开等于把截断应答变成 502。上游换成 unbound / dnsmasq 这类同时监听 TCP 的实现时才打开。
- 依赖 rustls / ring，**不支持 MIPS**，因此 MIPS 目标的 release 里没有 dnsgw 二进制。

完整配置项见 `dnsgw/config.example.toml`，systemd 单元见 `dnsgw/contrib/dnsgw.service`（用 `LoadCredential=` 交付配置——里面装着 Basic 密码与 `secret_path`）。

---

## 🔨 编译

### 本地编译

```bash
# 体积优化的 release 构建
cargo build --release

# 压缩
upx --lzma target/release/tsubamegaeshi-rs

# 结果约 700KB
```

Cargo.toml 中已包含 release profile（`opt-level = "z"`、LTO、strip、`panic = "abort"`），无需额外配置。

### 测试与覆盖率

```bash
cargo test                             # 所有单元测试（各模块内联 #[cfg(test)]）

# 行覆盖率（需 cargo-llvm-cov，走 dev profile——release 的 strip 会抹掉符号）
cargo install cargo-llvm-cov
cargo llvm-cov --lcov --output-path lcov.info
cargo llvm-cov report                  # 终端汇总
```

CI 上 `.github/workflows/coverage.yml` 在每次 push master / PR 时跑一遍，覆盖率数字推到 `badges` 分支，README 顶部的徽章就指向那里。

### OpenWrt 编译

OpenWrt package feed 及 Makefile 见 [openwrt-tsubamegaeshi-rs](https://github.com/hrimfaxi/openwrt-tsubamegaeshi-rs)，内含编译和安装说明。

---

## 📦 依赖

| Crate | 用途 |
|---|---|
| `tokio` | 异步运行时、UDP I/O、定时器与信号量 |
| `tokio-util` | CancellationToken（任务生命周期管理） |
| `hickory-proto` | DNS 报文解析与构造 |
| `maxminddb` | GeoIP2 国家查询 |
| `bloomfilter` | GFWList 布隆过滤器 |
| `lru` | DNS 响应缓存 |
| `socket2` | IPv6 双栈监听 socket |
| `clap` | 命令行参数解析 |
| `toml` + `serde` | 配置文件反序列化 |
| `tracing` + `tracing-subscriber` | 结构化日志与 EnvFilter 过滤 |
| `base64` | GFWList Base64 解码 |
| `fastrand` | hosts 多 IP 应答的随机洗牌 |
| `anyhow` | 错误处理 |

无 C 依赖，无 OpenSSL。纯静态链接。

---

## 🗡️ 名字

**燕返（つばめがえし）**——佐々木小次郎的传说剑技，据说快到来得及斩落空中的燕子。

这个工具也是同样的思路：只做一件事，干净利落。

---

## 📄 许可

[GPLv3](LICENSE)
