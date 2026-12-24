#!/bin/sh
# 燕返 systemd 一键安装：二进制 + 数据文件 + 配置 + 模板单元。
#
#   curl -fsSL https://raw.githubusercontent.com/hrimfaxi/tsubamegaeshi-rs/master/scripts/linux_install.sh | sudo sh
#
# 带参数时接在 `sh -s --` 后面；脚本已在本地就直接跑：
#
#   curl -fsSL ... | sudo sh -s -- --listen '[::]:5336'
#   sudo sh linux_install.sh --instance work --listen '[::]:5354'
#
# 默认实例名 config，落地为 tsubamegaeshi-rs@config.service +
# /etc/tsubamegaeshi-rs/config.toml。
#
# 两件刻意不做的事：
#   - 不改系统解析设置，也不动 systemd-resolved / dnsmasq，接管解析自己指过来。
#   - 不替管理员停别的服务（包括早期非模板的 tsubamegaeshi-rs.service），
#     只提示；「你以为在准备新实例，结果把在跑的服务停了」比多敲一条命令贵。
set -eu
# 目录权限独立于调用者的 umask：服务用 DynamicUser，配置目录若是 700 就读不到。
# 已经存在的目录不去改它的权限。
umask 022

APP=tsubamegaeshi-rs
REPO=hrimfaxi/tsubamegaeshi-rs

# 运行时路径 —— 写进单元与配置的永远是这几个，--root 只改变落到哪里
INSTALL_DIR=/usr/local/bin
CONFIG_DIR=/etc/tsubamegaeshi-rs
UNIT_DIR=/etc/systemd/system
LIBEXEC_DIR=/usr/libexec
UNIT_NAME="tsubamegaeshi-rs@.service"
UPDATER_NAME=update_tsubamegaeshi_files.sh

# 数据文件的上游源，与 contrib/usr/libexec/update_tsubamegaeshi_files.sh 一致
MMDB_NAME="Country-only-cn-private.mmdb"
MMDB_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/$MMDB_NAME"
MMDB_SHA_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/$MMDB_NAME.sha256sum"
GFW_URL="https://raw.githubusercontent.com/gfwlist/gfwlist/refs/heads/master/gfwlist.txt"
ADBLOCK_URL="https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdomainlite.txt"
# 污染 IP 列表与 updater 没有独立上游，只存在于本仓库的 contrib/ 下
REPO_RAW="https://raw.githubusercontent.com/$REPO/master/contrib"

# 默认只绑回环：这脚本面向普通 Linux 主机，装完就对外提供 DNS 解析不该是默认行为
# （局域网 / OpenWrt 场景由管理员显式 --listen 打开）。
#
# 端口取 5336，与 OpenWrt 那条部署形态的 uci listen_port 默认值一致。刻意避开更顺手的
# 5353：那是 mDNS 端口，avahi-daemon、开了 MulticastDNS 的 systemd-resolved、以及 adb
# 都会占着 *:5353，而 V4 这条绑定路径是裸 bind（没有 SO_REUSEADDR，见 server.rs 的
# bind_listen_socket），实测直接 EADDRINUSE——装完第一次启动就失败。
LISTEN="127.0.0.1:5336"

INSTANCE=config
BINARY_SRC=""
FORCE=0
DRY_RUN=0
NO_START=0
ROOT=""
MISSING=""
KEPT_CONFIG=0
TARGET=""

# ---------------------------------------------------------------- 输出

if [ -t 1 ]; then
  RED=$(printf '\033[0;31m')
  GREEN=$(printf '\033[0;32m')
  YELLOW=$(printf '\033[0;33m')
  PLAIN=$(printf '\033[0m')
else
  RED=""
  GREEN=""
  YELLOW=""
  PLAIN=""
fi

info() { printf '%s\n' "$YELLOW$*$PLAIN"; }
ok() { printf '%s\n' "$GREEN$*$PLAIN"; }
warn() { printf '%s\n' "${YELLOW}[!] $*$PLAIN" >&2; }
die() {
  printf '%s\n' "${RED}[x] $*$PLAIN" >&2
  exit 1
}

usage() {
  cat <<EOF
用法：$0 [选项]

  -i, --instance NAME    实例名，决定单元与配置文件名（默认 $INSTANCE）
  -l, --listen ADDR      监听地址（默认 $LISTEN，只绑回环）
      --binary PATH      用本地二进制，跳过架构识别和程序下载
      --root DIR         全部装到 DIR 下而不是 /，且不动 systemd（打包 / 预演）
      --force            重新生成配置（默认保留已存在的配置）
      --no-start         只 enable，不启动
      --dry-run          只打印将要做什么，不写任何文件
      --dump-unit        打印模板单元内容后退出
  -h, --help             显示本帮助
EOF
}

# 模板单元只有这一份：--dump-unit、正式安装、以及
# scripts/test_linux_install.sh 的一致性断言都读它，避免三处分叉。
unit_body() {
  cat <<'EOF'
[Unit]
Description=Tsubamegaeshi DNS proxy (instance %i)
Documentation=https://github.com/hrimfaxi/tsubamegaeshi-rs
After=network-online.target
Wants=network-online.target

# StartLimit* 属于 [Unit]，写在 [Service] 里会被 systemd 静默忽略、退回默认的
# 10s/5 次。放在这里才是真的 60s 内最多起 3 次。
StartLimitIntervalSec=60s
StartLimitBurst=3

[Service]
# Type=exec 而不是 simple：simple 在 fork 完就算启动成功，二进制不可执行（权限、
# 架构不符）这类错误传不出来，`systemctl restart` 仍会返回 0。exec 要等到 execve
# 成功才算起来，失败会真的报错。它仍然不代表程序已经读完列表、开始监听。
Type=exec

# 模板实例：tsubamegaeshi-rs@<名字>.service，配置文件是
# /etc/tsubamegaeshi-rs/<名字>.toml。一台机器上要跑多份配置就启用多个实例。
ExecStart=/usr/local/bin/tsubamegaeshi-rs -c /etc/tsubamegaeshi-rs/%i.toml

Restart=on-failure
RestartSec=5

DynamicUser=yes

ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid

# /etc 在 ProtectSystem=strict 下已经是只读的，这条只是把意图写明白。
# 前缀 `-` 不能省：目录不存在时它让 systemd 跳过而不是在命名空间初始化阶段
# 直接失败（226/NAMESPACE），否则一份还没放配置的新机器根本起不来。
ReadOnlyPaths=-/etc/tsubamegaeshi-rs

PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes

# 默认监听 5336，不需要低端口权限；只有把 listen 改到 <1024（例如 53）时
# 才需要这两个 capability。
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# 注意：这份加固配置不支持 mark_sites。该功能通过 /usr/sbin/nft 操作 nftables，
# 需要 CAP_NET_ADMIN 和 AF_NETLINK；这里的 bounding set 只有 CAP_NET_BIND_SERVICE，
# 地址族也不含 AF_NETLINK，nft 会直接失败（程序只记一行 error 后继续运行）。
# mark_sites 目前仅支持 OpenWrt / procd 部署形态；需要它请改用 OpenWrt 安装方式，
# 或自行放开上述两项限制并确认 nft 可用。
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
# 刻意不开 MemoryDenyWriteExecute：UPX 压缩过的产物自解压时要先写一段可执行内存
# 再跳进去，开了 W^X 就会在启动 61ms 后 SIGSEGV（手动跑同一个二进制却一切正常，
# 极难定位）。小机器上 UPX 压过的二进制是常见部署形态，所以这里保留兼容性。
RemoveIPC=yes

SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

LimitNOFILE=1048576
LimitNPROC=512

StandardOutput=journal
StandardError=journal
SyslogIdentifier=tsubamegaeshi-rs-%i

[Install]
WantedBy=multi-user.target
EOF
}

# 生成的配置只留最小集：不写 [hosts]（那是给代理未起时兜底的私货）、不写
# [marksite]（要 nft，表名还得跟本机防火墙对上），也不写 force_*_domains。
# 这些按 README 自己加，免得装完就带一堆本机用不上的东西。
config_body() {
  cat <<EOF
# 燕返 配置 —— 由 scripts/linux_install.sh 生成。
# 再装一次不会覆盖这个文件（要覆盖用 --force），可以放心改。

listen = "$LISTEN"

# 组内竞速：同一组里的上游并发查，先返回合格答案的胜出。
# 没有 v6 出口的机器上 v6 上游会直接失败，不影响 v4 上游胜出。
domestic_upstream = ["223.5.5.5", "119.29.29.29", "2400:3200::1", "2402:4e00::"]

foreign_upstream = [
  "1.0.0.1",
  "8.8.8.8",
  "1.1.1.1",
  "2606:4700:4700::1111",
  "2001:4860:4860::8888",
]

mmdb_path = "$CONFIG_DIR/$MMDB_NAME"
gfwlist_path = "$CONFIG_DIR/gfwlist.txt"
adblock_path = "$CONFIG_DIR/adblockdomainlite.txt"

# 污染 IP 列表；max_polluted_packets = 0 表示关掉污染检查
ipv4_list = "$CONFIG_DIR/ipv4.txt"
ipv6_list = "$CONFIG_DIR/ipv6.txt"
max_polluted_packets = 5

cache_size = 300
query_timeout_sec = 3
enable_ipv6_aaaa = false
domestic_countries = ["CN"]
log_level = "info"
EOF
}


# 整段安装流程包在 main() 里，最后一行才调用：`curl | sh` 中途断网时，sh 会执行已经
# 收到的那一半脚本，`set -e` 拦不住这种半截执行。放进函数后，shell 必须先读到配对的
# `}` 才认这个定义——被截断的脚本在解析阶段就报错，一条命令都不会跑。
main() {
  # ---------------------------------------------------------------- 参数

  while [ $# -gt 0 ]; do
    case $1 in
    -i | --instance)
      [ $# -ge 2 ] || die "$1 需要参数"
      INSTANCE=$2
      shift 2
      ;;
    -l | --listen)
      [ $# -ge 2 ] || die "$1 需要参数"
      LISTEN=$2
      shift 2
      ;;
    --binary)
      # 空串既不是「给了」也不是「没给」：--root "" 会让所有路径退回 / 并去操作
      # 真 systemd，--binary "" 会悄悄退回联网下载。两个都直接拒掉
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        die "--binary 需要非空路径"
      fi
      BINARY_SRC=$2
      shift 2
      ;;
    --root)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        die "--root 需要非空目录"
      fi
      ROOT=$2
      shift 2
      ;;
    --force) FORCE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --dump-unit)
      unit_body
      exit 0
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "未知参数：$1（--help 看用法）" ;;
    esac
  done

  case $INSTANCE in
  "" | */* | *[!A-Za-z0-9_.-]*) die "实例名只能用字母、数字和下划线点横线：'$INSTANCE'" ;;
  # 首字符单独限定：`.` / `-` / `_` 开头会得到 tsubamegaeshi-rs@.service 这类看着像隐藏
  # 文件或选项的实例名，没有好处
  [!A-Za-z0-9]*) die "实例名必须以字母或数字开头：'$INSTANCE'" ;;
  esac

  # 装到 --root 下时完全不碰 systemd，也就不需要 root
  if [ -z "$ROOT" ] && [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "需要 root 权限（或改用 --root DIR / --dry-run）"
  fi

  # 运行时路径统一加 --root 前缀；写进文件里的内容仍是绝对运行时路径
  p() { printf '%s%s' "$ROOT" "$1"; }

  BIN_PATH=$(p "$INSTALL_DIR/$APP")
  CONFIG_FILE=$(p "$CONFIG_DIR/$INSTANCE.toml")
  UNIT_FILE=$(p "$UNIT_DIR/$UNIT_NAME")
  UPDATER_PATH=$(p "$LIBEXEC_DIR/$UPDATER_NAME")
  SERVICE="tsubamegaeshi-rs@$INSTANCE.service"

  # ---------------------------------------------------------------- 临时目录

  # --dry-run 不建临时目录：预览应当连「在 /tmp 里留东西」都不做。
  TMP_DIR=""
  cleanup() {
    if [ -n "$TMP_DIR" ]; then
      rm -rf "$TMP_DIR"
    fi
  }
  trap cleanup EXIT
  # 收到信号要真的退出：只删临时目录的话，脚本会继续往下装服务
  trap 'exit 130' INT
  trap 'exit 143' TERM

  if [ "$DRY_RUN" -eq 0 ]; then
    TMP_DIR=$(mktemp -d) || die "mktemp -d 失败（TMPDIR 不可用？）"
    [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ] || die "临时目录不可用：「$TMP_DIR」"
  fi

  # ---------------------------------------------------------------- 前置检查

  need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "缺少 $1，请先安装（例如 apt install $2）"
  }

  need_cmd awk gawk
  need_cmd install coreutils
  need_cmd sha256sum coreutils
  # uname 只在要算产物名时用得上；--binary 时不该因为环境里没有它而拒绝安装
  if [ -z "$BINARY_SRC" ]; then
    need_cmd uname coreutils
  fi

  if command -v curl >/dev/null 2>&1; then
    FETCH=curl
  elif command -v wget >/dev/null 2>&1; then
    FETCH=wget
  else
    die "需要 curl 或 wget"
  fi

  # --dry-run 完全不碰 systemd，非 systemd 机器上也该能预览
  if [ -z "$ROOT" ] && [ "$DRY_RUN" -eq 0 ]; then
    command -v systemctl >/dev/null 2>&1 || die "没找到 systemctl，这台机器不是 systemd"
  fi

  fetch() { # fetch URL DEST
    if [ "$FETCH" = curl ]; then
      curl -fsSL -o "$2" "$1"
    else
      wget -q -O "$2" "$1"
    fi
  }

  # ---------------------------------------------------------------- 架构

  # 是不是硬浮点 ARM（树莓派 / Debian armhf / Alpine armv7）。判据是硬浮点加载器在不在：
  # glibc 发行版是 ld-linux-armhf.so.3，musl（Alpine）是 ld-musl-armhf.so.1。只认前者的话
  # Alpine armv7 会被判成软浮点，装到 armv7-linux-musl 上——静态链接照样能跑，只是没走
  # 硬浮点 ABI
  probe_armhf() {
    if [ -e /lib/ld-linux-armhf.so.3 ] || [ -e /lib/ld-musl-armhf.so.1 ]; then
      printf '1'
    else
      printf '0'
    fi
  }

  # 本机字节序：1 = 小端，0 = 大端
  probe_little_endian() {
    # 先看 od 的退出状态：它可能吐出 1 / 256 之后仍然失败，那种输出不能信
    od_out=$(printf '\001\000' | od -An -tu2) || return 1
    case $(printf '%s\n' "$od_out" | awk '{print $1}') in
    1) printf '1' ;;
    256) printf '0' ;;
    # 空串 / 其它值 = 探测本身不可信。这里必须 return 1，不能猜大端：
    # 猜错的代价是小端机器装到大端产物上，而 od 缺失这类原因从错误信息里看不出来
    *) return 1 ;;
    esac
  }

  # MIPS 的 uname -m 不带字节序：内核 arch/mips/Makefile 里 UTS_MACHINE 恒为
  # mips / mips64，与 CONFIG_CPU_LITTLE_ENDIAN 无关（工具链前缀才分 mipsel）。
  # 所以这两个名字要按实际字节序细化，否则小端机器会装到大端产物上。
  # mipsel / mips64el 已经是明确的，原样返回；其它架构也不动。
  resolve_machine() { # resolve_machine MACHINE LITTLE_ENDIAN
    case "$1:$2" in
    mips:1 | mips64:1) printf '%sel' "$1" ;;
    *) printf '%s' "$1" ;;
    esac
  }

  # 输出 release 里的产物后缀。
  #
  # 一律用 musl 静态产物，不跟着本机 libc 走：
  #   - 静态链接在任何发行版上都能跑，不会出现「在 CI 的 glibc 上编、到你机器的
  #     老 glibc 上缺 GLIBC_2.xx」这类只在安装后才暴露的错。
  #   - 省掉 libc 判定这一层分支，Alpine 与 Debian 走同一条路。
  #   - 代价是不吃发行版的 libc 安全更新，这个工具是纯 UDP/TCP 转发、不解析名字
  #     （配置里的上游只接受 IP:port），受面很小。
  # 输入从参数进来而不是直接读本机，测试才能覆盖全部组合。
  target_name() { # target_name MACHINE ARMV7_HF
    machine=$1
    armhf=${2:-0}

    case $machine in
    x86_64 | amd64) base=x86_64 ;;
    i?86) base=i686 ;;
    aarch64 | arm64) base=aarch64 ;;
    armv7l | armv7) base=armv7 ;;
    mips | mipsel | mips64 | mips64el) base=$machine ;;
    *) return 1 ;;
    esac

    if [ "$base" = armv7 ] && [ "$armhf" = 1 ]; then
      printf 'armv7-linux-muslhf'
    else
      printf '%s-linux-musl' "$base"
    fi
  }

  # ---------------------------------------------------------------- 数据文件

  # 同一目录内先写临时文件再 mv：中途失败不会留下半截文件，也不会先把旧文件截断。
  #
  # 目标是目录时必须直接失败：`mv -f 文件 目录` 不是替换，而是把文件挪进那个目录里
  # 并返回 0，于是「装了」实际变成目录里多了个隐藏文件。
  install_file() { # install_file MODE SRC DEST
    [ ! -d "$3" ] || return 1
    install_dest_dir=$(dirname "$3")
    mkdir -p "$install_dest_dir" || return 1
    install_tmp="$install_dest_dir/.$(basename "$3").new.$$"
    install -m "$1" "$2" "$install_tmp" || {
      rm -f "$install_tmp"
      return 1
    }
    mv -f "$install_tmp" "$3" || {
      rm -f "$install_tmp"
      return 1
    }
  }

  # 装一个数据文件。返回 0 = 装好或已存在（都算可用），1 = 没装成。
  #
  # 这里每一步都显式判返回值：函数在调用处是 `install_data ... || die` 这种条件
  # 环境，`set -e` 在函数体内是被忽略的——install 失败也会走到 ok 并 return 0，
  # 于是「磁盘满 / 目标只读」被报成安装成功。
  install_data() { # install_data NAME URL [SHA_URL]
    name=$1
    url=$2
    sha_url=${3:-}
    dest=$(p "$CONFIG_DIR/$name")

    if [ -f "$dest" ] && [ -s "$dest" ]; then
      info "[=] $name 已存在，跳过"
      return 0
    fi
    # 存在但是空文件或者不是普通文件：不当成「已装好」跳过（那样会一路报成功），
    # 也不替管理员删掉，直接算这次没装成
    if [ -e "$dest" ]; then
      warn "$name 已存在但不是非空普通文件：$dest，请自行处理"
      return 1
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
      info "[dry-run] 会下载 $name ← $url"
      return 0
    fi

    tmp="$TMP_DIR/data.$name"
    sha_tmp="$TMP_DIR/data.$name.sha"

    if ! fetch "$url" "$tmp" || [ ! -s "$tmp" ]; then
      warn "$name 下载失败或为空：$url"
      return 1
    fi

    # 给了 sha 源就校验：不校验的话半截响应 / 错误页会被当成数据库装进去，
    # 等到程序启动才报 Invalid MMDB database，看不出是下载的问题。
    if [ -n "$sha_url" ]; then
      rm -f "$sha_tmp"
      if ! fetch "$sha_url" "$sha_tmp" || [ ! -s "$sha_tmp" ]; then
        warn "$name 的 sha256sum 下载失败或为空：$sha_url"
        return 1
      fi
      want=$(awk '{print $1}' "$sha_tmp")
      got=$(sha256sum "$tmp" | awk '{print $1}')
      if [ -z "$want" ] || [ "$got" != "$want" ]; then
        warn "$name 的 sha256 不匹配（拿到 ${got:-空}，期望 ${want:-空}）"
        return 1
      fi
    fi

    if ! install_file 644 "$tmp" "$dest"; then
      warn "$name 写入失败：$dest"
      return 1
    fi
    ok "[+] $name"
    return 0
  }

  # ---------------------------------------------------------------- 主流程

  # --- 1. 候选二进制：先落临时目录，等配置校验通过再换掉生产文件。
  #        反过来（先覆盖再校验）的话，新二进制不兼容旧配置时会留下一台起不来的机器。
  CANDIDATE_BIN="$TMP_DIR/$APP-candidate"

  # 架构只在真要下载时才知道产物名：用 --binary 时不该因为「本机架构不在 release
  # 矩阵里」而拒绝安装自编的产物。预演与正式安装共用这一处计算。
  if [ -z "$BINARY_SRC" ]; then
    MACHINE=$(uname -m)
    RESOLVED=$MACHINE
    case $MACHINE in
    mips | mips64)
      # 只有这两个名字有歧义，也只在它们上面探测：探测不出来就当失败，
      # 不能拿「不是 1」推断成大端，否则小端机器会静默装成大端产物
      LE=$(probe_little_endian) ||
        die "无法判断 MIPS 字节序（od 不可用或输出异常）。请检查 od，或用 --binary 指定产物"
      RESOLVED=$(resolve_machine "$MACHINE" "$LE")
      ;;
    esac
    TARGET=$(target_name "$RESOLVED" "$(probe_armhf)") ||
      die "不支持的架构：$MACHINE（支持 x86_64 / i686 / aarch64 / armv7 / mips*）"
    info "[*] 架构：$MACHINE → $TARGET（musl 静态）"
  fi

  if [ -n "$BINARY_SRC" ]; then
    [ -f "$BINARY_SRC" ] || die "本地二进制不存在：$BINARY_SRC"
    info "[*] 使用本地二进制 $BINARY_SRC"
    if [ "$DRY_RUN" -eq 0 ]; then
      install -m 755 "$BINARY_SRC" "$CANDIDATE_BIN" || die "复制本地二进制失败"
    fi
  elif [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] 会下载 $APP-$TARGET 到 $BIN_PATH"
  else
    info "[*] 下载 $APP-$TARGET ..."
    fetch "https://github.com/$REPO/releases/latest/download/$APP-$TARGET" "$CANDIDATE_BIN" ||
      die "下载失败：https://github.com/$REPO/releases/latest/download/$APP-$TARGET"
    chmod 755 "$CANDIDATE_BIN"
  fi

  # 空文件必须挡在这里：某些 sh 遇到无法识别的可执行格式会退回当脚本跑，空脚本
  # 直接退出 0，于是「-T 校验通过」而生产二进制被一个空文件换掉。
  # 数据下载有 [ -s ]，updater 有 [ -s ]，最要紧的主程序反而漏了。
  if [ "$DRY_RUN" -eq 0 ] && [ ! -s "$CANDIDATE_BIN" ]; then
    die "候选二进制是空文件：${BINARY_SRC:-下载产物}。已中止，未改动生产二进制"
  fi

  info "[*] 实例：$INSTANCE（$SERVICE）"
  if [ -n "$ROOT" ]; then
    info "[*] 安装根：$ROOT"
  fi

  # --- 2. 候选配置：新生成的写临时文件，保留的沿用原路径。
  #        两条路都等到校验通过后才动生产文件，所以 --force 也不会在校验失败时
  #        把管理员原来能跑的配置截断掉。
  CANDIDATE_CONFIG="$TMP_DIR/$INSTANCE.toml"
  CHECK_CONFIG=""

  if [ -f "$CONFIG_FILE" ] && [ "$FORCE" -eq 0 ]; then
    KEPT_CONFIG=1
    CHECK_CONFIG="$CONFIG_FILE"
    info "[=] $CONFIG_FILE 已存在，保留原样（要覆盖用 --force）"
  elif [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] 会写 $CONFIG_FILE："
    config_body | sed 's/^/    /'
  else
    config_body >"$CANDIDATE_CONFIG" || die "生成配置失败"
    CHECK_CONFIG="$CANDIDATE_CONFIG"
  fi

  # --- 3. 用候选二进制校验候选配置。校验不过就中止：此时生产二进制与配置都还是
  #        原来那套，机器仍能正常跑（服务会反复重启、真实原因埋在 journal 里，
  #        那是另一种失败）。
  EFFECTIVE_MMDB=""
  if [ "$DRY_RUN" -eq 0 ] && [ -n "$CHECK_CONFIG" ]; then
    # stdout 与 stderr 分开收：stdout 是规范化后的配置（下面要解析它），stderr 是日志。
    # 合并的话，一行提到 mmdb_path 的告警就能顶掉真正的值，取到的路径与程序实际用的
    # 不是同一个，后面的「库在不在」判断就失去意义
    check_err="$TMP_DIR/check.err"
    check_rc=0
    check_out=$("$CANDIDATE_BIN" -T -c "$CHECK_CONFIG" 2>"$check_err") || check_rc=$?
    case $check_rc in
    0)
      ok "[+] 配置校验通过（-T）"
      # -T 成功时把规范化后的配置打到 stdout，正好借它拿到这个实例真正使用的
      # mmdb_path：省得在 shell 里再写一个 TOML 解析器，也不用猜。
      # 只认行首的 `mmdb_path =` 并剥掉首尾引号，不按引号切分字段
      EFFECTIVE_MMDB=$(printf '%s\n' "$check_out" |
        sed -n 's/^mmdb_path[[:space:]]*=[[:space:]]*"\(.*\)"$/\1/p')
      # 取不到就是异常（旧版 / 自编二进制不回显规范化配置，或输出格式变了）。
      # 这时不能假定「用的是默认库」——那是拿未知当已知，正是这轮要修的那类错
      [ -n "$EFFECTIVE_MMDB" ] ||
        die "配置校验通过，但无法从 -T 输出取得 mmdb_path（程序版本不匹配？）"
      # 相对路径一律拒绝：拼上 --root 前缀只会得到一个错路径；而程序自己是按服务的
      # 工作目录解析它的，对 systemd 单元本来就没有意义。不猜基准目录
      case $EFFECTIVE_MMDB in
      /*) ;;
      *)
        die "配置里的 mmdb_path 必须是绝对路径：'$EFFECTIVE_MMDB'（生效的配置：$CHECK_CONFIG）"
        ;;
      esac
      ;;
    126)
      # 不能执行：跨架构 staging 时正常，正式安装时是硬错误（架构不符 / 没有执行位）。
      # 不同 sh 对「无法识别格式」不一定都返回 126，所以这条只在 --root 下放行。
      [ -n "$ROOT" ] ||
        die "候选二进制在本机不能执行：$CANDIDATE_BIN
      检查架构是否相符、是否有执行权限，以及 TMPDIR（$TMP_DIR）是否挂载为 noexec"
      warn "--root：候选程序无法执行，跳过配置校验（跨架构，或 TMPDIR 挂载为 noexec）"
      ;;
    *)
      # 日志和 stdout 都留着：真正的失败原因多半在 stderr 里
      if [ -s "$check_err" ]; then
        cat "$check_err" >&2
      fi
      printf '%s\n' "$check_out" >&2
      die "配置校验失败（$CHECK_CONFIG）。已中止，二进制与配置均未改动"
      ;;
    esac
  fi

  # --- 4. 数据文件
  # 真正的前提只有一条：**这个实例配置要求的那个库存在且非空**。默认库装没装成
  # 只是条件之一——把自备库配到 mmdb_path 的实例，默认库下不下来都与它无关；
  # 反过来，默认库装得好好的，也救不了自备库被删掉的实例。
  # 路径取自上面 -T 打印的规范化配置（程序自己的解析结果），不猜、不自己解析 TOML。
  #
  # 其余几个缺了只是功能退化（gfwlist / adblock 缺失按未启用处理，污染列表缺失就
  # 只剩内置特征）。
  mmdb_ok=1
  install_data "$MMDB_NAME" "$MMDB_URL" "$MMDB_SHA_URL" || mmdb_ok=0

  if [ "$DRY_RUN" -eq 0 ]; then
    if [ -n "${EFFECTIVE_MMDB:-}" ]; then
      mmdb_file=$(p "$EFFECTIVE_MMDB")
      # 只看「存在且非空」：不证明内容合法、完整，也不证明服务账户读得到。
      # 完整的数据库校验得真去解析它，那是程序启动时的事
      if [ ! -f "$mmdb_file" ] || [ ! -s "$mmdb_file" ]; then
        die "配置指定的 MMDB 不存在或为空：$mmdb_file。已中止，二进制与配置均未改动"
      fi
      [ "$mmdb_ok" -eq 1 ] ||
        info "[=] 默认 mmdb 没装成，但配置指定的 $EFFECTIVE_MMDB 已存在，继续"
    elif [ "$mmdb_ok" -eq 0 ]; then
      # 拿不到实际路径（--root 下 126 跳过校验那种），退回保守判断
      die "MMDB 安装失败（启动必需）。已中止，二进制与配置均未改动"
    fi
  fi
  install_data gfwlist.txt "$GFW_URL" || MISSING="$MISSING gfwlist.txt"
  install_data adblockdomainlite.txt "$ADBLOCK_URL" || MISSING="$MISSING adblockdomainlite.txt"
  install_data ipv4.txt "$REPO_RAW/etc/tsubamegaeshi-rs/ipv4.txt" || MISSING="$MISSING ipv4.txt"
  install_data ipv6.txt "$REPO_RAW/etc/tsubamegaeshi-rs/ipv6.txt" || MISSING="$MISSING ipv6.txt"

  # --- 5. 校验通过，落地二进制与配置
  if [ "$DRY_RUN" -eq 0 ]; then
    install_file 755 "$CANDIDATE_BIN" "$BIN_PATH" || die "安装二进制失败：$BIN_PATH"
    ok "[+] $BIN_PATH"

    if [ "$KEPT_CONFIG" -eq 0 ]; then
      install_file 644 "$CANDIDATE_CONFIG" "$CONFIG_FILE" || die "写配置失败：$CONFIG_FILE"
      ok "[+] $CONFIG_FILE"
    fi
  fi

  # --- 6. 模板单元
  if [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] 会写 $UNIT_FILE"
  else
    unit_tmp="$TMP_DIR/unit.service"
    unit_body >"$unit_tmp" || die "生成单元失败"
    install_file 644 "$unit_tmp" "$UNIT_FILE" || die "安装单元失败：$UNIT_FILE"
    ok "[+] $UNIT_FILE"
  fi

  # --- 7. 列表更新脚本：装了它才有办法刷新上面那些数据文件
  if [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] 会装 $UPDATER_PATH"
  elif [ -f "$UPDATER_PATH" ] && [ -s "$UPDATER_PATH" ]; then
    info "[=] $UPDATER_NAME 已存在，跳过"
    # 不替管理员改权限，但要说出来：跳过 + 因为不可执行而跳过依赖检查 +
    # 输出里还建议直接运行它，三条凑一起会让人照做之后撞上 Permission denied
    [ -x "$UPDATER_PATH" ] || warn "$UPDATER_PATH 没有执行权限，跑不起来（chmod 755 修）"
  else
    upd_tmp="$TMP_DIR/$UPDATER_NAME"
    # 下载、非空、安装要在同一个条件里：拆开写的话 install_file 失败只记 MISSING，
    # 下一行照样打印 [+]，「成功」和「失败」同现在一份日志里
    if fetch "$REPO_RAW/usr/libexec/$UPDATER_NAME" "$upd_tmp" && [ -s "$upd_tmp" ] &&
      install_file 755 "$upd_tmp" "$UPDATER_PATH"; then
      ok "[+] $UPDATER_PATH"
    else
      warn "列表更新脚本没装成（下载或写入失败），$LIBEXEC_DIR 下不会有 updater"
      MISSING="$MISSING updater"
    fi
  fi

  # updater 用的是 wget + flock，安装脚本自己能跑不代表它跑得起来
  if [ "$DRY_RUN" -eq 0 ] && [ -x "$UPDATER_PATH" ]; then
    for dep in wget flock; do
      command -v "$dep" >/dev/null 2>&1 ||
        warn "$UPDATER_NAME 依赖 $dep，本机没有：那个脚本现在跑不起来"
    done
  fi

  # --- 8. systemd
  if [ -n "$ROOT" ]; then
    info "[=] --root：不动 systemd。目标机器上执行："
    info "    systemctl daemon-reload && systemctl enable --now $SERVICE"
  elif [ "$DRY_RUN" -eq 1 ]; then
    info "[dry-run] 会执行：systemctl daemon-reload; systemctl enable $SERVICE"
    if [ "$NO_START" -eq 0 ]; then
      info "[dry-run] 会执行：systemctl restart $SERVICE"
    fi
  else
    # 早期手动部署的非模板服务只提示、不代为停用：它可能在提供服务，也可能与本次
    # 安装的实例抢同一个端口。「准备一个新实例」不该顺手把在跑的服务关掉。
    if systemctl list-unit-files --plain --no-legend "tsubamegaeshi-rs.service" 2>/dev/null |
      awk '$1 == "tsubamegaeshi-rs.service" { f = 1 } END { exit !f }'; then
      warn "检测到非模板的 tsubamegaeshi-rs.service（早期手动部署形态），本脚本不会动它"
      warn "确认它没在用时执行：systemctl disable --now tsubamegaeshi-rs.service"
    fi

    systemctl daemon-reload || die "systemctl daemon-reload 失败"
    systemctl enable "$SERVICE" >/dev/null || die "systemctl enable $SERVICE 失败"
    ok "[+] 已 enable $SERVICE"

    if [ "$NO_START" -eq 0 ]; then
      # restart 而不是 start：重装场景要让新二进制 / 新配置真的生效
      if systemctl restart "$SERVICE"; then
        ok "[+] 已启动 $SERVICE"
      else
        warn "启动失败，最近的日志："
        journalctl -u "$SERVICE" -n 20 --no-pager || true
        die "服务没起来，安装未完成"
      fi
      # restart 返回 0 只代表 systemd 收下了请求，这里再确认它真的稳住了。
      # 只看 is-active 不够：等 1 秒就查的话，「起来之后才失败」（例如加载完大列表
      # 才退出）会被报成安装成功。所以多等一会儿，并且同时看 NRestarts——
      # ActiveState=active 也可能是 on-failure 已经重启过一轮之后的状态。
      # NRestarts 在手动 restart 时归零，非零就说明这期间崩过并自动重启了。
      sleep 2
      unit_state=$(systemctl show -p ActiveState -p NRestarts "$SERVICE" 2>/dev/null) ||
        unit_state=""
      active_state=$(printf '%s\n' "$unit_state" | sed -n 's/^ActiveState=//p')
      restarts=$(printf '%s\n' "$unit_state" | sed -n 's/^NRestarts=//p')
      settled=1
      [ "$active_state" = active ] || settled=0
      # 拿不到 NRestarts（老 systemd 没这个属性）不当证据，只认「明确的非零数字」
      case $restarts in
      "" | *[!0-9]* | 0) ;;
      *) settled=0 ;;
      esac
      if [ "$settled" -eq 1 ]; then
        ok "[+] $SERVICE 正在运行"
      else
        warn "服务没有稳定运行（ActiveState=${active_state:-未知}，NRestarts=${restarts:-未知}），最近的日志："
        journalctl -u "$SERVICE" -n 20 --no-pager || true
        die "服务起来后立刻退出了"
      fi
    fi
  fi

  # ---------------------------------------------------------------- 结果

  # 预演到此为止：没下载、没校验、没写文件、没碰 systemd，不能打印安装完成
  if [ "$DRY_RUN" -eq 1 ]; then
    echo
    info "[dry-run] 预演结束，未写入任何文件、未改动 systemd"
    exit 0
  fi

  echo
  if [ -n "$MISSING" ]; then
    warn "这些没装成功：$MISSING"
    warn "可重新执行本脚本补齐（已存在的配置和列表会保留）；不止一次失败就检查网络"
    echo
  fi

  ok "=============================="
  ok " 燕返 安装完成"
  ok "=============================="
  info "二进制：  $BIN_PATH"
  info "配置：    $CONFIG_FILE"
  info "实例：    $SERVICE"
  if [ "$KEPT_CONFIG" -eq 1 ]; then
    # 保留原配置时 $LISTEN 只是本次参数，未必等于文件里的值，别当成事实播报
    info "监听：    以 $CONFIG_FILE 里的 listen 为准（本次未改动该文件）"
  else
    info "监听：    $LISTEN"
  fi
  echo
  info "常用命令："
  info "  systemctl status $SERVICE"
  info "  journalctl -u $SERVICE -f"
  info "  改完 $CONFIG_FILE 后 systemctl restart $SERVICE"
  if [ -f "$UPDATER_PATH" ] && [ -x "$UPDATER_PATH" ]; then
    info "  刷新 gfwlist / adblock / mmdb：$LIBEXEC_DIR/$UPDATER_NAME"
  fi
  echo
  if [ "$LISTEN" = "127.0.0.1:5336" ] && [ "$KEPT_CONFIG" -eq 0 ]; then
    info "注意：默认只监听回环，本机可以直接查，局域网/其它机器访问不到。要给别的"
    info "      机器用：把 $CONFIG_FILE 的 listen 改成 [::]:5336（或具体网卡地址），"
    info "      然后 systemctl restart $SERVICE。重装时再加 --listen 不会生效——"
    info "      配置已存在时本脚本不会覆盖它。"
  else
    info "注意：脚本不改系统解析设置。要接管解析，把客户端或防火墙指到上面的监听"
    info "      地址；那个端口若已被 systemd-resolved / dnsmasq 占着，先改它们的配置。"
  fi
}

main "$@"
