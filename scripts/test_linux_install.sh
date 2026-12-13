#!/bin/sh
# scripts/linux_install.sh 的离线测试。
#
#   sh scripts/test_linux_install.sh
#
# 不联网、不碰 /：安装落在临时目录（--root），二进制用桩（--binary），下载用
# PATH 前面的假 curl 驱动。除了成功路径，重点覆盖**失败路径**——它们决定
# 「报成功但实际不可用」会不会再发生：
#
#   1. 内嵌模板单元与 contrib/ 里那份逐字节一致
#   2. 架构 → 产物名映射（全部支持项 + 不支持项被拒）
#   3. --dry-run 不写文件、也不执行已有二进制
#   4. 沙箱安装落地的文件、权限、默认监听
#   5. mmdb 下载失败 / 为空 / sha 不匹配 / 目标不可写 → 非零退出
#   6. 可选列表失败 → 成功退出但明确告警
#   7. 配置校验失败 → 非零退出，旧二进制与旧配置都不动
#   8. --force 且校验失败 → 原配置保持不变
#   9. 重装保留管理员改动；--force 才覆盖
#  10. 自定义实例 / 非法实例名
#  11. umask 077 下配置目录仍可被服务读到
#
# 不覆盖：真正联网下载、真正 systemctl enable & restart、以及非 --root 时
# 二进制返回 126 必须报错这条（要 root 才能跑到那一步，改由代码审查保证）。
set -u

die() {
  echo "FAIL: $*" >&2
  exit 1
}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/scripts/linux_install.sh"
UNIT="$ROOT/contrib/etc/systemd/system/tsubamegaeshi-rs@.service"
APP=tsubamegaeshi-rs
UPDATER_NAME=update_tsubamegaeshi_files.sh
MMDB_NAME=Country-only-cn-private.mmdb

[ -f "$SRC" ] || die "找不到 $SRC"
[ -f "$UNIT" ] || die "找不到 $UNIT"

WORK=$(mktemp -d) || die "mktemp -d 失败（TMPDIR 不可用？）"
[ -n "$WORK" ] && [ -d "$WORK" ] || die "临时目录不可用：「$WORK」"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

pass() {
  PASS=$((PASS + 1))
  echo "ok   $1"
}

fail() {
  FAIL=$((FAIL + 1))
  echo "FAIL $1：$2"
}

check() {
  desc=$1
  shift
  if "$@" >/dev/null 2>&1; then
    pass "$desc"
  else
    fail "$desc" "命令失败：$*"
  fi
}

# ---------------------------------------------------------------- 假 curl

# 只实现脚本用到的 `curl -fsSL -o DEST URL`。行为由环境变量驱动：
#   FAKE_FAIL_SUBSTR   URL 含这个子串就失败（返回 22，模拟 404）
#   FAKE_EMPTY_NAME    这个文件名的内容返回空
#   FAKE_PAYLOAD_DIR   按 URL 的 basename 从这里取内容，缺省给 "stub"
FAKE_BIN="$WORK/bin"
mkdir -p "$FAKE_BIN"
cat >"$FAKE_BIN/curl" <<'FAKE'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
  case $1 in
  -o)
    out=$2
    shift 2
    ;;
  -*) shift ;;
  *)
    url=$1
    shift
    ;;
  esac
done
[ -n "$out" ] || exit 2
if [ -n "${FAKE_FAIL_SUBSTR:-}" ]; then
  case $url in
  *"$FAKE_FAIL_SUBSTR"*)
    echo "curl: (22) The requested URL returned error: 404" >&2
    exit 22
    ;;
  esac
fi
name=${url##*/}
if [ -n "${FAKE_EMPTY_NAME:-}" ] && [ "$name" = "$FAKE_EMPTY_NAME" ]; then
  : >"$out"
  exit 0
fi
if [ -n "${FAKE_PAYLOAD_DIR:-}" ] && [ -f "$FAKE_PAYLOAD_DIR/$name" ]; then
  cat "$FAKE_PAYLOAD_DIR/$name" >"$out"
else
  printf 'stub\n' >"$out"
fi
exit 0
FAKE
chmod 755 "$FAKE_BIN/curl"

# 假 uname / od：用来驱动真实的架构调用链（uname -m → 字节序探测 → 产物名）。
# 没设环境变量时透传给真命令，避免影响 --dry-run 里正常的架构计算。
cat >"$FAKE_BIN/uname" <<'FAKE'
#!/bin/sh
if [ "$1" = "-m" ] && [ -n "${FAKE_UNAME_M:-}" ]; then
  printf '%s\n' "$FAKE_UNAME_M"
  exit 0
fi
exec /usr/bin/uname "$@"
FAKE
cat >"$FAKE_BIN/od" <<'FAKE'
#!/bin/sh
if [ -n "${FAKE_OD_FAIL:-}" ]; then
  echo "od: cannot open input" >&2
  exit 1
fi
if [ -n "${FAKE_OD_OUT:-}" ]; then
  printf '%s\n' "$FAKE_OD_OUT"
  exit "${FAKE_OD_RC:-0}"
fi
exec /usr/bin/od "$@"
FAKE
chmod 755 "$FAKE_BIN/uname" "$FAKE_BIN/od"

# 桩二进制：-T 的退出码由 STUB_RC 决定；被调用时往 STUB_MARKER 记账，
# 用来断言「--dry-run 没有执行已有二进制」
STUB="$WORK/stub-bin"
cat >"$STUB" <<'STUBEOF'
#!/bin/sh
[ -n "${STUB_MARKER:-}" ] && echo "invoked: $*" >>"$STUB_MARKER"
# 往 stderr 吐一行假的 mmdb_path：安装器必须只解析 stdout，不能被日志顶掉
[ -n "${STUB_DECOY_MMDB:-}" ] && printf 'mmdb_path = "%s"\n' "$STUB_DECOY_MMDB" >&2
rc=${STUB_RC:-0}
[ "$rc" -ne 0 ] && exit "$rc"
# 忠实一点：真实程序的 -T 会把规范化后的配置打到 stdout，安装器靠它读
# mmdb_path 来判断实例到底用哪个数据库。桩不回显的话，那条判定逻辑在测试里
# 永远走「拿不到路径」的分支，等于没测。
if [ "${1:-}" = "-T" ]; then
  cfg=""
  shift
  while [ $# -gt 0 ]; do
    case $1 in
    -c) cfg=$2; shift 2 ;;
    *) shift ;;
    esac
  done
  [ -n "$cfg" ] && sed -n 's/^\(mmdb_path = ".*"\)$/\1/p' "$cfg" 2>/dev/null
fi
exit 0
STUBEOF
chmod 755 "$STUB"

DATA_FILES="$MMDB_NAME gfwlist.txt adblockdomainlite.txt ipv4.txt ipv6.txt"

# 一份 sha 能对上的 mmdb（下面好几条用例要靠它走到「下载成功」之后的分支）。
# 其余文件名没在这里的，假 curl 一律给 "stub"。
PAY_OK="$WORK/payload-ok"
mkdir -p "$PAY_OK"
printf 'the-real-one\n' >"$PAY_OK/$MMDB_NAME"
printf '%s  %s\n' \
  "$(printf 'the-real-one\n' | sha256sum | awk '{print $1}')" "$MMDB_NAME" \
  >"$PAY_OK/$MMDB_NAME.sha256sum"

# 建一个「所有数据文件都已存在」的沙箱：让 install_data 走「已存在」分支，
# 这样成功路径完全不碰网络。
new_sandbox() {
  sb=$1
  rm -rf "$sb"
  mkdir -p "$sb/etc/tsubamegaeshi-rs" "$sb/usr/libexec" || die "建不出沙箱 $sb"
  for f in $DATA_FILES; do
    echo "stub" >"$sb/etc/tsubamegaeshi-rs/$f"
  done
  echo "stub" >"$sb/usr/libexec/update_tsubamegaeshi_files.sh"
  # 假装它是上次装好的那份（真安装是 755），脚本对已存在的文件不碰权限
  chmod 755 "$sb/usr/libexec/update_tsubamegaeshi_files.sh"
}

# 建一个「什么都没有」的沙箱：让 install_data 真的走下载分支（配假 curl）
new_bare_sandbox() {
  sb=$1
  rm -rf "$sb"
  mkdir -p "$sb" || die "建不出沙箱 $sb"
}

# run_install <期望退出码语义：零|非零> ...：跑一次安装，输出存 $OUT、退出码存 $RC
run_install() {
  run_expect=$1
  shift
  OUT=$(PATH="$FAKE_BIN:$PATH" sh "$SRC" "$@" 2>&1)
  RC=$?
  case $run_expect in
  零) [ "$RC" -eq 0 ] && return 0 || return 1 ;;
  非零) [ "$RC" -ne 0 ] && return 0 || return 1 ;;
  esac
}

# ---------------------------------------------------------------- 1. 单元一致

if sh "$SRC" --dump-unit 2>/dev/null | diff -u "$UNIT" - >"$WORK/unit.diff" 2>&1; then
  pass "内嵌模板单元与 contrib/ 一致"
else
  fail "内嵌模板单元与 contrib/ 一致" "两份内容不同，见下"
  sed 's/^/       /' "$WORK/unit.diff"
fi

# ---------------------------------------------------------------- 2. 架构映射

: >"$WORK/fn.sh"
# 函数体在主流程的 main() 里（防 `curl | sh` 截断），定义都带前导缩进
for fn in probe_little_endian resolve_machine target_name; do
  sed -n "/^[[:space:]]*$fn()/,/^[[:space:]]*}/p" "$SRC" >>"$WORK/fn.sh"
done
[ -s "$WORK/fn.sh" ] || die "没能从 $SRC 抽出架构相关函数"

map_expect() {
  want=$1
  shift
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    target_name "$@"
  ) || got="<拒绝>"
  if [ "$got" = "$want" ]; then
    pass "架构 $* → $want"
  else
    fail "架构 $* → $want" "实际 $got"
  fi
}

map_expect x86_64-linux-musl x86_64 0
map_expect x86_64-linux-musl amd64 0
map_expect i686-linux-musl i386 0
map_expect i686-linux-musl i686 0
map_expect aarch64-linux-musl aarch64 0
map_expect aarch64-linux-musl arm64 0
map_expect armv7-linux-musl armv7l 0
map_expect armv7-linux-muslhf armv7l 1
map_expect mips-linux-musl mips 0
map_expect mipsel-linux-musl mipsel 0
map_expect mips64-linux-musl mips64 0
map_expect mips64el-linux-musl mips64el 0
map_expect '<拒绝>' riscv64 0
map_expect '<拒绝>' ''

# uname -m 在 MIPS 上不带字节序（内核 UTS_MACHINE 恒为 mips/mips64），
# 所以要按实际字节序细化；mipsel / mips64el 本身已明确，原样返回
resolve_expect() { # resolve_expect WANT MACHINE LITTLE_ENDIAN
  want=$1
  got=$(
    # shellcheck disable=SC1090
    . "$WORK/fn.sh"
    resolve_machine "$2" "$3"
  )
  if [ "$got" = "$want" ]; then
    pass "字节序细化 $2/le=$3 → $want"
  else
    fail "字节序细化 $2/le=$3 → $want" "实际 $got"
  fi
}

resolve_expect mipsel mips 1
resolve_expect mips mips 0
resolve_expect mips64el mips64 1
resolve_expect mips64 mips64 0
resolve_expect mipsel mipsel 0
resolve_expect mips64el mips64el 1
resolve_expect x86_64 x86_64 1

# 本机字节序探测至少得给出 0/1
le=$(
  # shellcheck disable=SC1090
  . "$WORK/fn.sh"
  probe_little_endian
)
case $le in
0 | 1) pass "本机字节序探测返回 0/1" ;;
*) fail "本机字节序探测返回 0/1" "实际「$le」" ;;
esac

# ---------------------------------------------------------------- 1b. 空参数

# 空串既不是「给了」也不是「没给」：--root "" 会让所有路径退回 / 并去操作
# 真 systemd，--binary "" 会悄悄退回联网下载
if run_install 非零 --root "" --dry-run; then
  printf '%s\n' "$OUT" | grep -qF -- '--root 需要非空目录' &&
    pass "空 --root 被拒绝" ||
    fail "空 --root 被拒绝" "拒绝了但没说明原因"
else
  fail "空 --root 被拒绝" "居然接受了（会退化成装到 / 上）"
fi
if run_install 非零 --binary "" --dry-run; then
  printf '%s\n' "$OUT" | grep -qF -- '--binary 需要非空路径' &&
    pass "空 --binary 被拒绝" ||
    fail "空 --binary 被拒绝" "拒绝了但没说明原因"
else
  fail "空 --binary 被拒绝" "居然接受了（会退化成联网下载）"
fi

# ---------------------------------------------------------------- 2b. 架构调用链

# 前面那些 resolve_expect 只证明映射函数本身对；这里用假 uname / od 跑真实的
# 安装路径（--dry-run 会打印它准备下载哪个产物），把整条链一起测了。
arch_chain() { # arch_chain <描述> <uname -m> <od 输出> <期望产物名|非零>
  chain_desc=$1
  chain_uname=$2
  chain_od=$3
  chain_want=$4
  if [ "$chain_want" = "非零" ]; then
    if FAKE_UNAME_M="$chain_uname" FAKE_OD_OUT="$chain_od" \
      run_install 非零 --root "$WORK/dry-arch" --dry-run; then
      pass "$chain_desc"
    else
      fail "$chain_desc" "居然成功了"
    fi
    return
  fi
  if FAKE_UNAME_M="$chain_uname" FAKE_OD_OUT="$chain_od" \
    run_install 零 --root "$WORK/dry-arch" --dry-run; then
    printf '%s\n' "$OUT" | grep -qF "$APP-$chain_want" &&
      pass "$chain_desc" ||
      fail "$chain_desc" "输出里没有 $APP-$chain_want"
  else
    fail "$chain_desc" "非零退出（rc=$RC）"
  fi
}

arch_chain "小端 MIPS（mips + 1）→ 小端产物" mips 1 mipsel-linux-musl
arch_chain "大端 MIPS（mips + 256）→ 大端产物" mips 256 mips-linux-musl
arch_chain "小端 MIPS64（mips64 + 1）→ mips64el" mips64 1 mips64el-linux-musl
arch_chain "大端 MIPS64（mips64 + 256）→ mips64" mips64 256 mips64-linux-musl
# od 输出空白（不是空串：空串会让假 od 透传给真 od）
arch_chain "MIPS 却探测不出字节序 → 中止" mips ' ' 非零
arch_chain "x86_64 不受字节序探测影响" x86_64 ' ' x86_64-linux-musl

# od 吐出合法值但自己报失败：输出不可信，同样必须中止
if FAKE_UNAME_M=mips FAKE_OD_OUT=256 FAKE_OD_RC=1 \
  run_install 非零 --root "$WORK/dry-arch" --dry-run; then
  pass "od 输出 256 但退出非零 -> 中止"
else
  fail "od 输出 256 但退出非零 -> 中止" "把不可信的输出当成大端了"
fi

# od 整个挂掉时，MIPS 上必须中止而不是退回大端
if FAKE_UNAME_M=mips FAKE_OD_FAIL=1 \
  run_install 非零 --root "$WORK/dry-arch" --dry-run; then
  printf '%s\n' "$OUT" | grep -qF '无法判断 MIPS 字节序' &&
    pass "od 不可用时 MIPS 中止且说明原因" ||
    fail "od 不可用时 MIPS 中止且说明原因" "中止了但没说明原因"
else
  fail "od 不可用时 MIPS 中止且说明原因" "居然成功了"
fi
# 而 x86_64 上不该因为 od 坏掉就装不了
if FAKE_UNAME_M=x86_64 FAKE_OD_FAIL=1 \
  run_install 零 --root "$WORK/dry-arch" --dry-run; then
  pass "od 不可用时 x86_64 照常"
else
  fail "od 不可用时 x86_64 照常" "非零退出（rc=$RC）"
fi

# ---------------------------------------------------------------- 3. dry-run

DRY="$WORK/dry"
MARK="$WORK/dry-marker"
if run_install 零 --root "$DRY" --dry-run; then
  if [ -e "$DRY" ]; then
    fail "--dry-run 不写文件" "$DRY 被创建了"
  else
    pass "--dry-run 不写文件"
  fi
  printf '%s\n' "$OUT" | grep -q '^\[dry-run\]' &&
    pass "--dry-run 打印了计划" ||
    fail "--dry-run 打印了计划" "输出里没有 [dry-run] 行"
  if printf '%s\n' "$OUT" | grep -qF '安装完成'; then
    fail "--dry-run 不谎报安装完成" "预演里出现了「安装完成」"
  else
    pass "--dry-run 不谎报安装完成"
  fi
else
  fail "--dry-run 不写文件" "脚本非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# 已有安装的机器上预览：不该执行那个已存在的二进制
SB="$WORK/sb-dry"
new_sandbox "$SB"
if STUB_MARKER="$MARK" run_install 零 --root "$SB" --binary "$STUB"; then
  rm -f "$MARK"
  if STUB_MARKER="$MARK" run_install 零 --root "$SB" --binary "$STUB" --dry-run; then
    if [ -e "$MARK" ]; then
      fail "--dry-run 不执行已有二进制" "桩二进制被调用了"
    else
      pass "--dry-run 不执行已有二进制"
    fi
  else
    fail "--dry-run 不执行已有二进制" "脚本非零退出"
  fi
else
  fail "--dry-run 不执行已有二进制" "前置安装失败"
fi

# ---------------------------------------------------------------- 4. 落地检查

SB="$WORK/sb"
new_sandbox "$SB"
if run_install 零 --root "$SB" --binary "$STUB"; then
  pass "沙箱安装成功退出"
else
  fail "沙箱安装成功退出" "非零退出（rc=$RC）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

check "二进制落地" test -x "$SB/usr/local/bin/tsubamegaeshi-rs"
check "模板单元落地" test -f "$SB/etc/systemd/system/tsubamegaeshi-rs@.service"
check "配置落地" test -f "$SB/etc/tsubamegaeshi-rs/config.toml"

CFG="$SB/etc/tsubamegaeshi-rs/config.toml"
if [ -f "$CFG" ]; then
  grep -q '^listen = "127.0.0.1:5336"$' "$CFG" &&
    pass "默认只监听回环" ||
    fail "默认只监听回环" "没找到 listen = 127.0.0.1:5336"
  grep -q 'mmdb_path = "/etc/tsubamegaeshi-rs/' "$CFG" &&
    pass "配置里是运行时绝对路径（不带 --root 前缀）" ||
    fail "配置里是运行时绝对路径" "mmdb_path 不是 /etc/tsubamegaeshi-rs/..."
  [ "$(stat -c %a "$CFG")" = 644 ] &&
    pass "配置权限 644" ||
    fail "配置权限 644" "实际 $(stat -c %a "$CFG")"
  [ "$(stat -c %a "$SB/usr/local/bin/tsubamegaeshi-rs")" = 755 ] &&
    pass "二进制权限 755" ||
    fail "二进制权限 755" "实际 $(stat -c %a "$SB/usr/local/bin/tsubamegaeshi-rs")"
fi

# ---------------------------------------------------------------- 11. umask

SB_UMASK="$WORK/sb-umask"
new_bare_sandbox "$SB_UMASK"
# 这里刻意不预置任何文件/目录：要测的就是脚本在 umask 077 下**自己建**出来的
# 目录权限（预置目录会让 mkdir -p 变成空操作，测什么都是 755）
OUT=$(PATH="$FAKE_BIN:$PATH" FAKE_PAYLOAD_DIR="$PAY_OK" \
  sh -c "umask 077; sh '$SRC' --root '$SB_UMASK' --binary '$STUB'" 2>&1)
RC=$?
if [ "$RC" -eq 0 ]; then
  mode=$(stat -c %a "$SB_UMASK/etc/tsubamegaeshi-rs")
  # DynamicUser 的服务用户要能进这个目录
  case $mode in
  *5 | *7) pass "umask 077 下配置目录仍可被服务读取（$mode）" ;;
  *) fail "umask 077 下配置目录仍可被服务读取" "目录权限是 $mode" ;;
  esac
else
  fail "umask 077 下配置目录仍可被服务读取" "安装非零退出（rc=$RC）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# ---------------------------------------------------------------- 5/6. 数据文件失败

# mmdb 下载失败 -> 必须非零退出
SB="$WORK/sb-mmdb-fail"
new_bare_sandbox "$SB"
if FAKE_FAIL_SUBSTR=kkkgo run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF 'MMDB 不存在或为空' &&
    pass "mmdb 下载失败 -> 非零退出" ||
    fail "mmdb 下载失败 -> 非零退出" "退出码对但没有指出缺少 MMDB"
else
  fail "mmdb 下载失败 -> 非零退出" "居然成功了"
fi
[ -e "$SB/usr/local/bin/tsubamegaeshi-rs" ] &&
  fail "mmdb 失败时不装二进制" "二进制被装上了" ||
  pass "mmdb 失败时不装二进制"

# mmdb 下载为空 -> 非零退出
SB="$WORK/sb-mmdb-empty"
new_bare_sandbox "$SB"
if FAKE_EMPTY_NAME=Country-only-cn-private.mmdb run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "mmdb 下载为空 -> 非零退出"
else
  fail "mmdb 下载为空 -> 非零退出" "居然成功了"
fi

# mmdb 已存在但是空文件 -> 不能当成「已装好」跳过（那会一路报成功，服务起不来）
SB="$WORK/sb-mmdb-emptyfile"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/tsubamegaeshi-rs"
: >"$SB/etc/tsubamegaeshi-rs/Country-only-cn-private.mmdb"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF '不是非空普通文件' &&
    pass "mmdb 已存在但为空 -> 非零退出" ||
    fail "mmdb 已存在但为空 -> 非零退出" "退出码对但没说是空文件"
else
  fail "mmdb 已存在但为空 -> 非零退出" "居然成功了"
fi

# mmdb sha 不匹配 -> 非零退出
SB="$WORK/sb-mmdb-sha"
new_bare_sandbox "$SB"
PAY="$WORK/payload-bad"
mkdir -p "$PAY"
printf 'not-the-real-migration\n' >"$PAY/Country-only-cn-private.mmdb"
printf '%s  Country-only-cn-private.mmdb\n' \
  "$(printf 'the-real-one\n' | sha256sum | awk '{print $1}')" >"$PAY/Country-only-cn-private.mmdb.sha256sum"
if FAKE_PAYLOAD_DIR="$PAY" run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -q 'sha256 不匹配' &&
    pass "mmdb sha 不匹配 -> 非零退出" ||
    fail "mmdb sha 不匹配 -> 非零退出" "退出码对但没有 sha256 提示"
else
  fail "mmdb sha 不匹配 -> 非零退出" "居然成功了"
fi

# mmdb 目标不可写（这里是存在但不是普通文件）-> 非零退出，不能报成功
SB="$WORK/sb-mmdb-dir"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/tsubamegaeshi-rs/Country-only-cn-private.mmdb"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "mmdb 目标不是普通文件 -> 非零退出"
else
  fail "mmdb 目标不是普通文件 -> 非零退出" "居然成功了"
fi

# mmdb 父路径是个普通文件 -> mkdir/install 都失败。这条走的是**写入检查**那条路，
# 不是上面那条「已存在」的守卫：守卫不查这个，写入失败被忽略就会报成功。
SB="$WORK/sb-mmdb-nodir"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc"
: >"$SB/etc/tsubamegaeshi-rs"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF '写入失败' &&
    pass "mmdb 写入失败 -> 非零退出" ||
    fail "mmdb 写入失败 -> 非零退出" "退出码对但没提写入失败"
else
  fail "mmdb 写入失败 -> 非零退出" "居然成功了"
fi

# mmdb sha 正确 -> 成功（这条同时也验证 sha 校验不是永远失败）
SB="$WORK/sb-mmdb-ok"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  pass "mmdb sha 匹配 -> 安装成功"
  # 这个沙箱里没有预置 updater，装上了才算真测到安装代码
  check "裸沙箱里 updater 被装上" test -x "$SB/usr/libexec/update_tsubamegaeshi_files.sh"
  [ "$(stat -c %a "$SB/usr/libexec/update_tsubamegaeshi_files.sh" 2>/dev/null)" = 755 ] &&
    pass "updater 权限 755" ||
    fail "updater 权限 755" "实际 $(stat -c %a "$SB/usr/libexec/update_tsubamegaeshi_files.sh" 2>/dev/null)"
else
  fail "mmdb sha 匹配 -> 安装成功" "非零退出（rc=$RC）"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

# updater 写不进去时不能同时报成功和失败（下载、非空、安装必须同一个条件）
SB="$WORK/sb-updater-fail"
new_sandbox "$SB"
# 只让 updater 的父目录不可用（/usr 换成文件会先打断二进制安装）
rm -rf "$SB/usr/libexec"
: >"$SB/usr/libexec"
if run_install 零 --root "$SB" --binary "$STUB"; then
  if printf '%s\n' "$OUT" | grep -qF "[+] $SB/usr/libexec/$UPDATER_NAME"; then
    fail "updater 写入失败 -> 不报成功" "仍然打印了 [+]"
  elif printf '%s\n' "$OUT" | grep -qF '列表更新脚本没装成'; then
    pass "updater 写入失败 -> 告警且不报成功"
  else
    fail "updater 写入失败 -> 告警且不报成功" "既没成功也没告警"
  fi
else
  fail "updater 写入失败 -> 告警且不报成功" "非零退出（rc=$RC）"
fi

# 保留配置时的 mmdb 判定：依据是 -T 打印的 mmdb_path 指向的文件在不在，
# 不是「配置文件存在」——绝大多数重装都保留配置，但仍然用默认库
SB="$WORK/sb-keep-default"
new_sandbox "$SB"
run_install 零 --root "$SB" --binary "$STUB" || fail "保留默认配置" "前置安装失败"
# 默认库被误删；再用全失败的假 curl 重装
rm -f "$SB/etc/tsubamegaeshi-rs/$MMDB_NAME"
printf '\n# old-binary\n' >>"$SB/usr/local/bin/tsubamegaeshi-rs"
before_bin=$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")
if FAKE_PAYLOAD_DIR="$FAKE_BIN" FAKE_FAIL_SUBSTR=kkkgo run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "保留默认配置 + 默认库缺失 -> 非零退出"
else
  fail "保留默认配置 + 默认库缺失 -> 非零退出" "居然成功了（库里没数据，服务起不来）"
fi
[ "$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")" = "$before_bin" ] &&
  pass "默认库缺失时不换旧程序" ||
  fail "默认库缺失时不换旧程序" "旧程序被替换了"

# 同样保留默认配置，但默认库存在却是空文件
SB="$WORK/sb-keep-empty"
new_sandbox "$SB"
run_install 零 --root "$SB" --binary "$STUB" || fail "保留配置空库" "前置安装失败"
: >"$SB/etc/tsubamegaeshi-rs/$MMDB_NAME"
if FAKE_PAYLOAD_DIR="$FAKE_BIN" FAKE_FAIL_SUBSTR=kkkgo run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "保留默认配置 + 默认库为空 -> 非零退出"
else
  fail "保留默认配置 + 默认库为空 -> 非零退出" "居然成功了"
fi

# 自备库配置的 fixture（几个用例只差数据库文件在不在）
CUSTOM_CFG="$WORK/custom-mmdb.toml"
cat >"$CUSTOM_CFG" <<CFGEOF
listen = "127.0.0.1:5353"
domestic_upstream = "223.5.5.5"
foreign_upstream = "8.8.8.8"
mmdb_path = "/var/lib/geoip/GeoLite2-Country.mmdb"
cache_size = 300
enable_ipv6_aaaa = false
CFGEOF

# 配置指向自备库且该库确实可用：默认库下不来也不该拦（这是保留配置的正当场景）
SB="$WORK/sb-custom-mmdb"
new_sandbox "$SB"
mkdir -p "$SB/var/lib/geoip"
echo "fake-mmdb" >"$SB/var/lib/geoip/GeoLite2-Country.mmdb"
# 默认库是真的没有：new_sandbox 预置过，这里删掉，否则会被「已存在」跳过
rm -f "$SB/etc/tsubamegaeshi-rs/$MMDB_NAME"
cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
if FAKE_PAYLOAD_DIR="$FAKE_BIN" FAKE_FAIL_SUBSTR=kkkgo run_install 零 --root "$SB" --binary "$STUB"; then
  pass "保留自备库配置 + 默认库缺失 -> 成功"
else
  fail "保留自备库配置 + 默认库缺失 -> 成功" "被默认库拦住了"
fi

# 配置指向自备库但那个库也不在：不能当成「有库可用」
SB="$WORK/sb-custom-mmdb-missing"
new_sandbox "$SB"
rm -f "$SB/etc/tsubamegaeshi-rs/$MMDB_NAME"
cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
if FAKE_PAYLOAD_DIR="$FAKE_BIN" FAKE_FAIL_SUBSTR=kkkgo run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "自备库不在（默认库也没下成）-> 非零退出"
else
  fail "自备库不在（默认库也没下成）-> 非零退出" "居然成功了"
fi

# 关键回归：默认库好好地在，但配置指向的自备库被删了。
# 上一版的检查挂在「默认库失败」分支里，这种情形会被整个跳过
SB="$WORK/sb-custom-mmdb-gone"
new_sandbox "$SB"
# 先正常装一遍拿到真正的旧二进制：直接往 usr/local/bin 里写的话目录还不存在，
# 写入和 cksum 都会失败，最后比的是两个空字符串，测不出任何东西
run_install 零 --root "$SB" --binary "$STUB" || fail "自备库不在但默认库正常" "前置安装失败"
cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
printf '\n# old-binary\n' >>"$SB/usr/local/bin/$APP" ||
  fail "自备库不在但默认库正常" "造不出旧二进制"
before_bin=$(cksum <"$SB/usr/local/bin/$APP") || fail "自备库不在但默认库正常" "读不到旧二进制"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF 'MMDB 不存在或为空' &&
    pass "自备库不在但默认库正常 -> 非零退出" ||
    fail "自备库不在但默认库正常 -> 非零退出" "退出码对但没指出缺库"
else
  fail "自备库不在但默认库正常 -> 非零退出" "居然成功了（默认库救不了自备库配置）"
fi
[ -n "$before_bin" ] && [ "$(cksum <"$SB/usr/local/bin/$APP")" = "$before_bin" ] &&
  pass "自备库缺失时不换旧程序" ||
  fail "自备库缺失时不换旧程序" "旧程序被替换了"

# 自备库存在但是空文件，同样不能算可用
SB="$WORK/sb-custom-mmdb-empty"
new_sandbox "$SB"
mkdir -p "$SB/var/lib/geoip"
: >"$SB/var/lib/geoip/GeoLite2-Country.mmdb"
cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "自备库为空（默认库正常）-> 非零退出"
else
  fail "自备库为空（默认库正常）-> 非零退出" "居然成功了"
fi

# stderr 里的日志不能被当成配置解析：桩往 stderr 吐一行指向不存在路径的 mmdb_path。
# 安装器若还是 2>&1 合并输出，就会取到假的，然后报「缺库」中止
SB="$WORK/sb-mmdb-decoy"
new_sandbox "$SB"
mkdir -p "$SB/var/lib/geoip"
echo "fake-mmdb" >"$SB/var/lib/geoip/GeoLite2-Country.mmdb"
rm -f "$SB/etc/tsubamegaeshi-rs/$MMDB_NAME"
cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
if STUB_DECOY_MMDB=/nonexistent/decoy.mmdb \
  FAKE_PAYLOAD_DIR="$FAKE_BIN" FAKE_FAIL_SUBSTR=kkkgo \
  run_install 零 --root "$SB" --binary "$STUB"; then
  pass "stderr 里的 mmdb_path 不被当成配置"
else
  fail "stderr 里的 mmdb_path 不被当成配置" "取到了 stderr 那行"
fi

# 相对 mmdb_path：拼 --root 前缀只会得到一个错路径，而程序自己是按服务工作目录
# 解析它的，对 systemd 单元本来就没意义。必须直接拒掉，不能拿拼错的路径去判缺库
SB="$WORK/sb-mmdb-relative"
new_sandbox "$SB"
printf 'listen = "127.0.0.1:5336"\ndomestic_upstream = "223.5.5.5"\nforeign_upstream = "8.8.8.8"\nmmdb_path = "GeoLite2-Country.mmdb"\ncache_size = 300\nenable_ipv6_aaaa = false\n' \
  >"$SB/etc/tsubamegaeshi-rs/config.toml"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF 'mmdb_path 必须是绝对路径' &&
    pass "相对 mmdb_path -> 非零退出" ||
    fail "相对 mmdb_path -> 非零退出" "退出码对但没说明原因"
else
  fail "相对 mmdb_path -> 非零退出" "居然成功了"
fi

# 可选列表下载失败 -> 成功退出，但要明确告警
SB="$WORK/sb-gfw-fail"
new_bare_sandbox "$SB"
if FAKE_PAYLOAD_DIR="$PAY_OK" FAKE_FAIL_SUBSTR=gfwlist run_install 零 --root "$SB" --binary "$STUB"; then
  # 结尾的「刷新 gfwlist / adblock / mmdb」提示里也含 gfwlist，所以要匹配失败行
  printf '%s\n' "$OUT" | grep -qF 'gfwlist.txt 下载失败或为空' &&
    pass "可选列表失败 -> 仍成功但告警" ||
    fail "可选列表失败 -> 仍成功但告警" "退出码对但没有下载失败告警"
else
  fail "可选列表失败 -> 仍成功但告警" "非零退出（rc=$RC）"
fi

# 可选列表写入失败 -> 也要告警，不能因为 install 失败就假报成功
SB="$WORK/sb-gfw-ro"
new_bare_sandbox "$SB"
mkdir -p "$SB/etc/tsubamegaeshi-rs/gfwlist.txt"
if FAKE_PAYLOAD_DIR="$PAY_OK" run_install 零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF '不是非空普通文件' &&
    pass "可选列表目标不可写 -> 仍成功但告警" ||
    fail "可选列表目标不可写 -> 仍成功但告警" "没提到写入/类型问题"
else
  fail "可选列表目标不可写 -> 仍成功但告警" "非零退出（rc=$RC）"
fi

# ---------------------------------------------------------------- 7/8. 校验失败

# 先装好一份，再让桩 -T 失败，确认生产文件一个都没动
SB="$WORK/sb-checkfail"
new_sandbox "$SB"
run_install 零 --root "$SB" --binary "$STUB" || fail "校验失败用例" "前置安装失败"
CFG="$SB/etc/tsubamegaeshi-rs/config.toml"
UNITF="$SB/etc/systemd/system/tsubamegaeshi-rs@.service"
printf '\n# admin-marker\n' >>"$CFG"
# 给旧二进制和旧单元各留一个标记：不给的话新旧内容完全相同，
# 「校验失败没替换」这条断言在实现被改成「先替换再校验」时照样会绿
printf '\n# old-binary\n' >>"$SB/usr/local/bin/tsubamegaeshi-rs"
printf '\n# old-unit\n' >>"$UNITF"
before_cfg=$(cksum <"$CFG")
before_bin=$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")
before_unit=$(cksum <"$UNITF")

if STUB_RC=1 run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "-T 失败 -> 非零退出"
else
  fail "-T 失败 -> 非零退出" "居然成功了"
fi
[ "$(cksum <"$CFG")" = "$before_cfg" ] &&
  pass "-T 失败不改旧配置" ||
  fail "-T 失败不改旧配置" "配置被改动了"
[ "$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")" = "$before_bin" ] &&
  pass "-T 失败不换旧二进制" ||
  fail "-T 失败不换旧二进制" "二进制被替换了"
[ "$(cksum <"$UNITF")" = "$before_unit" ] &&
  pass "-T 失败不动单元" ||
  fail "-T 失败不动单元" "单元被改写了"

# --force 且校验失败：原配置必须原封不动
if STUB_RC=1 run_install 非零 --root "$SB" --binary "$STUB" --force; then
  [ "$(cksum <"$CFG")" = "$before_cfg" ] &&
    pass "--force 校验失败时原配置保持不变" ||
    fail "--force 校验失败时原配置保持不变" "原配置被截断/覆盖了"
else
  fail "--force 校验失败时原配置保持不变" "居然成功了"
fi

# 跨架构 staging：候选二进制在本机不能执行（126），--root 下放行并说明跳过校验
# （用独立的 SB126：SB / CFG 是下面几组用例共用的，别在这里改掉）
SB126="$WORK/sb-126"
new_sandbox "$SB126"
if STUB_RC=126 run_install 零 --root "$SB126" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF '候选程序无法执行，跳过配置校验' &&
    pass "--root 下 126 放行并说明跳过校验" ||
    fail "--root 下 126 放行并说明跳过校验" "通过了但没给提示"
else
  fail "--root 下 126 放行并说明跳过校验" "非零退出（rc=$RC）"
fi

# -T 返回 0 却没回显 mmdb_path（旧版 / 自编二进制），不能假定「用的是默认库」
SB="$WORK/sb-no-mmdb-path"
new_sandbox "$SB"
printf 'listen = "127.0.0.1:5353"\n' >"$SB/etc/tsubamegaeshi-rs/config.toml"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  printf '%s\n' "$OUT" | grep -qF '无法从 -T 输出取得 mmdb_path' &&
    pass "-T 没回显 mmdb_path -> 非零退出" ||
    fail "-T 没回显 mmdb_path -> 非零退出" "退出码对但没说明原因"
else
  fail "-T 没回显 mmdb_path -> 非零退出" "居然成功了"
fi

# -T 不通过时不该已经下载过数据文件（校验排在数据安装之前）
SB="$WORK/sb-nodata"
new_bare_sandbox "$SB"
# 载荷必须真能装成：否则 sha 校验会先失败，「顺序错了」也照样不落目录
if FAKE_PAYLOAD_DIR="$PAY_OK" STUB_RC=1 run_install 非零 --root "$SB" --binary "$STUB"; then
  if [ -e "$SB/etc/tsubamegaeshi-rs" ]; then
    fail "-T 失败不落数据文件" "配置目录已被创建：$(ls "$SB/etc/tsubamegaeshi-rs" 2>/dev/null)"
  else
    pass "-T 失败不落数据文件"
  fi
else
  fail "-T 失败不落数据文件" "居然成功了"
fi

# 真实程序 `-T` 的输出契约：安装器靠它读 mmdb_path，桩只能模仿，
# 所以这里用编译好的真二进制核一次（没编译过就跳过，不算失败）
REAL_BIN=""
for cand in "$ROOT/target/release/$APP" "$ROOT/target/debug/$APP"; do
  if [ -x "$cand" ]; then
    REAL_BIN=$cand
    break
  fi
done
if [ -n "$REAL_BIN" ]; then
  SB="$WORK/sb-contract"
  new_bare_sandbox "$SB"
  mkdir -p "$SB/etc/tsubamegaeshi-rs"
  cp "$CUSTOM_CFG" "$SB/etc/tsubamegaeshi-rs/config.toml"
  real_rc=0
  real_out=$("$REAL_BIN" -T -c "$SB/etc/tsubamegaeshi-rs/config.toml" 2>/dev/null) || real_rc=$?
  got=$(printf '%s\n' "$real_out" | awk -F'"' '/^mmdb_path = "/{print $2; exit}')
  if [ "$real_rc" -ne 0 ]; then
    fail "真实二进制的 -T 输出能被安装器解析出 mmdb_path" "-T 退出码 $real_rc"
  elif [ "$got" = "/var/lib/geoip/GeoLite2-Country.mmdb" ]; then
    pass "真实二进制的 -T 输出能被安装器解析出 mmdb_path"
  else
    fail "真实二进制的 -T 输出能被安装器解析出 mmdb_path" "取到「$got」"
  fi
else
  echo "skip 真实二进制未编译，跳过 -T 输出契约检查（cargo build 后会跑）"
fi

# ---------------------------------------------------------------- 候选文件边界

# 空候选二进制：某些 sh 会把无法识别的可执行文件退回当脚本跑，空脚本退出 0，
# 于是「-T 通过」而生产二进制被空文件换掉
SB="$WORK/sb-emptybin"
new_sandbox "$SB"
run_install 零 --root "$SB" --binary "$STUB" || fail "空二进制用例" "前置安装失败"
printf '\n# old-binary\n' >>"$SB/usr/local/bin/tsubamegaeshi-rs"
before_bin=$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")
: >"$WORK/empty-bin"
if run_install 非零 --root "$SB" --binary "$WORK/empty-bin"; then
  printf '%s\n' "$OUT" | grep -qF '候选二进制是空文件' &&
    pass "空候选二进制 -> 非零退出" ||
    fail "空候选二进制 -> 非零退出" "退出码对但没提空文件"
else
  fail "空候选二进制 -> 非零退出" "居然成功了"
fi
[ "$(cksum <"$SB/usr/local/bin/tsubamegaeshi-rs")" = "$before_bin" ] &&
  pass "空二进制不覆盖旧程序" ||
  fail "空二进制不覆盖旧程序" "旧程序被换掉了"

# 目标路径已是目录：mv -f 会把文件挪进目录里并返回 0，于是「装了」其实没装
SB="$WORK/sb-cfgdir"
new_sandbox "$SB"
mkdir -p "$SB/etc/tsubamegaeshi-rs/config.toml"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "配置目标是目录 -> 非零退出"
else
  fail "配置目标是目录 -> 非零退出" "居然成功了"
fi
if [ -d "$SB/etc/tsubamegaeshi-rs/config.toml" ] &&
  [ -z "$(ls -A "$SB/etc/tsubamegaeshi-rs/config.toml")" ]; then
  pass "配置目标是目录时保持原状（仍存在且没被塞东西）"
else
  fail "配置目标是目录时保持原状" "目录不见了或被塞了东西"
fi

SB="$WORK/sb-bindir"
new_sandbox "$SB"
mkdir -p "$SB/usr/local/bin/tsubamegaeshi-rs"
if run_install 非零 --root "$SB" --binary "$STUB"; then
  pass "二进制目标是目录 -> 非零退出"
else
  fail "二进制目标是目录 -> 非零退出" "居然成功了"
fi

# ---------------------------------------------------------------- 9. 重装保留

# 这一组接着用上面那份已装好的沙箱；路径在这里重新取一次，
# 免得中间再加用例时被别的 $SB 覆盖掉
SB="$WORK/sb-checkfail"
CFG="$SB/etc/tsubamegaeshi-rs/config.toml"
UNITF="$SB/etc/systemd/system/tsubamegaeshi-rs@.service"

run_install 零 --root "$SB" --binary "$STUB" || fail "重装保留" "重装非零退出"
printf '%s\n' "$OUT" | grep -q '保留原样' &&
  pass "重装时提示配置被保留" ||
  fail "重装时提示配置被保留" "输出里没有「保留原样」"
grep -q 'admin-marker' "$CFG" &&
  pass "重装不动管理员改过的配置" ||
  fail "重装不动管理员改过的配置" "admin-marker 丢了"
printf '%s\n' "$OUT" | grep -q '以 .*config.toml 里的 listen 为准' &&
  pass "保留配置时不当成事实播报监听地址" ||
  fail "保留配置时不当成事实播报监听地址" "仍然播报了本次参数"

# ---------------------------------------------------------------- 10. --force

if run_install 零 --root "$SB" --binary "$STUB" --force; then
  if grep -q 'admin-marker' "$CFG"; then
    fail "--force 覆盖配置" "admin-marker 还在，配置没被重写"
  elif grep -q '^listen = ' "$CFG"; then
    pass "--force 覆盖配置"
  else
    fail "--force 覆盖配置" "配置内容不完整"
  fi
else
  fail "--force 覆盖配置" "安装失败（rc=$RC）"
fi

# ---------------------------------------------------------------- 11. 自定义实例

SB2="$WORK/sb2"
new_sandbox "$SB2"
if run_install 零 --root "$SB2" --binary "$STUB" --instance work --listen '[::]:5354'; then
  check "自定义实例生成 work.toml" test -f "$SB2/etc/tsubamegaeshi-rs/work.toml"
  grep -q '^listen = "\[::\]:5354"$' "$SB2/etc/tsubamegaeshi-rs/work.toml" 2>/dev/null &&
    pass "自定义实例沿用 --listen" ||
    fail "自定义实例沿用 --listen" "work.toml 里没有 [::]:5354"
  if run_install 非零 --root "$SB2" --binary "$STUB" --instance '../evil'; then
    pass "拒绝非法实例名"
  else
    fail "拒绝非法实例名" "../evil 被接受了"
  fi
  # 首字符限定：这几种会生成 tsubamegaeshi-rs@.service / @-x.service 这类看着像
  # 隐藏文件或选项的实例名
  for bad in '-x' '.hidden' '_x'; do
    if run_install 非零 --root "$SB2" --binary "$STUB" --instance "$bad"; then
      pass "拒绝以 . - _ 开头的实例名（$bad）"
    else
      fail "拒绝以 . - _ 开头的实例名（$bad）" "被接受了"
    fi
  done
else
  fail "自定义实例生成 work.toml" "脚本非零退出"
  printf '%s\n' "$OUT" | sed 's/^/       /'
fi

echo
echo "通过 $PASS，失败 $FAIL"
[ "$FAIL" -eq 0 ]
