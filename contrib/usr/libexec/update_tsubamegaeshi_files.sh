#!/bin/sh
set -e

MMDB_PATH="/etc/tsubamegaeshi-rs/Country-only-cn-private.mmdb"
MMDB_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/Country-only-cn-private.mmdb"
MMDB_SHA_URL="https://raw.githubusercontent.com/kkkgo/Country-only-cn-private.mmdb/main/Country-only-cn-private.mmdb.sha256sum"

GFW_PATH="/etc/tsubamegaeshi-rs/gfwlist.txt"
GFW_URL="https://raw.githubusercontent.com/gfwlist/gfwlist/refs/heads/master/gfwlist.txt"

ADBLOCK_PATH="/etc/tsubamegaeshi-rs/adblockdomainlite.txt"
ADBLOCK_URL="https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdomainlite.txt"

LOCK="/var/lock/update_tsubamegaeshi.lock"

UPDATED=0

# -----------------------
# 防并发锁
# -----------------------
# flock 持有 fd 期间才有效；脚本留下的子进程会继承 fd 9，脚本被杀后它们退出才算释放。
# 锁文件本身常驻无害，不要 rm。
# 「已经有实例在跑」不算失败（cron 重叠是正常情况），但 flock 缺失 / 锁文件不可写必须
# 冒出来：它们会让每周更新永远停摆，隐式成功就是最坏的失败。
exec 9>"$LOCK"
# 不用 -w：BusyBox 的 flock 不认这个选项并退出 1，而 1 正是锁冲突的退出码，
# 于是每次 cron 都会静默跳过更新。只认 -n，它两边都支持。
LOCK_RC=0
flock -n 9 || LOCK_RC=$?
case "$LOCK_RC" in
  0) ;;
  # flock 冲突返回 1，其它非零都是环境问题（127 = 找不到 flock）
  1)
    echo "[x] another update running, or a previous run's wget/sha256sum still exiting"
    exit 0
    ;;
  *)
    echo "[x] flock failed (rc=$LOCK_RC), cannot guard concurrent runs" >&2
    exit 1
    ;;
esac

# -----------------------
# trap 自动清理
# -----------------------
MMDB_TMP=""
MMDB_SHA_TMP=""
GFW_TMP=""
ADBLOCK_TMP=""

cleanup() {
  [ -n "$MMDB_TMP" ] && rm -f "$MMDB_TMP"
  [ -n "$MMDB_SHA_TMP" ] && rm -f "$MMDB_SHA_TMP"
  [ -n "$GFW_TMP" ] && rm -f "$GFW_TMP"
  [ -n "$ADBLOCK_TMP" ] && rm -f "$ADBLOCK_TMP"
  # EXIT trap 的返回值会覆盖脚本的退出码（BusyBox 实测）：最后一个 [ -n ] 在变量为空
  # 时返回 1，于是「更新成功 exit 0」被报成失败。用 : 收尾把状态钉死。
  :
}

# 信号只负责报出被终止，清理统一由 EXIT 做：cleanup 只删文件、不退出，
# 把 INT/TERM 也挂在它上面会让脚本收到 TERM 后继续往下跑。
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 下载失败时打印 URL 并立即退出。
fetch() {
  wget -q -O "$2" "$1" || {
    echo "[x] download failed: $1" >&2
    exit 1
  }
}

echo "[*] updating mmdb..."

# =======================
# MMDB 更新逻辑（sha 校验）
# =======================
MMDB_TMP="$(mktemp /tmp/mmdb.XXXXXX)"
MMDB_SHA_TMP="$(mktemp /tmp/mmdb-sha.XXXXXX)"

fetch "$MMDB_SHA_URL" "$MMDB_SHA_TMP"
# 先确认下载成功再解析：这行赋值的退出码取自 $() 里的 awk，与上面的下载无关，
# awk 读到空文件也可能返回 0，不能拿它判断下载是否成功。
REMOTE_SHA="$(awk '{print $1}' "$MMDB_SHA_TMP")"

# 空 sha 说明上游回了个空体：此时和本地 sha 必然不等，会去下载一份没参与校验的 mmdb
if [ -z "$REMOTE_SHA" ]; then
  echo "[x] empty sha256sum from $MMDB_SHA_URL" >&2
  exit 1
fi

if [ -f "$MMDB_PATH" ]; then
  LOCAL_SHA="$(sha256sum "$MMDB_PATH" | awk '{print $1}')"
else
  LOCAL_SHA=""
fi

if [ "$REMOTE_SHA" != "$LOCAL_SHA" ]; then
  echo "[!] mmdb changed"

  fetch "$MMDB_URL" "$MMDB_TMP"
  DOWNLOADED_SHA="$(sha256sum "$MMDB_TMP" | awk '{print $1}')"

  if [ "$DOWNLOADED_SHA" = "$REMOTE_SHA" ]; then
    mv "$MMDB_TMP" "$MMDB_PATH"
    chmod 644 "$MMDB_PATH"
    UPDATED=1
    MMDB_TMP=""
    echo "[+] mmdb updated"
  else
    echo "[x] mmdb sha mismatch"
    exit 1
  fi
else
  echo "[=] mmdb unchanged"
fi

rm -f "$MMDB_SHA_TMP"
MMDB_SHA_TMP=""

echo "[*] updating gfwlist..."

# =======================
# GFW 更新逻辑（diff 判断）
# =======================
GFW_TMP="$(mktemp /tmp/gfw.XXXXXX)"

fetch "$GFW_URL" "$GFW_TMP"

if [ ! -s "$GFW_TMP" ]; then
  echo "[x] empty gfwlist from $GFW_URL" >&2
  exit 1
fi

if [ -f "$GFW_PATH" ]; then
  if cmp -s "$GFW_TMP" "$GFW_PATH"; then
    echo "[=] gfwlist unchanged"
  else
    mv "$GFW_TMP" "$GFW_PATH"
    chmod 644 "$GFW_PATH"
    UPDATED=1
    GFW_TMP=""
    echo "[+] gfwlist updated"
  fi
else
  mv "$GFW_TMP" "$GFW_PATH"
  chmod 644 "$GFW_PATH"
  UPDATED=1
  GFW_TMP=""
  echo "[+] gfwlist created"
fi

echo "[*] updating adblock..."

# =======================
# ADBLOCK 更新逻辑
# =======================
ADBLOCK_TMP="$(mktemp /tmp/adblock.XXXXXX)"

fetch "$ADBLOCK_URL" "$ADBLOCK_TMP"

if [ ! -s "$ADBLOCK_TMP" ]; then
  echo "[x] empty adblock list from $ADBLOCK_URL" >&2
  exit 1
fi

if [ -f "$ADBLOCK_PATH" ]; then
  if cmp -s "$ADBLOCK_TMP" "$ADBLOCK_PATH"; then
    echo "[=] adblock unchanged"
  else
    mv "$ADBLOCK_TMP" "$ADBLOCK_PATH"
    chmod 644 "$ADBLOCK_PATH"
    UPDATED=1
    ADBLOCK_TMP=""
    echo "[+] adblock updated"
  fi
else
  mv "$ADBLOCK_TMP" "$ADBLOCK_PATH"
  chmod 644 "$ADBLOCK_PATH"
  UPDATED=1
  ADBLOCK_TMP=""
  echo "[+] adblock created"
fi

# -----------------------
# 结果
# -----------------------
if [ "$UPDATED" -eq 1 ]; then
  echo "[✓] updated, need restart"
  service tsubamegaeshi-rs restart
  exit 0
else
  echo "[✓] no changes"
  exit 0
fi

# vim: set sw=2 ts=2 et:
