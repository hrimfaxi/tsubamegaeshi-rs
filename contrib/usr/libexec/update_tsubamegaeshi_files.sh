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

# 重启服务让新列表生效。systemd 机器上服务是模板实例
# （tsubamegaeshi-rs@config.service），`service tsubamegaeshi-rs restart` 找不到它：
# Arch 上根本没有 service 命令，Ubuntu 上会去找不存在的 tsubamegaeshi-rs.service。
# 于是列表更新成功、进程却一直用着旧表。OpenWrt 没有 systemctl，仍走 service。
restart_service() {
  if command -v systemctl >/dev/null 2>&1; then
    # 不加 --all：--all 会把已停用（inactive）的实例也列出来，而 restart 会把它们
    # 启动起来，等于撤销管理员有意的停机。failed 实例不加 --all 也是可见的，照样
    # 能救回来（`list-units` 默认排除的只是 dead/inactive）。
    # 查询失败必须冒出来：awk 读到空输入也会成功退出，静默回退会掩盖 systemctl
    # 自己的错误，把「查不到」伪装成「没有实例」。
    if ! _units="$(systemctl list-units --type=service --plain --no-legend \
      'tsubamegaeshi-rs@*.service')"; then
      echo "[x] systemctl list-units failed, cannot tell which instances to restart" >&2
      return 1
    fi
    _units="$(printf '%s\n' "$_units" | awk 'NF {print $1}')"
    if [ -n "$_units" ]; then
      # shellcheck disable=SC2086
      systemctl restart $_units
      _rc=$?
      # 0 才算重启了；否则把状态原样交给调用方，别用一句 echo 把它冲掉
      [ "$_rc" -eq 0 ] && echo "[✓] restarted"
      return "$_rc"
    fi
    # 模板装了但实例全停用：这是有意的停机，别去碰一个大概率不存在的服务名。
    # 这里不能用 `systemctl cat`：它非零既可能是模板不存在，也可能是管理接口断了，
    # 把后者当成「没有模板」就会回退到错误的 service 单元。分两步——先确认查询
    # 本身成功，再按单元名精确匹配。
    if ! _tpl="$(systemctl list-unit-files --type=service --plain --no-legend \
      'tsubamegaeshi-rs@.service')"; then
      echo "[x] systemctl list-unit-files failed, cannot tell if the template exists" >&2
      return 1
    fi
    if printf '%s\n' "$_tpl" | awk '$1 == "tsubamegaeshi-rs@.service" { f = 1 } END { exit !f }'; then
      echo "[=] no running tsubamegaeshi-rs@* instance, skip restart"
      return 0
    fi
  fi
  service tsubamegaeshi-rs restart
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
  # 重启失败必须报出来：不重启等于新列表没生效，静默成功是最坏的失败。
  # 成功时不在这里补一句「restarted」——跳过分枝也返回 0，那句会变成假话。
  restart_service || {
    echo "[x] restart failed, new lists are not loaded" >&2
    exit 1
  }
  exit 0
else
  echo "[✓] no changes"
  exit 0
fi

# vim: set sw=2 ts=2 et:
