#!/bin/sh
# update_tsubamegaeshi_files.sh 里 restart_service 的分支测试。
#
#   sh scripts/test_update_restart.sh
#
# 没有测试框架：从真实脚本里抽出那个函数，用假的 systemctl / service 驱动它，
# 断言退出码与输出。覆盖的七条分支：
#   1. 运行中 + failed 实例           -> 两个都重启
#   2. 只有一个实例                   -> 只重启它
#   3. 实例全停用（查询成功、为空）   -> 跳过，不碰 service
#   4. 模板不存在                     -> 回退 service（OpenWrt 式）
#   5. 实例查询报错                   -> 非零退出，不回退
#   6. 模板查询报错                   -> 非零退出，不回退
#   7. 重启本身报错                   -> 退出码原样传出，不打印 restarted
#
# 不覆盖的部分：真正下载列表、真正 systemctl 重启、以及外层「已验证更新的
# 退出码」——那些只能靠部署验证。
set -u

die() {
  echo "FAIL: $*" >&2
  exit 1
}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/contrib/usr/libexec/update_tsubamegaeshi_files.sh"

# 临时目录只用来放抽出来的函数体。WORK 为空时路径会退化成 /fn.sh 这类共享位置，
# 所以建不出目录就直接退出。
WORK=$(mktemp -d) || die "mktemp -d 失败（TMPDIR 不可用？）"
[ -n "$WORK" ] && [ -d "$WORK" ] || die "临时目录不可用：「$WORK」"
trap 'rm -rf "$WORK"' EXIT

# 只抽出函数本体：函数体内没有以 } 开头的行，这个范围是准确的
sed -n '/^restart_service()/,/^}/p' "$SRC" >"$WORK/fn.sh" ||
  die "抽取 $SRC 里的 restart_service 失败"
[ -s "$WORK/fn.sh" ] || die "没能从 $SRC 抽出 restart_service"

PASS=0
FAIL=0

# expect <描述> <期望退出码> <必须出现> <不得出现>
expect() {
  desc=$1
  want_rc=$2
  want=$3
  deny=$4

  # 假命令用 shell 函数，不往 PATH 里塞可执行文件：TMPDIR 可能是 noexec 挂载，
  # 那时假命令执行被拒，shell 会继续往后搜 PATH 找到**真的** systemctl，测试就
  # 变成真去重启这台机器上的服务。函数直接遮蔽命令名，没有回退路径。
  # 函数里用 return 而不是 exit：exit 会当场结束子 shell，被测函数剩下的行
  # （包括「不要打印 restarted」那句）永远执行不到，断言就成了空转。
  out=$(
    sh -c '
systemctl() {
  case "$1" in
  list-units)
    [ "${FAKE_UNITS_RC:-0}" -eq 0 ] || {
      echo "Failed to connect to bus: No such file or directory" >&2
      return 1
    }
    [ -n "${FAKE_UNIT1:-}" ] && echo "$FAKE_UNIT1"
    [ -n "${FAKE_UNIT2:-}" ] && echo "$FAKE_UNIT2"
    return 0
    ;;
  list-unit-files)
    [ "${FAKE_TPL_RC:-0}" -eq 0 ] || {
      echo "Failed to connect to bus: No such file or directory" >&2
      return 1
    }
    [ -n "${FAKE_TPL:-}" ] && echo "$FAKE_TPL"
    return 0
    ;;
  restart)
    echo "systemctl $*"
    return "${FAKE_RESTART_RC:-0}"
    ;;
  esac
  return 0
}
service() { echo "service: $*"; return 0; }
. "$1"
restart_service
' _ "$WORK/fn.sh" 2>&1
  )
  rc=$?

  why=""
  [ "$rc" -eq "$want_rc" ] || why="退出码 $rc，期望 $want_rc"
  if [ -z "$why" ]; then
    printf '%s' "$out" | grep -qF -- "$want" || why="输出里没有「$want」"
  fi
  if [ -z "$why" ] && [ -n "$deny" ]; then
    printf '%s' "$out" | grep -qF -- "$deny" && why="不该出现「$deny」"
  fi

  if [ -z "$why" ]; then
    PASS=$((PASS + 1))
    echo "ok   $desc"
  else
    FAIL=$((FAIL + 1))
    echo "FAIL $desc：$why"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

reset() {
  unset FAKE_UNITS_RC FAKE_UNIT1 FAKE_UNIT2 FAKE_TPL_RC FAKE_TPL FAKE_RESTART_RC
}

ACTIVE="tsubamegaeshi-rs@config.service loaded active running Tsubamegaeshi DNS proxy (instance config)"
FAILED="tsubamegaeshi-rs@test.service loaded failed failed Tsubamegaeshi DNS proxy (instance test)"
TEMPLATE="tsubamegaeshi-rs@.service indirect enabled"
NOT_CALLED="service:"

reset
export FAKE_UNIT1="$ACTIVE" FAKE_UNIT2="$FAILED"
expect "运行中 + failed 实例 -> 两个都重启" 0 \
  "restart tsubamegaeshi-rs@config.service tsubamegaeshi-rs@test.service" "$NOT_CALLED"

reset
export FAKE_UNIT1="$ACTIVE"
expect "只有一个实例 -> 只重启它" 0 \
  "restart tsubamegaeshi-rs@config.service" "tsubamegaeshi-rs@test.service"

reset
export FAKE_TPL="$TEMPLATE"
expect "实例全停用、模板已装 -> 跳过，不碰 service" 0 "skip restart" "$NOT_CALLED"

reset
expect "没有模板 -> 回退 service" 0 "service: tsubamegaeshi-rs restart" ""

reset
export FAKE_UNITS_RC=1
expect "实例查询报错 -> 非零退出，不回退" 1 "list-units failed" "$NOT_CALLED"

reset
export FAKE_TPL_RC=1
expect "模板查询报错 -> 非零退出，不回退" 1 "list-unit-files failed" "$NOT_CALLED"

# 真的调用了 restart 但 systemd 报失败：退出码要原样传出去，也不能说 restarted
reset
export FAKE_UNIT1="$ACTIVE" FAKE_RESTART_RC=7
expect "重启失败 -> 返回 7，且不打印 restarted" 7 \
  "restart tsubamegaeshi-rs@config.service" "restarted"

echo
echo "通过 $PASS，失败 $FAIL"
[ "$FAIL" -eq 0 ]
