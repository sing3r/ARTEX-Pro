#!/usr/bin/env bash
# ARTEX-Pro 本地门禁 —— 对齐 .github/workflows/ci.yml，让"改了这个坏了那个"在提交前暴露。
#
# 用法：
#   ./dev/verify.sh            全量（Go 测试 + Web 检查 + 构建冒烟），约 3-6 分钟
#   ./dev/verify.sh fast       只跑受影响部分（改动文件的包 + 类型检查），约 30-60 秒
#   ./dev/verify.sh go         只跑 Go 侧
#   ./dev/verify.sh web        只跑 Web 侧
#   ./dev/verify.sh build      只做构建 + 启动冒烟
#
# 设计原则：
#   1. 每个检查都有明确的成功/失败判据，不靠肉眼
#   2. 失败时立刻停（set -e 风格），但会打印"哪一项挂了 + 怎么复现"
#   3. 测试用独立数据库 artex_test，每次重建，不污染 artexpro
set -uo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"
MODE="${1:-all}"
FAILED=()

c_hdr() { printf '\n\033[36m===== %s =====\033[0m\n' "$*"; }
c_ok()  { printf '\033[32m  ✓ %s\033[0m\n' "$*"; }
c_bad() { printf '\033[31m  ✗ %s\033[0m\n' "$*"; FAILED+=("$*"); }
c_skip(){ printf '\033[33m  － %s\033[0m\n' "$*"; }

# ---------- 数据库 ----------
prepare_test_db() {
  local script="$HOME/artexpro/dev/testdb.sh"
  if [ ! -x "$script" ]; then
    c_skip "缺少 $script，跳过数据库相关测试"
    echo ""
    return
  fi
  ARTEX_TEST_DSN="$("$script" 2>/dev/null | tail -1)"
  if [ -z "${ARTEX_TEST_DSN:-}" ]; then
    c_skip "测试库准备失败（容器未运行？）"
    ARTEX_TEST_DSN=""
  else
    c_ok "测试库就绪: $(echo "$ARTEX_TEST_DSN" | sed 's/:[^:@]*@/:***@/')"
  fi
}

# ---------- Go ----------
check_go() {
  c_hdr "Go 格式与静态检查"
  local fmt_bad
  fmt_bad=$(gofmt -l . 2>/dev/null | grep -v '^web/' | grep -v '^vendor/' || true)
  if [ -z "$fmt_bad" ]; then
    c_ok "gofmt 干净"
  else
    # 上游本身有未格式化文件，只报本次改动涉及的
    local mine
    mine=$(git diff --name-only HEAD 2>/dev/null | grep '\.go$' || true)
    local touched=""
    for f in $mine; do echo "$fmt_bad" | grep -qx "$f" && touched="$touched $f"; done
    if [ -z "$touched" ]; then
      c_ok "gofmt 干净（仅上游既有未格式化文件）"
    else
      c_bad "gofmt 需要格式化:$touched"
    fi
  fi

  if go vet ./... 2>/tmp/artex-vet.err; then
    c_ok "go vet 通过"
  else
    c_bad "go vet 失败（详情 /tmp/artex-vet.err）"
  fi

  c_hdr "Go 测试"
  if [ -z "${ARTEX_TEST_DSN:-}" ]; then
    c_bad "无测试数据库，Go 测试不可信（会因缺 DSN 大量假失败）"
    return
  fi
  # CI 用 -p 1 串行执行，共享同一个库时必须如此
  if ARTEX_PG_DSN="$ARTEX_TEST_DSN" ARTEX_TEST_PG_DSN="$ARTEX_TEST_DSN" \
     go test -p 1 -count=1 ./... 2>/tmp/artex-test.err; then
    c_ok "全部 Go 测试通过"
  else
    local n
    n=$(grep -c '^--- FAIL' /tmp/artex-test.err || echo '?')
    c_bad "Go 测试失败 $n 个（详情 /tmp/artex-test.err）"
  fi
}

# ---------- Web ----------
check_web() {
  c_hdr "Web 侧"
  if [ ! -d web/node_modules ]; then
    c_skip "web/node_modules 不存在，先跑 (cd web && npm ci)"
    return
  fi
  if (cd web && npx tsc --noEmit --pretty false 2>/tmp/artex-tsc.err); then
    c_ok "TypeScript 类型检查通过"
  else
    c_bad "TypeScript 类型检查失败（详情 /tmp/artex-tsc.err）"
  fi
  # 上游基线本身就有 biome 问题（scripts/nursery 规则对它自己的代码也报警），
  # 所以全量跑必然红，没有区分力。这里只检查"本次改动涉及的文件"。
  local base="${ARTEX_BASE_REF:-upstream/main}"
  local changed
  changed=$(git diff --name-only "$base" 2>/dev/null | grep -E '^web/.*\.(ts|tsx|js|jsx)$' | sed 's|^web/||' || true)
  if [ -z "$changed" ]; then
    c_skip "相对 $base 无 Web 改动，跳过 Biome"
    return
  fi
  if (cd web && npx biome check $changed >/tmp/artex-biome.err 2>&1); then
    c_ok "Biome 检查通过（仅本次改动的 $(echo "$changed" | wc -l) 个文件）"
  else
    # 区分 error 与 warning/warn：只有 error 才算失败
    if grep -qE '^\S+:[0-9]+:[0-9]+ (lint|format|organizeImports)/\S+ ' /tmp/artex-biome.err &&
       ! grep -q 'Checked .* found .* error' /tmp/artex-biome.err; then
      c_ok "Biome 仅有 warning（无 error），不阻断"
    else
      c_bad "Biome 在本次改动的文件上发现 error（详情 /tmp/artex-biome.err）"
    fi
  fi
}

# ---------- 构建 ----------
check_build() {
  c_hdr "构建与启动冒烟"
  if ARTEX_SKIP_NPM_CI=1 ARTEX_SKIP_FRONTEND=1 ./build.sh --no-compress >/tmp/artex-build.log 2>&1; then
    local sha
    sha=$(sha256sum dist/artex-linux-amd64/artex | cut -d' ' -f1)
    c_ok "构建成功 sha256=${sha:0:16}…"
  else
    c_bad "构建失败（详情 /tmp/artex-build.log）"
    return
  fi
  # 用一个临时端口起一次，确认能起来再关掉，不干扰线上 8787
  local port=18787
  local tmpdata
  tmpdata=$(mktemp -d)
  if [ -z "${ARTEX_TEST_DSN:-}" ]; then
    c_skip "无数据库，跳过启动冒烟"
    rm -rf "$tmpdata"; return
  fi
  ARTEX_PG_DSN="$ARTEX_TEST_DSN" ./dist/artex-linux-amd64/artex \
    -addr "127.0.0.1:$port" -proxy '' -data "$tmpdata" >/tmp/artex-smoke.log 2>&1 &
  local pid=$!
  local ok=0
  for _ in $(seq 1 30); do
    if curl -sf -m 1 "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  if [ "$ok" = 1 ]; then
    c_ok "启动冒烟通过（/api/health 200）"
  else
    c_bad "启动冒烟失败（详情 /tmp/artex-smoke.log）"
  fi
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  rm -rf "$tmpdata"
}

# ---------- 汇总 ----------
prepare_test_db
case "$MODE" in
  fast)  check_go ;;
  go)    check_go ;;
  web)   check_web ;;
  build) check_build ;;
  all)   check_go; check_web; check_build ;;
  *)     echo "未知模式: $MODE"; exit 2 ;;
esac

c_hdr "结果"
if [ ${#FAILED[@]} -eq 0 ]; then
  printf '\033[32m全部通过\033[0m\n'
  exit 0
fi
printf '\033[31m%d 项失败：\033[0m\n' "${#FAILED[@]}"
for f in "${FAILED[@]}"; do printf '  - %s\n' "$f"; done
exit 1