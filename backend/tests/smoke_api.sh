#!/usr/bin/env bash
# =============================================================================
# M4 接口冒烟：逐个 curl 每个 GET/POST 接口，断言状态码与字段，而不是"看起来没报错"。
#
# 为什么用 curl + python 断言而不是 pytest：
#   pytest 直调 ASGI，绕过了 HTTP 层；这里打的是真实端口，和前端/M5、
#   以及交付给别人的验收命令完全一致（make smoke）。
#
# 用法：
#   make up && make replay FILE=scan_syn.pcap && make collect && bash backend/tests/smoke_api.sh
#   或：API_URL=http://localhost:8000 bash backend/tests/smoke_api.sh
#
# 前置：库里至少要有 1 条告警（详情接口需要真实 id）。没有数据时脚本会明确失败，
#      不会用"接口可访问"糊弄成"验收通过"。
# =============================================================================
set -euo pipefail

API_URL="${API_URL:-http://localhost:8000}"
PYTHON_BIN="${PYTHON:-python}"
FAILED=0

say() { printf '%s\n' "$*"; }

# curl 一次，拆出「状态码」和「响应体」；-m 10 防止接口挂死拖住整个验收
request() {
  local method="$1" url="$2" data="${3:-}" operator="${4:-}"
  local raw
  if [ "$method" = "POST" ]; then
    raw="$(curl -sS -m 10 -X POST -H 'Content-Type: application/json' \
      ${operator:+-H "X-Operator: $operator"} \
      -d "${data:-{\}}" -w $'\n%{http_code}' "$url")"
  else
    raw="$(curl -sS -m 10 -w $'\n%{http_code}' "$url")"
  fi
  CODE="${raw##*$'\n'}"
  BODY="${raw%$'\n'*}"
}

# 断言 JSON 字段/取值；表达式里的 d 就是解析后的响应体
assert_json() {
  printf '%s' "$BODY" | "$PYTHON_BIN" -c '
import json, sys
d = json.load(sys.stdin)
exec(sys.argv[1])
' "$1" || {
    say "  ✗ 字段断言失败：$1"
    say "  响应体：$(printf '%s' "$BODY" | head -c 500)"
    FAILED=1
  }
}

check() {
  local name="$1" method="$2" url="$3" want="$4" expr="$5" data="${6:-}" operator="${7:-}"
  request "$method" "$url" "$data" "$operator"
  if [ "$CODE" != "$want" ]; then
    say "  ✗ $name：期望 HTTP $want，实际 $CODE"
    say "  响应体：$(printf '%s' "$BODY" | head -c 500)"
    FAILED=1
    return
  fi
  assert_json "$expr"
  say "  ✓ $name → $CODE"
}

say "== M4 接口冒烟 @ $API_URL =="

# ---------------------------------------------------------------- 1. 探活
check "GET /health" GET "$API_URL/health" 200 "assert d['status']=='ok'"

# ---------------------------------------------------------------- 2. 告警列表
check "GET /api/alerts (分页/聚合)" GET "$API_URL/api/alerts?page=1&page_size=5" 200 \
  "assert set(d)=={'items','total','page','page_size','pages','grouped','window_seconds','raw_total','merged_count','reduction_rate'}; assert d['page']==1 and d['page_size']==5; assert d['grouped'] is True and d['window_seconds']>=1; assert d['raw_total']>=d['total']"

check "GET /api/alerts group=false（原始逐条）" GET "$API_URL/api/alerts?group=false&page_size=5" 200 \
  "assert d['grouped'] is False; assert d['total']>=d['page_size'] or d['total']==0; assert 'hit_count' not in (d['items'][0] if d['items'] else {})"

check "GET /api/aggregation（去重率可复算）" GET "$API_URL/api/aggregation" 200 \
  "assert d['raw_alerts']>=d['groups']; assert 0<=d['reduction_rate']<=1; assert d['window_seconds']>=1"

check "GET /api/alerts page=99999（越界必须空列表）" GET "$API_URL/api/alerts?page=99999&page_size=20" 200 \
  "assert d['items']==[], 'page 越界应返回空列表而不是报错'"

check "GET /api/alerts page_size=201（越界必须 400）" GET "$API_URL/api/alerts?page_size=201" 400 \
  "assert 'detail' in d"

check "GET /api/alerts 过滤+排序" GET \
  "$API_URL/api/alerts?severity=2&status=new&sort=ts_epoch&order=desc&page_size=10" 200 \
  "assert d['items'] is not None and d['total']>=0"

# ---------------------------------------------------------------- 3. 告警详情
# 从列表里取一个真实 id：没有数据就明确失败，不跳过
request GET "$API_URL/api/alerts?page=1&page_size=1"
ALERT_ID="$(printf '%s' "$BODY" | "$PYTHON_BIN" -c 'import json,sys;items=json.load(sys.stdin)["items"];print(items[0]["id"] if items else "")')"
if [ -z "$ALERT_ID" ]; then
  say "  ✗ 库里没有告警，无法验证详情接口：先执行 make up / make replay / make collect"
  FAILED=1
else
  check "GET /api/alerts/$ALERT_ID（详情）" GET "$API_URL/api/alerts/$ALERT_ID" 200 \
    "assert d['id']==$ALERT_ID; assert 'eve' in d and 'rule' in d and 'related_flow' in d and 'payload_excerpt' in d; assert 'group' in d and 'audit' in d"

  # ---------------------------------------------------------------- 3.1 处置流转
  # 用"改成它当前的状态"来验证写路径：能走完事务与审计分支，
  # 又不真正改动数据（冒烟脚本要可重复执行，不能留下副作用）。
  CURRENT_STATUS="$(printf '%s' "$BODY" | "$PYTHON_BIN" -c 'import json,sys;print(json.load(sys.stdin)["status"])')"
  check "POST /api/alerts/$ALERT_ID/status（幂等写入）" POST "$API_URL/api/alerts/$ALERT_ID/status" 200 \
    "assert d['status']=='$CURRENT_STATUS'; assert d['changed'] is False; assert d['updated_count']==0; assert d['changed_at'] is None; assert d['operator']=='smoke-bot'; assert 'group' in d" \
    "{\"status\": \"$CURRENT_STATUS\", \"note\": \"smoke\"}" "smoke-bot"

  check "POST /api/alerts/$ALERT_ID/status（非法状态 400）" POST "$API_URL/api/alerts/$ALERT_ID/status" 400 \
    "assert 'detail' in d" '{"status": "hacked"}' "smoke-bot"
fi
check "GET /api/alerts/999999（不存在必须 404）" GET "$API_URL/api/alerts/999999" 404 \
  "assert 'detail' in d"

# ---------------------------------------------------------------- 4. 统计
check "GET /api/stats" GET "$API_URL/api/stats?bucket=hour&top_n=5" 200 \
  "assert set(d)=={'window','trend','top_src_ip','top_signature','top_dest_port'}"
check "GET /api/stats bucket=minute（非法 400）" GET "$API_URL/api/stats?bucket=minute" 400 \
  "assert 'detail' in d"

# ---------------------------------------------------------------- 5. 规则
check "GET /api/rules" GET "$API_URL/api/rules" 200 \
  "assert d['rule_count']>=1; assert d['applied_via']=='next_replay'; assert isinstance(d['items'],list)"

request GET "$API_URL/api/rules"
SID="$(printf '%s' "$BODY" | "$PYTHON_BIN" -c 'import json,sys;i=json.load(sys.stdin)["items"];print(i[0]["sid"] if i else "")')"
ORIGINAL_ENABLED="$(printf '%s' "$BODY" | "$PYTHON_BIN" -c 'import json,sys;i=json.load(sys.stdin)["items"];print("true" if i and i[0]["enabled"] else "false")')"

if [ -z "$SID" ]; then
  say "  ✗ 规则文件里没有规则，无法验证启停"
  FAILED=1
else
  # 关闭 → 再查列表确认真的写进文件 → 恢复原状（脚本要可重复执行，不能留下副作用）
  check "POST /api/rules/$SID/toggle 关闭" POST "$API_URL/api/rules/$SID/toggle" 200 \
    "assert d['sid']==$SID; assert d['enabled'] is False; assert d['applied_via']=='next_replay'; assert d['operator'] and d['updated_at']" \
    '{"enabled": false}' "smoke-bot"

  check "GET /api/rules（关闭后应为 false）" GET "$API_URL/api/rules" 200 \
    "assert [r for r in d['items'] if r['sid']==$SID][0]['enabled'] is False"

  if [ "$ORIGINAL_ENABLED" = "true" ]; then
    check "POST /api/rules/$SID/toggle 恢复" POST "$API_URL/api/rules/$SID/toggle" 200 \
      "assert d['enabled'] is True" '{"enabled": true}' "smoke-bot"
  fi
  say "  提示：规则语法请再用 make rules-check 复核（backend 内没有 suricata 二进制）"
fi

say ""
if [ "$FAILED" -ne 0 ]; then
  say "== 冒烟失败：见上面的 ✗ 明细 =="
  exit 1
fi
say "== 冒烟通过：所有接口 200 且字段齐全 =="
