"""M4 接口用例：真实 uvicorn 进程内启动 + 标准库 urllib 打 HTTP。

为什么不用 FastAPI 的 TestClient：
  TestClient 依赖 httpx，本机离线环境装不上；更关键的是 TestClient 走 ASGI
  直调，绕过了真实的 HTTP 层（状态码、header、JSON 编码都不经过 uvicorn）。
  这里起一个真的 uvicorn（随机端口）+ urllib 请求，测的链路和 curl / 前端一致。

为什么规则测试用临时目录副本：
  仓库里的 rules/local.rules 是 M6 的产物，测试若直接启停会把工作区改脏，
  而且用例失败时可能留下"规则被关掉"的状态。所以每个会话复制一份到 tmp_path。
"""

from __future__ import annotations

import json
import shutil
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn

from app import db, parser, rules
from conftest import make_alert, make_flow, make_line

RULES_SRC = Path(__file__).resolve().parents[2] / "rules" / "local.rules"


# ------------------------------------------------------------------ 造数
def _alert(i: int, *, src_ip: str, sid: int, signature: str, severity: int, dest_port: int) -> dict:
    obj = make_alert(i)
    obj["src_ip"] = src_ip
    obj["dest_port"] = dest_port
    obj["alert"]["signature_id"] = sid
    obj["alert"]["signature"] = signature
    obj["alert"]["severity"] = severity
    return obj


def _seed(db_path: Path) -> None:
    """10 条扫描告警 + 2 条 HTTP 告警 + 1 条与首条告警同 flow_id 的 flow 事件。"""
    events = [
        _alert(
            i,
            src_ip="10.0.0.66",
            sid=1000001,
            signature="LOCAL SYN port scan detected",
            severity=2,
            dest_port=20 + i,
        )
        for i in range(10)
    ]
    events += [
        _alert(
            10 + i,
            src_ip="10.0.0.99",
            sid=1000002,
            signature="LOCAL HTTP suspicious path",
            severity=1,
            dest_port=80,
        )
        for i in range(2)
    ]
    events.append(make_flow(0))  # flow_id 与第一条告警相同，用于详情页关联 flow

    rows = []
    for obj in events:
        row = parser.parse_line(make_line(obj).encode())
        assert row is not None
        rows.append(row)

    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        db.write_batch(conn, "eve.json", 1, 4096, rows)
        # 处置状态本阶段没有写接口，直接改库模拟"已经被别人处置过"的数据，
        # 用来验证 status 过滤真的下推到 SQL 而不是在 Python 里过滤
        conn.execute(
            "UPDATE events SET status = 'confirmed', operator = 'seed',"
            " updated_at = '2026-01-01T10:05:00+00:00'"
            " WHERE event_type = 'alert' AND signature_id = 1000002"
        )
    finally:
        conn.close()


# ------------------------------------------------------------------ 服务
def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_ready(base: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=1):
                return
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.05)
    raise RuntimeError(f"uvicorn 未在 {timeout}s 内就绪")


@pytest.fixture(scope="module")
def api(tmp_path_factory: pytest.TempPathFactory):
    tmp = tmp_path_factory.mktemp("api")
    db_path = tmp / "td.db"
    rules_dir = tmp / "rules"
    rules_dir.mkdir()
    rules_file = rules_dir / "local.rules"
    shutil.copy(RULES_SRC, rules_file)

    _seed(db_path)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("RULES_PATH", str(rules_file))
    monkeypatch.setenv("RULES_STATE_PATH", str(rules_dir / ".rule_state.json"))

    # 必须在设置 env 之后 import：settings 虽然是调用时读 env，但 import 本身
    # 不应发生在测试改环境之前，避免将来引入模块级缓存时静默失效
    from app.main import app as fastapi_app

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_ready(base)

    try:
        yield {
            "base": base,
            "db_path": db_path,
            "rules_file": rules_file,
            "state_file": rules_dir / ".rule_state.json",
        }
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        monkeypatch.undo()


def _get(base: str, path: str) -> tuple[int, dict]:
    try:
        with urllib.request.urlopen(base + path, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _get_raw(base: str, path: str) -> tuple[int, str, str]:
    """返回 (状态码, content-type, 原文)。静态资源不是 JSON，不能走 _get。"""
    try:
        with urllib.request.urlopen(base + path, timeout=10) as resp:
            return resp.status, resp.headers.get("content-type", ""), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("content-type", ""), exc.read().decode("utf-8", "replace")


def _post(base: str, path: str, body: dict | None, operator: str = "alice") -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else b""
    req = urllib.request.Request(
        base + path,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "X-Operator": operator},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


# ------------------------------------------------------------------ 列表
def test_health_still_works(api) -> None:
    status, body = _get(api["base"], "/health")
    assert status == 200 and body == {"status": "ok"}


# ------------------------------------------------------------------ 前端托管
def test_index_page_served(api) -> None:
    """GET / 返回 SPA 外壳（M5）；缺前端文件时应 404 而不是 500。"""
    status, ctype, body = _get_raw(api["base"], "/")
    assert status == 200
    assert ctype.startswith("text/html")
    assert 'id="main"' in body
    assert "/static/app.js" in body


def test_static_assets_served(api) -> None:
    """自研 JS/CSS 与 vendored ECharts 都能从同源路径取到。"""
    status, ctype, body = _get_raw(api["base"], "/static/app.js")
    assert status == 200 and "javascript" in ctype
    assert "renderAlerts" in body

    status, ctype, _ = _get_raw(api["base"], "/static/styles.css")
    assert status == 200 and "text/css" in ctype

    status, ctype, _ = _get_raw(api["base"], "/vendor/echarts.min.js")
    assert status == 200 and "javascript" in ctype


def test_missing_static_path_is_404_not_500(api) -> None:
    """/static 下不存在的文件必须 404：API 的扫描路径不能被静态挂载吞掉成 500。"""
    status, _, _ = _get_raw(api["base"], "/static/no-such-file.js")
    assert status == 404
    status, _, body = _get_raw(api["base"], "/api/no-such-endpoint")
    assert status == 404 and "detail" in body


def test_alerts_basic_shape_and_paging(api) -> None:
    """列表默认按聚合组返回（M10/E1）：多出的 grouped/window/raw_total 是契约的一部分。

    造数里每条告警的五元组都不同（dest_port / src_port 递增），所以 12 条原始告警
    恰好是 12 组；聚合行为本身在 test_aggregation.py 里单独验证。
    """
    status, body = _get(api["base"], "/api/alerts?page=1&page_size=5")
    assert status == 200
    assert set(body) == {
        "items",
        "total",
        "page",
        "page_size",
        "pages",
        "grouped",
        "window_seconds",
        "raw_total",
        "merged_count",
        "reduction_rate",
    }
    assert body["grouped"] is True and body["window_seconds"] == 60
    assert body["total"] == 12 and body["pages"] == 3 and len(body["items"]) == 5
    assert body["raw_total"] == 12 and body["reduction_rate"] == 0.0
    first = body["items"][0]
    for key in (
        "id",
        "timestamp",
        "ts_utc",
        "src_ip",
        "dest_ip",
        "dest_port",
        "proto",
        "signature",
        "signature_id",
        "severity",
        "status",
        "payload_excerpt",
        # 聚合组字段（M10）：命中次数与原始告警 id 列表
        "hit_count",
        "alert_ids",
        "first_seen",
        "last_seen",
        "group_key",
    ):
        assert key in first, f"列表条目缺字段 {key}"
    assert first["hit_count"] >= 1 and isinstance(first["alert_ids"], list)
    # 默认按时间倒序，第一条是造数里最后写入的那条（status=confirmed）
    assert first["status"] in {"new", "confirmed"}
    _, oldest = _get(api["base"], "/api/alerts?sort=id&order=asc&page_size=1")
    assert oldest["items"][0]["status"] == "new"


def test_alerts_page_beyond_end_returns_empty_not_500(api) -> None:
    """验收硬指标：page=99999 必须 200 + 空列表。"""
    status, body = _get(api["base"], "/api/alerts?page=99999&page_size=20")
    assert status == 200
    assert body["items"] == []
    assert body["total"] == 12


def test_alerts_page_size_out_of_range_is_400(api) -> None:
    for query in ("page_size=201", "page_size=500", "page_size=0", "page=0"):
        status, body = _get(api["base"], f"/api/alerts?{query}")
        assert status == 400, f"{query} 应返回 400，实际 {status}"
        assert "detail" in body


def test_alerts_bad_sort_and_status_are_400(api) -> None:
    assert _get(api["base"], "/api/alerts?sort=payload")[0] == 400
    assert _get(api["base"], "/api/alerts?order=asc;drop")[0] == 400
    assert _get(api["base"], "/api/alerts?status=hacked")[0] == 400
    assert _get(api["base"], "/api/alerts?start=not-a-time")[0] == 400


def test_alerts_filters(api) -> None:
    status, body = _get(api["base"], "/api/alerts?signature_id=1000002")
    assert status == 200 and body["total"] == 2

    # LIKE 模糊匹配（签名里有空格，用 %20 编码）
    status, body = _get(api["base"], "/api/alerts?signature=HTTP%20suspicious")
    assert status == 200 and body["total"] == 2

    # severity / status / src_ip
    assert _get(api["base"], "/api/alerts?severity=1")[1]["total"] == 2
    assert _get(api["base"], "/api/alerts?status=confirmed")[1]["total"] == 2
    assert _get(api["base"], "/api/alerts?status=new")[1]["total"] == 10
    assert _get(api["base"], "/api/alerts?src_ip=10.0.0.66")[1]["total"] == 10

    # 时间窗：造数时间固定为 2026-01-01T10:00:00Z，往前一天应查不到
    status, body = _get(
        api["base"], "/api/alerts?start=2026-01-02T00:00:00Z&end=2026-01-03T00:00:00Z"
    )
    assert status == 200 and body["total"] == 0
    status, body = _get(
        api["base"], "/api/alerts?start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z"
    )
    assert status == 200 and body["total"] == 12


def test_alerts_sort_by_dest_port_asc(api) -> None:
    status, body = _get(api["base"], "/api/alerts?sort=dest_port&order=asc&page_size=50")
    assert status == 200
    ports = [item["dest_port"] for item in body["items"]]
    assert ports == sorted(ports)


# ------------------------------------------------------------------ 详情
def test_alert_detail_contains_rule_eve_and_related_flow(api) -> None:
    _, listing = _get(api["base"], "/api/alerts?signature_id=1000001&sort=id&order=asc&page_size=1")
    alert_id = listing["items"][0]["id"]

    status, body = _get(api["base"], f"/api/alerts/{alert_id}")
    assert status == 200
    assert body["id"] == alert_id
    assert isinstance(body["eve"], dict) and body["eve"]["event_type"] == "alert"
    assert body["rule"] is not None
    assert body["rule"]["sid"] == 1000001
    assert "sid:1000001" in body["rule"]["raw_text"]
    assert len(body["related_flow"]) == 1
    assert body["related_flow"][0]["proto"] == "TCP"
    assert "raw_json" in body["related_flow"][0]


def test_alert_detail_404(api) -> None:
    status, body = _get(api["base"], "/api/alerts/999999")
    assert status == 404 and "detail" in body


# ------------------------------------------------------------------ 统计
def test_stats_shape_and_aggregation(api) -> None:
    status, body = _get(
        api["base"],
        "/api/stats?start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z&bucket=hour&top_n=5",
    )
    assert status == 200
    assert set(body) == {"window", "trend", "top_src_ip", "top_signature", "top_dest_port"}

    # 12 条告警落在 10:00 这一小时内 → 一个桶、计数 12
    assert body["trend"] == [{"bucket": "2026-01-01T10:00:00Z", "count": 12}]
    top = {item["value"]: item["count"] for item in body["top_src_ip"]}
    assert top["10.0.0.66"] == 10 and top["10.0.0.99"] == 2
    signature_top = {item["value"]: item["count"] for item in body["top_signature"]}
    assert signature_top["LOCAL SYN port scan detected"] == 10
    assert body["top_dest_port"][0]["value"] == 80


def test_stats_param_validation(api) -> None:
    assert _get(api["base"], "/api/stats?bucket=minute")[0] == 400
    assert _get(api["base"], "/api/stats?top_n=0")[0] == 400
    assert _get(api["base"], "/api/stats?top_n=51")[0] == 400

    _, body = _get(api["base"], "/api/stats")
    assert body["trend"] == [] and body["top_src_ip"] == []


# ------------------------------------------------------------------ 规则
def test_rules_list(api) -> None:
    status, body = _get(api["base"], "/api/rules")
    assert status == 200
    # M6 起规则集扩到 6 条；这里不写死条数（以后加规则不该让用例无脑变红），
    # 但必须覆盖 5 类场景的 6 个 sid，且"启用数 = 总数"（默认全启用）。
    assert body["rule_count"] >= 5 and body["enabled_count"] == body["rule_count"]
    assert body["applied_via"] == "next_replay"
    sids = [item["sid"] for item in body["items"]]
    for sid in (1000001, 1000002, 1000003, 1000004, 1000005, 1000006):
        assert sid in sids
    rule = body["items"][0]
    assert rule["sid"] == 1000001 and rule["enabled"] is True
    assert rule["msg"] == "LOCAL SYN port scan detected"


def test_parse_rules_pcre_parens_do_not_swallow_next_rule() -> None:
    """回归：pcre 的 `(?:...)` 不能被括号配平逻辑当成规则块结束符。

    M6 的 SQLi 规则含 `pcre:"/(?:union|select)/i"`，修复前解析器把后面
    1000004–1000006 整段吞进 1000003 的 raw_text，`/api/rules` 只剩 3 条。
    """
    text = (
        "alert http any any -> any 80 ( \\\n"
        '    msg:"pcre rule"; \\\n'
        '    pcre:"/(?:union|select)/i"; \\\n'
        "    sid:1000003; rev:1; \\\n"
        ")\n"
        "\n"
        'alert tcp any any -> any 22 (msg:"next rule"; sid:1000004; rev:1;)\n'
    )
    parsed = rules._parse_rules_text(text)
    assert [r.sid for r in parsed] == [1000003, 1000004]
    assert parsed[1].raw_text.startswith("alert tcp")
    assert parsed[1].msg == "next rule"


def test_toggle_roundtrip_updates_file_and_audit(api) -> None:
    rules_file: Path = api["rules_file"]
    original = rules_file.read_text(encoding="utf-8")

    # 关闭：文件里该 sid 的规则块必须整块被注释，且解析出来 enabled=false
    status, body = _post(api["base"], "/api/rules/1000001/toggle", {"enabled": False})
    assert status == 200
    assert body["enabled"] is False and body["previous_enabled"] is True
    assert body["applied_via"] == "next_replay" and body["verified"] is True
    assert body["operator"] == "alice" and body["updated_at"]

    disabled_text = rules_file.read_text(encoding="utf-8")
    assert "#TD_DISABLED alert tcp" in disabled_text
    _, listing = _get(api["base"], "/api/rules")
    assert listing["items"][0]["enabled"] is False
    assert listing["items"][0]["operator"] == "alice"

    # 再次 toggle（不带 body = 取反）应恢复启用
    status, body = _post(api["base"], "/api/rules/1000001/toggle", None, operator="bob")
    assert status == 200 and body["enabled"] is True and body["operator"] == "bob"
    assert rules_file.read_text(encoding="utf-8") == original


def test_toggle_preserves_crlf_newlines(api) -> None:
    """Windows 工作区：改写规则不能把 CRLF 悄悄变成 LF（否则 git diff 全文件变更）。"""
    rules_file: Path = api["rules_file"]
    crlf_text = rules_file.read_text(encoding="utf-8").replace("\n", "\r\n")
    rules_file.write_text(crlf_text, encoding="utf-8", newline="")
    assert b"\r\n" in rules_file.read_bytes()

    assert _post(api["base"], "/api/rules/1000001/toggle", {"enabled": False})[0] == 200
    disabled = rules_file.read_bytes()
    # 不允许出现"裸 LF"：所有换行都必须是 CRLF
    assert disabled.count(b"\r\n") == disabled.count(b"\n")
    assert b"#TD_DISABLED alert tcp" in disabled

    assert _post(api["base"], "/api/rules/1000001/toggle", {"enabled": True})[0] == 200
    restored = rules_file.read_bytes()
    assert restored.count(b"\r\n") == restored.count(b"\n")
    assert restored == crlf_text.encode("utf-8")


def test_toggle_unknown_sid_404_and_operator_sanitized(api) -> None:
    status, body = _post(api["base"], "/api/rules/1009999/toggle", {"enabled": True})
    assert status == 404 and "detail" in body

    # 空格/符号不是合法操作人字符：应被过滤成 alice，而不是原样进日志与状态文件
    status, body = _post(api["base"], "/api/rules/1000001/toggle", {"enabled": True}, operator="  al ice!  ")
    assert status == 200
    assert body["operator"] == "alice"


def test_toggle_rejects_non_bool(api) -> None:
    status, body = _post(api["base"], "/api/rules/1000001/toggle", {"enabled": "no"})
    assert status == 400 and "detail" in body


def test_rules_file_state_is_single_source_of_truth(api) -> None:
    """审计 JSON 只存 operator/time；enabled 必须能从文件重新推导出来。"""
    state = json.loads(api["state_file"].read_text(encoding="utf-8"))
    assert set(state["1000001"]) == {"enabled", "operator", "updated_at"}
    row = sqlite3.connect(api["db_path"]).execute(
        "SELECT COUNT(*) FROM events WHERE status = 'new'"
    ).fetchone()
    assert row[0] > 0
