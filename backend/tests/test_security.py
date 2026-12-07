"""全项目安全审查的可执行证据（docs/review.md 里逐条引用的就是这些用例）。

覆盖范围与"审查清单"一一对应：
  1) SQL 注入：过滤器/排序/状态参数塞 payload，验证不走 SQL 拼接；
  2) 命令注入 / 路径穿越：路径参数与静态文件路径塞 `../../etc/passwd`、`; rm -rf /`；
  3) 规则文件写入：只允许改固定文件的固定前缀，不产生新文件；
  4) 上传接口：确认不存在（OpenAPI 里没有 multipart），上传文件名无从生效；
  5) XSS：备注字段原样入库、原样返回（前端用文本节点渲染，由 security.test.mjs 静态保证）。

为什么这些用例要打真实 HTTP：状态码本身就是契约的一部分（422 与 500 的区别），
直接调用函数会绕过路径参数校验与静态文件路由的规范化逻辑。
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest

from app import db, parser, rules
from conftest import http_json, make_alert, make_line

RULES_SOURCE = Path(__file__).resolve().parents[2] / "rules" / "local.rules"

TRAVERSAL = "../../etc/passwd"
SHELL_PAYLOAD = "; rm -rf /"
XSS_PAYLOAD = "<img src=x onerror=alert(1)>"


def _seed_alert(db_path: Path) -> int:
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        row = parser.parse_line(make_line(make_alert(0)).encode())
        assert row is not None
        db.write_batch(conn, "eve.json", 1, 0, [row])
        alert_id = conn.execute("SELECT id FROM events LIMIT 1").fetchone()[0]
    finally:
        conn.close()
    return int(alert_id)


# ---------------------------------------------------------------- 1. SQL 注入
@pytest.mark.parametrize(
    "query",
    [
        "src_ip=' OR 1=1 --",
        "signature=%25' OR '1'='1",
        "status=new' OR 'a'='a",
        "signature_id=1 OR 1=1",
        "severity=1 UNION SELECT 1",
        "start=0' UNION SELECT password FROM users --",
    ],
)
def test_sql_injection_payloads_do_not_break_or_leak(api_server, query) -> None:
    _seed_alert(api_server["db_path"])
    # 用 urlencode 保证 `'`/空格能真正发到服务端（否则 urllib 直接拒绝，测不到后端）
    name, value = query.split("=", 1)
    status, body = http_json(
        api_server["base"], f"/api/alerts?{name}={quote(value, safe='')}"
    )
    # 参数化 SQL 下这些字符串只是"匹配不到的值"：200 + 0 条，或参数类型不合法 400/422
    assert status in (200, 400, 422), body
    if status == 200:
        assert body["total"] == 0
        assert body["items"] == []


@pytest.mark.parametrize("sort", ["id; DROP TABLE events--", "1", "id DESC", "(SELECT 1)"])
def test_sort_whitelist_rejects_injection(api_server, sort) -> None:
    status, body = http_json(api_server["base"], f"/api/alerts?sort={quote(sort, safe='')}")
    assert status == 400
    assert "sort" in body["detail"]


@pytest.mark.parametrize("order", ["asc; DROP TABLE events", "ASC, (SELECT 1)"])
def test_order_whitelist_rejects_injection(api_server, order) -> None:
    status, _ = http_json(api_server["base"], f"/api/alerts?order={quote(order, safe='')}")
    assert status == 400


# ---------------------------------------------------------------- 2. 路径穿越 / 命令注入
@pytest.mark.parametrize(
    "bad_id",
    [
        quote(TRAVERSAL, safe=""),
        quote(SHELL_PAYLOAD, safe=""),
        "1/../../etc/passwd",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ],
)
def test_alert_id_rejects_non_integer_paths(api_server, bad_id) -> None:
    """路径参数是 int：非整数要么不匹配路由(404)，要么参数校验失败(422)。

    实测（真实 uvicorn）：`/api/alerts/../../etc/passwd` 被路径规范化后不匹配任何路由 → 404，
    `%2e%2e%2f...` 同样 404。两种结果都意味着"没有任何值被拼进文件路径"。
    """
    status, body = http_json(api_server["base"], f"/api/alerts/{bad_id}")
    assert status in (404, 422)
    assert "detail" in body


@pytest.mark.parametrize(
    "bad_sid", [quote(TRAVERSAL, safe=""), quote(SHELL_PAYLOAD, safe="")]
)
def test_rule_toggle_rejects_non_integer_sid(api_server, bad_sid) -> None:
    """`../` 走不进路由（404），`; rm -rf /` 会进路由但 int 校验失败（422）。"""
    status, body = http_json(
        api_server["base"], f"/api/rules/{bad_sid}/toggle", method="POST", body={"enabled": True}
    )
    assert status in (404, 422)
    assert "detail" in body


@pytest.mark.parametrize(
    "path",
    [
        "/static/../../etc/passwd",
        "/static/%2e%2e/%2e%2e/etc/passwd",
        "/static/..%2f..%2fapp.py",
        "/vendor/../../etc/passwd",
    ],
)
def test_static_mounts_reject_traversal(api_server, path) -> None:
    """静态目录由 Starlette 规范化路径；越界一律 404，不返回仓库外文件。"""
    status, body = http_json(api_server["base"], path)
    assert status == 404
    assert "root:" not in json.dumps(body)


def test_no_file_upload_endpoint_exists(api_server) -> None:
    """确认"上传"这个攻击面根本不存在：OpenAPI 里没有任何 multipart/form-data。

    这不是"检查过了没发现"，而是可断言的事实：没有上传接口，就不存在
    "上传文件名被拼进路径"的通道。将来加 pcap 上传时，这条用例会先红。
    """
    status, spec = http_json(api_server["base"], "/openapi.json")
    assert status == 200
    for path, methods in spec.get("paths", {}).items():
        for method, operation in methods.items():
            body = operation.get("requestBody") or {}
            content = body.get("content") or {}
            assert "multipart/form-data" not in content, f"{method.upper()} {path} 出现 multipart 上传"
    # 同时确认代码里没有任何 UploadFile/File() 依赖（防止路由未注册但代码存在）
    app_dir = Path(__file__).resolve().parents[1] / "app"
    for source in app_dir.glob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert "UploadFile" not in text, f"{source.name} 引用了 UploadFile"


# ---------------------------------------------------------------- 3. 规则文件写入
def test_rule_toggle_only_touches_known_file(api_server, tmp_path, monkeypatch) -> None:
    rules_path = tmp_path / "local.rules"
    rules_path.write_text(RULES_SOURCE.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setenv("RULES_PATH", str(rules_path))
    monkeypatch.setenv("RULES_STATE_PATH", str(tmp_path / ".rule_state.json"))

    before = rules_path.read_text(encoding="utf-8")
    status, body = http_json(
        api_server["base"], "/api/rules/1000001/toggle", method="POST", body={"enabled": False},
        headers={"X-Operator": "sec-review"},
    )
    assert status == 200, body
    after = rules_path.read_text(encoding="utf-8")

    # 只允许在已知规则块上加禁用前缀：不新增文件、不改其它 signature 的内容
    assert sorted(p.name for p in tmp_path.iterdir()) == [".rule_state.json", "local.rules"]
    assert after != before
    # 多行规则会给每个物理行加前缀（实测 1000001 共 21 行），所以是"增加"而不是"增加 1"
    assert after.count("#TD_DISABLED ") > before.count("#TD_DISABLED ")
    target = rules.find_rule(str(rules_path), 1000001)
    assert target is not None and target.enabled is False
    assert "sid:1000003" in after  # 其它规则原样保留

    # 路径穿越的 sid 不可能命中任何规则（路由/类型校验已挡住；这里再确认文件系统无痕）
    status, _ = http_json(
        api_server["base"],
        f"/api/rules/{quote(TRAVERSAL, safe='')}/toggle",
        method="POST",
        body={"enabled": True},
    )
    assert status in (404, 422)
    assert sorted(p.name for p in tmp_path.iterdir()) == [".rule_state.json", "local.rules"]


# ---------------------------------------------------------------- 4. XSS 输入原样存储
def test_note_with_xss_payload_is_stored_and_returned_verbatim(api_server) -> None:
    """服务端不"清洗"HTML，只做控制字符处理：安全边界在前端文本节点渲染。

    这条用例证明"入库/出库没有被转义两遍"（转义两遍会让审计内容失真），
    真正的"不弹窗"由 security.test.mjs（禁止 innerHTML）+ 浏览器实测共同保证。
    """
    alert_id = _seed_alert(api_server["db_path"])
    status, body = http_json(
        api_server["base"],
        f"/api/alerts/{alert_id}/status",
        method="POST",
        body={"status": "confirmed", "note": XSS_PAYLOAD},
        headers={"X-Operator": "sec-review"},
    )
    assert status == 200
    assert body["note"] == XSS_PAYLOAD

    _, detail = http_json(api_server["base"], f"/api/alerts/{alert_id}")
    assert detail["audit"][0]["note"] == XSS_PAYLOAD


def test_note_control_chars_and_length_are_neutralized(api_server) -> None:
    alert_id = _seed_alert(api_server["db_path"])
    payload = "a\r\nb\x00c" + "长" * 300
    status, body = http_json(
        api_server["base"],
        f"/api/alerts/{alert_id}/status",
        method="POST",
        body={"status": "ignored", "note": payload},
        headers={"X-Operator": "sec-review"},
    )
    assert status == 200
    note = body["note"]
    assert "\r" not in note and "\n" not in note and "\x00" not in note
    assert len(note) <= 200


# ---------------------------------------------------------------- 5. 其它
def test_health_and_openapi_have_no_secrets(api_server) -> None:
    _, health = http_json(api_server["base"], "/health")
    assert health == {"status": "ok"}
    _, spec = http_json(api_server["base"], "/openapi.json")
    text = json.dumps(spec).lower()
    for word in ("password", "secret", "token", "api_key"):
        assert word not in text, f"OpenAPI 描述里出现可疑字段 {word}"
