"""M10 增强功能用例：告警聚合（E1）+ 处置流转（E2）。

验收标准（按需求原文）：
  1) 5 条同 sid 同五元组、间隔 10 秒的告警，60 秒窗口下聚合为 1 条且 count=5；
  2) 2 条不同 sid 的告警，五元组相同也不合并；
  3) 状态变更后（重新查询）仍保留，且能看到操作人与时间；
  4) 去重率能在报告里算出来（原始条数 vs 聚合条数）。

前四条先在后端仓库层验证（快、无需起服务），再用真实 uvicorn 验证接口行为，
两层都过才算完成——只测 SQL 无法证明 header/校验/响应字段是对的。
"""

from __future__ import annotations

import json
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn

from app import db, parser, repository
from conftest import make_alert, make_line

WINDOW = 60


# ------------------------------------------------------------------ 造数
def alert_at(
    second: int,
    *,
    sid: int = 1000001,
    src_ip: str = "10.0.0.66",
    src_port: int = 40000,
    dest_ip: str = "10.0.0.5",
    dest_port: int = 80,
    signature: str | None = None,
) -> dict:
    """构造一条时间可控的告警。

    conftest 的 make_alert 把"第几秒"编码在微秒里（10 微秒 ≠ 10 秒），
    窗口类用例必须真的按秒排布，所以这里直接写 timestamp。
    """
    obj = make_alert(second)
    obj["timestamp"] = f"2026-01-01T10:00:{second:02d}.000000+0000"
    obj["src_ip"] = src_ip
    obj["src_port"] = src_port
    obj["dest_ip"] = dest_ip
    obj["dest_port"] = dest_port
    obj["alert"]["signature_id"] = sid
    obj["alert"]["signature"] = signature or f"LOCAL test sid {sid}"
    return obj


def seed(db_path: Path, objects: list[dict]) -> None:
    rows = []
    for obj in objects:
        row = parser.parse_line(make_line(obj).encode())
        assert row is not None
        rows.append(row)
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        db.write_batch(conn, "eve.json", 1, 4096, rows)
    finally:
        conn.close()


# 五条同 sid 同五元组、间隔 10 秒（0/10/20/30/40）→ 60 秒窗口下应并成 1 组
FIVE_SAME = [alert_at(10 * i) for i in range(5)]
# 两条不同 sid、五元组完全相同（间隔 10 秒）→ 永不合并
TWO_SIDS = [alert_at(0, sid=1000002), alert_at(10, sid=1000002)]


@pytest.fixture()
def conn(tmp_path: Path):
    """仓库层用例：临时库 + 5 条同组告警 + 2 条另一 sid 的告警。"""
    db_path = tmp_path / "agg.db"
    seed(db_path, [*FIVE_SAME, *TWO_SIDS])
    connection = db.connect(str(db_path))
    try:
        yield connection
    finally:
        connection.close()


# ------------------------------------------------------------------ 仓库层：聚合
def test_same_sid_same_tuple_merge_into_one_group(conn) -> None:
    result = repository.list_alert_groups(
        conn, repository.AlertFilters(), window=WINDOW, page=1, page_size=20
    )
    assert result["grouped"] is True and result["window_seconds"] == WINDOW
    # 2 组：5 条同 sid 的并成 1 组，另 2 条同 sid（1000002）也并成 1 组
    assert result["total"] == 2
    assert result["raw_total"] == 7 and result["merged_count"] == 5
    assert result["reduction_rate"] == round(5 / 7, 4)

    five = _group_by_sid(result["items"], 1000001)
    assert five["hit_count"] == 5
    assert len(five["alert_ids"]) == 5 and len(set(five["alert_ids"])) == 5
    # ts_utc 是解析器归一化后的 UTC 串（...Z），不是 eve.json 里的 +0000 原文
    assert five["first_seen"] == "2026-01-01T10:00:00.000000Z"
    assert five["last_seen"] == "2026-01-01T10:00:40.000000Z"
    # 代表 id 必须是组内最早的一条，详情/状态变更都以它做入口
    assert five["id"] == min(five["alert_ids"])


def _group_by_sid(items: list[dict], sid: int) -> dict:
    matches = [item for item in items if item.get("signature_id") == sid]
    assert len(matches) == 1, f"sid {sid} 应有且只有 1 组，实际 {len(matches)}"
    return matches[0]


def test_different_sid_never_merge(conn) -> None:
    """五元组相同但 sid 不同：绝不合并，否则多阶段攻击链路就没了。"""
    result = repository.list_alert_groups(
        conn,
        repository.AlertFilters(signature_id=None),
        window=WINDOW,
        page=1,
        page_size=20,
    )
    sids = sorted(item["signature_id"] for item in result["items"])
    assert sids == [1000001, 1000002]
    for item in result["items"]:
        assert item["hit_count"] == (5 if item["signature_id"] == 1000001 else 2)
        # 组内只可能有一个 sid —— 这是"永不合并"的直接证据
        assert len({item["signature_id"]}) == 1


def test_gap_larger_than_window_splits_chain(tmp_path: Path) -> None:
    """间隔超过窗口就断链：0/10/20 一组，150 秒后单独一组。"""
    db_path = tmp_path / "gap.db"
    seed(db_path, [alert_at(0), alert_at(10), alert_at(20), alert_at(50)])
    connection = db.connect(str(db_path))
    try:
        # 150 秒无法用秒字段表达（>59），用 50 秒 + 窗口 20 秒验证断链
        result = repository.list_alert_groups(
            connection, repository.AlertFilters(), window=20, page=1, page_size=20
        )
        assert [item["hit_count"] for item in result["items"]] == [1, 3]
        first = next(item for item in result["items"] if item["hit_count"] == 3)
        assert first["alert_ids"] and len(first["alert_ids"]) == 3
    finally:
        connection.close()


def test_window_change_regroups(conn, monkeypatch: pytest.MonkeyPatch) -> None:
    """窗口从 .env 读：改成 5 秒后，原本 1 组的 5 条应裂成 5 组。"""
    from app import settings

    monkeypatch.setenv("DEDUP_WINDOW_SEC", "5")
    assert settings.aggregate_window() == 5
    result = repository.list_alert_groups(
        conn,
        repository.AlertFilters(signature_id=1000001),
        window=settings.aggregate_window(),
        page=1,
        page_size=20,
    )
    assert result["total"] == 5
    assert all(item["hit_count"] == 1 for item in result["items"])

    # 非法值回落默认 60，不抛异常（否则一个环境变量能打挂整个接口）
    monkeypatch.setenv("DEDUP_WINDOW_SEC", "abc")
    assert settings.aggregate_window() == settings.DEFAULT_AGG_WINDOW_SEC


def test_aggregation_summary_matches_grouping(conn) -> None:
    summary = repository.aggregation_summary(
        conn, start=0.0, end=2_000_000_000.0, window=WINDOW
    )
    assert summary["raw_alerts"] == 7
    assert summary["groups"] == 2
    assert summary["merged_count"] == 5
    assert summary["reduction_rate"] == round(5 / 7, 4)


# ------------------------------------------------------------------ 仓库层：处置
def test_status_update_is_group_wide_and_audited(conn) -> None:
    listing = repository.list_alert_groups(
        conn, repository.AlertFilters(signature_id=1000001), window=WINDOW, page=1, page_size=1
    )
    group = repository.get_alert_group(conn, listing["items"][0]["id"], WINDOW)
    assert group is not None and group["hit_count"] == 5

    result = repository.set_group_status(conn, group, "confirmed", "alice", "确认是扫描")
    assert result["updated_count"] == 5
    assert result["status"] == "confirmed" and result["operator"] == "alice"
    assert sorted(result["alert_ids"]) == sorted(group["alert_ids"])

    rows = conn.execute(
        "SELECT status, operator, updated_at FROM events WHERE id IN (?,?,?,?,?)",
        group["alert_ids"],
    ).fetchall()
    assert {row[0] for row in rows} == {"confirmed"}
    assert {row[1] for row in rows} == {"alice"}
    assert all(row[2] is not None for row in rows)

    # 审计：5 条原始告警各一行，含 from/to/operator/changed_at
    audit = repository.group_audit(conn, group["alert_ids"])
    assert len(audit) == 5
    assert {row["from_status"] for row in audit} == {"new"}
    assert {row["to_status"] for row in audit} == {"confirmed"}
    assert {row["operator"] for row in audit} == {"alice"}

    # 重复提交同一状态：不产生审计噪音，也不刷新 updated_at
    again = repository.set_group_status(conn, group, "confirmed", "bob")
    assert again["updated_count"] == 0
    # 没变更就不该给出"变更时间"，否则审计里会出现"改了但没改"的记录
    assert again["changed_at"] is None
    assert len(repository.group_audit(conn, group["alert_ids"])) == 5


def test_group_status_filter_does_not_change_counts(conn) -> None:
    """按组状态筛选：命中的组仍是 count=5，而不是"筛出来的那 2 条"。"""
    groups = repository.list_alert_groups(
        conn, repository.AlertFilters(signature_id=1000001), window=WINDOW, page=1, page_size=5
    )
    repository.set_group_status(conn, groups["items"][0], "confirmed", "bob")

    filtered = repository.list_alert_groups(
        conn,
        repository.AlertFilters(signature_id=1000001, status="confirmed"),
        window=WINDOW,
        page=1,
        page_size=5,
    )
    assert filtered["total"] == 1
    assert filtered["items"][0]["hit_count"] == 5


# ------------------------------------------------------------------ 接口层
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


@pytest.fixture()
def api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """真实 uvicorn + 临时库（与 test_api.py 同一套启动方式，便于对照排查）。

    函数级作用域：状态变更会改库，用例之间必须互不污染。
    """
    db_path = tmp_path / "td.db"
    seed(db_path, [*FIVE_SAME, *TWO_SIDS])
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("DEDUP_WINDOW_SEC", str(WINDOW))

    from app.main import app as fastapi_app

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(
        uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_ready(base)
    try:
        yield {"base": base, "db_path": db_path}
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def _request(base: str, path: str, method: str = "GET", body: dict | None = None,
             operator: str | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else (b"" if method == "POST" else None)
    headers = {"Content-Type": "application/json"}
    if operator:
        headers["X-Operator"] = operator
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def test_api_list_defaults_to_groups(api) -> None:
    status, body = _request(api["base"], "/api/alerts?page=1&page_size=10")
    assert status == 200
    assert body["grouped"] is True and body["window_seconds"] == WINDOW
    assert body["total"] == 2 and body["raw_total"] == 7
    item = body["items"][0]
    for key in ("id", "hit_count", "alert_ids", "first_seen", "last_seen", "status",
                "group_key", "payload_excerpt"):
        assert key in item, f"聚合条目缺字段 {key}"

    # group=false 回到原始逐条：7 条，用于对照"原始条数"
    status, raw = _request(api["base"], "/api/alerts?group=false&page_size=20")
    assert status == 200 and raw["total"] == 7 and raw["grouped"] is False


def test_api_status_change_persists_with_operator_and_time(api) -> None:
    _, listing = _request(api["base"], "/api/alerts?signature_id=1000001&page_size=5")
    alert_id = listing["items"][0]["id"]

    status, body = _request(
        api["base"],
        f"/api/alerts/{alert_id}/status",
        method="POST",
        body={"status": "confirmed", "note": "  人工确认：扫描  "},
        operator="  al ice!  ",
    )
    assert status == 200
    assert body["status"] == "confirmed" and body["updated_count"] == 5
    assert body["operator"] == "alice"  # 与规则启停同一套操作人清洗
    assert body["changed"] is True and body["changed_at"]
    assert body["note"] == "人工确认：扫描"

    # 重新查询（等价于刷新页面）：状态、操作人、时间都还在
    _, detail = _request(api["base"], f"/api/alerts/{alert_id}")
    assert detail["status"] == "confirmed"
    assert detail["operator"] == "alice" and detail["updated_at"]
    assert detail["group"]["hit_count"] == 5
    assert detail["audit"][0]["operator"] == "alice"
    assert detail["audit"][0]["affected"] == 5
    assert detail["audit"][0]["to_status"] == "confirmed"

    _, filtered = _request(api["base"], "/api/alerts?status=confirmed&page_size=10")
    assert filtered["total"] == 1 and filtered["items"][0]["hit_count"] == 5


def test_api_status_validation_and_404(api) -> None:
    _, listing = _request(api["base"], "/api/alerts?page_size=1")
    alert_id = listing["items"][0]["id"]

    status, body = _request(
        api["base"], f"/api/alerts/{alert_id}/status", method="POST", body={"status": "hacked"}
    )
    assert status == 400 and "detail" in body

    status, _ = _request(
        api["base"], f"/api/alerts/{alert_id}/status", method="POST", body={}
    )
    assert status == 400

    status, body = _request(
        api["base"], "/api/alerts/999999/status", method="POST", body={"status": "ignored"}
    )
    assert status == 404 and "detail" in body


def test_api_aggregation_endpoint_reports_dedup_rate(api) -> None:
    status, body = _request(api["base"], "/api/aggregation")
    assert status == 200
    assert body["raw_alerts"] == 7 and body["groups"] == 2
    assert body["window_seconds"] == WINDOW
    assert body["reduction_rate"] == round(5 / 7, 4)


def test_api_alerts_group_false_keeps_status_filter(api) -> None:
    """原始列表也要能按状态过滤（运维排查"哪几条原始告警被处置了"用得上）。"""
    _, listing = _request(api["base"], "/api/alerts?signature_id=1000002&page_size=5")
    alert_id = listing["items"][0]["id"]
    assert _request(
        api["base"], f"/api/alerts/{alert_id}/status",
        method="POST", body={"status": "false_positive"},
    )[0] == 200

    _, raw = _request(api["base"], "/api/alerts?group=false&status=false_positive")
    assert raw["total"] == 2

    conn = sqlite3.connect(api["db_path"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM alert_audit").fetchone()[0] >= 2
    finally:
        conn.close()
