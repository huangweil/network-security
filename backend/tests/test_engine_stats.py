"""M10/E3 引擎可观测用例：stats 事件入库 + 状态面板接口。

验收标准（按需求原文）：状态面板能看到规则加载耗时、丢包计数、告警吞吐三个数字。

三个数字的来源不同，用例也分开验证，避免"一个数字对了就以为整块对了"：
  - 规则加载耗时 → out/rules_load.json（宿主侧 suricata -T 实测），stats 里没有该字段
  - 丢包计数     → stats.capture.kernel_drops
  - 告警吞吐     → events 表最近 N 秒入库的 alert 条数 ÷ N
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import db, parser, repository
from conftest import http_json, make_alert, make_line, make_stats

TS_1 = "2026-12-07T10:00:00.000000+0000"
TS_2 = "2026-12-07T10:00:08.000000+0000"


def _epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


# ------------------------------------------------------------------ 解析层
def test_parse_stats_maps_real_fields() -> None:
    obj = make_stats(
        0,
        timestamp=TS_1,
        uptime=12,
        kernel_packets=1000,
        kernel_drops=7,
        decoder_pkts=990,
        alerts=3,
        suppressed=11,
    )
    row = parser.parse_stats(make_line(obj).encode())
    assert row is not None
    assert row["timestamp"] == TS_1
    assert row["ts_utc"] == "2026-12-07T10:00:00.000000Z"
    assert row["uptime"] == 12
    assert row["kernel_packets"] == 1000 and row["kernel_drops"] == 7
    assert row["decoder_pkts"] == 990 and row["decoder_bytes"] == 990 * 60
    assert row["rules_loaded"] == 6 and row["rules_skipped"] == 3
    assert row["alerts_total"] == 3 and row["alerts_suppressed"] == 11
    assert "rules_load" not in row  # stats 里没有耗时字段，不能凭空造


def test_parse_stats_missing_sections_stay_null() -> None:
    """pcap 回放模式下 capture 整段可能缺失：缺失存 NULL，不写成 0（0 = 确实没丢包）。"""
    obj = make_stats(0, timestamp=TS_1)
    del obj["stats"]["capture"]
    row = parser.parse_stats(make_line(obj).encode())
    assert row is not None
    assert row["kernel_packets"] is None and row["kernel_drops"] is None


def test_parse_stats_ignores_other_events() -> None:
    assert parser.parse_stats(make_line(make_alert(0)).encode()) is None


# ------------------------------------------------------------------ 入库层
def test_write_batch_stores_stats_and_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "td.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        stats = [parser.parse_stats(make_line(make_stats(0, timestamp=TS_1)).encode())]
        db.write_batch(conn, "eve.json", 1, 100, [], stats)
        # 重读同一行（模拟 kill -9 后从旧 offset 续传）：fingerprint 唯一，不该翻倍
        db.write_batch(conn, "eve.json", 1, 100, [], stats)
        assert conn.execute("SELECT COUNT(*) FROM engine_stats").fetchone()[0] == 1
        assert conn.execute("SELECT received_at FROM engine_stats").fetchone()[0]
    finally:
        conn.close()


# ------------------------------------------------------------------ 查询层
def _seed(conn, stats_rows: list[dict], alert_count: int = 0) -> None:
    rows = []
    for i in range(alert_count):
        obj = make_alert(i)
        rows.append(parser.parse_line(make_line(obj).encode()))
    db.write_batch(
        conn,
        "eve.json",
        1,
        0,
        [row for row in rows if row is not None],
        [parser.parse_stats(make_line(item).encode()) for item in stats_rows],
    )


def test_engine_status_rates_drops_and_staleness(tmp_path: Path) -> None:
    db_path = tmp_path / "td.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        _seed(
            conn,
            [
                make_stats(0, timestamp=TS_1, uptime=8, kernel_packets=800,
                           kernel_drops=4, decoder_pkts=800, alerts=2),
                make_stats(1, timestamp=TS_2, uptime=16, kernel_packets=1600,
                           kernel_drops=8, decoder_pkts=1600, alerts=5),
            ],
            alert_count=3,
        )
        now = _epoch(TS_2)
        data = repository.engine_status(conn, now=now, alert_window_sec=300)

        assert data["engine"]["state"] == "running"
        assert data["engine"]["stats_interval_sec"] == 8.0
        assert data["capture"]["drops"] == 8
        assert data["capture"]["drop_rate"] == pytest.approx(8 / 1600, rel=1e-6)
        # 包速率 / 引擎告警速率来自两条快照的增量
        assert data["packets_per_sec"] == pytest.approx((1600 - 800) / 8)
        assert data["alerts"]["engine_rate_per_sec"] == pytest.approx((5 - 2) / 8)
        assert data["rules"]["loaded"] == 6
        # 告警吞吐（入库口径）：3 条 / 300 秒
        assert data["alerts"]["count_in_window"] == 3
        assert data["alerts"]["throughput_per_sec"] == round(3 / 300, 4)

        # 快照过旧 → stale（阈值 = max(30, 3*间隔=24) = 30）
        stale = repository.engine_status(conn, now=now + 31, alert_window_sec=300)
        assert stale["engine"]["state"] == "stale"
    finally:
        conn.close()


def test_engine_status_without_snapshot(tmp_path: Path) -> None:
    db_path = tmp_path / "td.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        data = repository.engine_status(conn, now=_epoch(TS_1), alert_window_sec=300)
        assert data["engine"]["state"] == "no_data"
        assert data["capture"]["drops"] is None
        assert data["alerts"]["throughput_per_sec"] == 0.0
    finally:
        conn.close()


# ------------------------------------------------------------------ 接口层
def _seed_api_db(db_path: Path) -> None:
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        _seed(
            conn,
            [
                make_stats(0, timestamp=TS_1, uptime=8, kernel_packets=800,
                           kernel_drops=2, decoder_pkts=800, alerts=1),
                make_stats(1, timestamp=TS_2, uptime=16, kernel_packets=1600,
                           kernel_drops=5, decoder_pkts=1600, alerts=4),
            ],
            alert_count=2,
        )
    finally:
        conn.close()


def test_api_engine_status_shows_three_numbers(api_server, tmp_path, monkeypatch) -> None:
    _seed_api_db(api_server["db_path"])
    meta_path = tmp_path / "rules_load.json"
    meta_path.write_text(
        json.dumps(
            {
                "duration_ms": 42.5,
                "measured_at": "2026-12-07T10:00:00+00:00",
                "rules_loaded": 6,
                "engine_version": "7.0.17",
                "source": "测试用实测结果",
                "command": "suricata -T -c suricata.yaml",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("ENGINE_META_PATH", str(meta_path))

    status, body = http_json(api_server["base"], "/api/engine/status")
    assert status == 200
    # 验收的三个数字
    assert body["rules"]["load"]["duration_ms"] == 42.5
    assert body["capture"]["drops"] == 5
    assert body["alerts"]["throughput_per_sec"] == round(2 / 300, 4)
    assert body["rules"]["load"]["source"] == "测试用实测结果"
    assert body["engine"]["state"] in {"running", "stale"}
    assert body["rules"]["load_missing_hint"] is None


def test_api_engine_status_without_measurement_is_explicit(api_server, tmp_path,
                                                            monkeypatch) -> None:
    """没测过规则加载耗时：接口给 null + 提示，不能编一个 0ms 出来。"""
    _seed_api_db(api_server["db_path"])
    monkeypatch.setenv("ENGINE_META_PATH", str(tmp_path / "missing.json"))

    status, body = http_json(api_server["base"], "/api/engine/status")
    assert status == 200
    assert body["rules"]["load"] is None
    assert "engine-cost" in (body["rules"]["load_missing_hint"] or "")
    # 另外两个数字照常给出
    assert body["capture"]["drops"] == 5
    assert body["alerts"]["throughput_per_sec"] == round(2 / 300, 4)


def test_api_engine_status_empty_db(api_server) -> None:
    status, body = http_json(api_server["base"], "/api/engine/status")
    assert status == 200
    assert body["engine"]["state"] == "no_data"
    assert body["capture"]["drops"] is None
    assert body["alerts"]["throughput_per_sec"] == 0.0

def test_engine_status_rejects_negative_rate_on_counter_reset(tmp_path: Path) -> None:
    """两次快照来自不同的引擎运行（累计值回退）时，速率必须为 None 而不是负数。

    真实场景：回放与在线共写同一份 eve.json，先入库的是在线快照（uptime 上千秒），
    后入库的是 pcap 回放快照（uptime 0、包数少）。差值算出来是 -201 包/秒。
    """
    db_path = tmp_path / "reset.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        _seed(
            conn,
            [
                make_stats(0, timestamp=TS_1, uptime=3600, kernel_packets=900,
                           kernel_drops=1, decoder_pkts=900, alerts=40),
                make_stats(1, timestamp=TS_2, uptime=0, kernel_packets=10,
                           kernel_drops=0, decoder_pkts=10, alerts=1),
            ],
        )
        data = repository.engine_status(conn, now=_epoch(TS_2), alert_window_sec=300)
        assert data["packets_per_sec"] is None
        assert data["alerts"]["engine_rate_per_sec"] is None
        # 丢包计数本身仍然可信（它是最新快照的绝对值，不是增量）
        assert data["capture"]["drops"] == 0
    finally:
        conn.close()
