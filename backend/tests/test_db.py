"""存储层迁移用例（M4 前置变更的验收）。

为什么单独测 db 而不是只测接口：
  events 表加 status/updated_at/operator 之后，INSERT_EVENT_SQL 的列数也跟着变了。
  这类错误的表现是"采集器一条也写不进"，但接口测试用的是自己造的库，
  根本覆盖不到老库升级路径。所以这里直接模拟老库：先建不含新列的 events 表、
  插一行历史数据，再跑 init_schema，断言列补齐、历史行状态为 'new'、新数据能写入。

覆盖三件事：
1. init_schema 连续调用两次不报错（幂等），且不会重复加列；
2. 老库补列后历史行 status='new'，updated_at/operator 保持 NULL；
3. write_batch 的输入 dict 不含 status 时自动回落 'new'，不触发 NOT NULL 失败。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app import db, parser
from conftest import make_alert

# 只保留 M3 之前的列，用来模拟"线上已经跑过 M2/M3 的老库"
LEGACY_EVENTS_SQL = """
CREATE TABLE events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint  TEXT    NOT NULL UNIQUE,
    timestamp    TEXT    NOT NULL,
    ts_utc       TEXT,
    ts_epoch     REAL,
    event_type   TEXT    NOT NULL,
    flow_id      INTEGER,
    src_ip       TEXT,
    src_port     INTEGER,
    dest_ip      INTEGER,
    dest_port    INTEGER,
    proto        TEXT,
    app_proto    TEXT,
    signature_id INTEGER,
    signature    TEXT,
    severity     INTEGER,
    payload      TEXT,
    raw_json     TEXT    NOT NULL
);
"""


def _columns(db_path: Path) -> set[str]:
    conn = sqlite3.connect(db_path)
    try:
        return {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
    finally:
        conn.close()


def _make_legacy_db(db_path: Path) -> None:
    """建一个 M3 结构的老库并塞一行历史告警（列数为 17，不含处置状态）。"""
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(LEGACY_EVENTS_SQL)
        conn.execute(
            "INSERT INTO events (fingerprint, timestamp, ts_utc, ts_epoch, event_type,"
            " signature_id, signature, severity, raw_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-hash",
                "2026-01-01T10:00:00.000000+0000",
                "2026-01-01T10:00:00.000000Z",
                1767261600.0,
                "alert",
                1000001,
                "LOCAL SYN port scan detected",
                2,
                '{"event_type":"alert"}',
            ),
        )
        conn.commit()
    finally:
        conn.close()


def test_init_schema_idempotent_on_fresh_db(tmp_path: Path) -> None:
    """空库连续建两次：不报错，列集合不变（幂等）。"""
    db_path = tmp_path / "fresh.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        first = db._table_columns(conn, "events")
        db.init_schema(conn)  # 第二次：CREATE ... IF NOT EXISTS + PRAGMA 检查 + 不重复 ALTER
        second = db._table_columns(conn, "events")
    finally:
        conn.close()

    assert first == second
    assert {"status", "updated_at", "operator"} <= first
    # COLUMNS 是 INSERT 的唯一依据，必须与真实表列一一对应（否则列数不匹配写不进）：
    # 表里只允许多出自增主键 id，其余必须严格相等。
    assert first - set(db.COLUMNS) == {"id"}
    assert set(db.COLUMNS) <= first


def test_migrate_legacy_db_adds_state_columns(tmp_path: Path) -> None:
    """老库升级：补三列、历史行 status='new'、上下游数据不丢。"""
    db_path = tmp_path / "legacy.db"
    _make_legacy_db(db_path)
    assert "status" not in _columns(db_path)

    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        db.init_schema(conn)  # 幂等：第二次不得报 duplicate column name
        rows = conn.execute(
            "SELECT status, updated_at, operator FROM events WHERE fingerprint = ?",
            ("legacy-hash",),
        ).fetchall()
        # PRAGMA index_list 的第 2 列（下标 1）才是索引名
        indexes = {row[1] for row in conn.execute("PRAGMA index_list(events)").fetchall()}
    finally:
        conn.close()

    assert _columns(db_path) >= {"status", "updated_at", "operator"}
    assert rows == [("new", None, None)]
    assert "idx_events_status_ts" in indexes


def test_write_batch_defaults_status_without_parser_change(tmp_path: Path) -> None:
    """parser 产出的 row 没有 status 键，写库时也必须落 'new' 而不是报 NOT NULL。"""
    db_path = tmp_path / "write.db"
    conn = db.connect(str(db_path))
    try:
        db.init_schema(conn)
        # 直接复用 conftest 的真实 alert 行结构（不含 status/updated_at/operator）
        row = db._row_values(_parsed_row())
        assert row[db.COLUMNS.index("status")] == "new"
        assert row[db.COLUMNS.index("updated_at")] is None
        assert row[db.COLUMNS.index("operator")] is None

        inserted = db.write_batch(conn, "eve.json", 1, 128, [_parsed_row()])
        stored = conn.execute(
            "SELECT status, updated_at, operator FROM events"
        ).fetchall()
    finally:
        conn.close()

    assert inserted == 1
    assert stored == [("new", None, None)]


def _parsed_row() -> dict:
    """用真实 parser 解析一行 alert，保证测的是生产路径而不是手搓 dict。"""
    raw = json.dumps(make_alert(0), separators=(",", ":")).encode()
    row = parser.parse_line(raw)
    assert row is not None
    return row
