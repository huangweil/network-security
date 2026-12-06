"""采集器边界用例（M2 验收）。

覆盖四件事，每一项都对应规则里的硬性要求：
1. 10 万行入库不丢不重（禁止 readlines、批量事务、唯一指纹幂等）；
2. kill -9 后重启从断点继续且不重复（offset 与事件同事务落库）；
3. 半行截断后追加完整内容能正确解析（不能抛 JSON 异常）；
4. 轮转 / 截断重写时能复位读取位置（inode + size 两个信号）。

断言都直接查 SQLite 真实行数，不看采集器自己的返回值——否则"自己说自己成功"没有意义。
"""

from __future__ import annotations

import base64
import os
import sqlite3
import subprocess
import time
from pathlib import Path

from app.collector import Collector
from conftest import BACKEND_DIR, PYTHON, make_alert, make_flow, make_line, write_lines

TOTAL_100K = 100_000


# ------------------------------------------------------------------ 查询辅助
def _query(db_path: Path, sql: str, params: tuple = ()) -> list:
    conn = sqlite3.connect(db_path, timeout=10)
    try:
        return conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        # 表还没建（子进程尚未写第一行）时视为空
        return []
    finally:
        conn.close()


def _count(db_path: Path) -> int:
    rows = _query(db_path, "SELECT COUNT(*) FROM events")
    return int(rows[0][0]) if rows else 0


def _distinct_fingerprints(db_path: Path) -> int:
    rows = _query(db_path, "SELECT COUNT(DISTINCT fingerprint) FROM events")
    return int(rows[0][0]) if rows else 0


def _new_collector(eve: Path, dbp: Path, batch_bytes: int = 256 * 1024) -> Collector:
    return Collector(str(eve), str(dbp), poll_interval=0.0, batch_bytes=batch_bytes)


# ------------------------------------------------------------------ 用例 1：10 万行
def test_100k_lines_no_loss_no_dup(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    write_lines(eve, TOTAL_100K, alerts_every=1000)  # 100 条 alert + 99900 条 flow

    collector = _new_collector(eve, dbp)
    try:
        assert collector.drain() == TOTAL_100K
        assert _count(dbp) == TOTAL_100K, "入库行数必须与输入一致"
        assert _distinct_fingerprints(dbp) == TOTAL_100K, "不允许出现重复事件"
        assert len(_query(dbp, "SELECT id FROM events WHERE event_type='alert'")) == 100

        # 再读一次（offset 已在末尾）：不应新增，也不应重复
        assert collector.drain() == 0
        assert _count(dbp) == TOTAL_100K
    finally:
        collector.close()


# ------------------------------------------------------------------ 用例 2：kill -9
def test_kill_9_then_resume_without_duplicate(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    write_lines(eve, TOTAL_100K)

    env = os.environ.copy()
    env.update(
        {
            "PYTHONPATH": str(BACKEND_DIR),
            "EVE_PATH": str(eve),
            "DB_PATH": str(dbp),
            "POLL_INTERVAL_SEC": "0.02",
            # 批越小，进程跑得越久，才抓得到"处理到一半"的状态
            "COLLECTOR_BATCH_BYTES": "1024",
            "LOG_LEVEL": "WARNING",
        }
    )
    proc = subprocess.Popen(
        [PYTHON, "-m", "app.collector"],
        cwd=str(BACKEND_DIR),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        rows_at_kill = 0
        deadline = time.time() + 30
        while time.time() < deadline:
            rows_at_kill = _count(dbp)
            if rows_at_kill > 0 or proc.poll() is not None:
                break
            time.sleep(0.005)

        assert proc.poll() is None, "采集器在观测到中间状态前就退出，kill -9 用例不成立"
        # Windows 上 proc.kill() 即 TerminateProcess，等价于 kill -9：不给任何清理机会
        proc.kill()
        proc.wait(timeout=10)
        assert 0 < rows_at_kill < TOTAL_100K, f"没能抓到中间状态，rows={rows_at_kill}"
    finally:
        if proc.poll() is None:  # 兜底：测试失败也不要留孤儿进程
            proc.kill()
            proc.wait(timeout=10)

    # 断点续传：新进程接着上次提交的 offset 继续
    collector = _new_collector(eve, dbp)
    try:
        collector.drain()
        assert _count(dbp) == TOTAL_100K, "续传后行数应补齐到输入行数"
        assert _distinct_fingerprints(dbp) == TOTAL_100K, "续传不允许重复入库"
    finally:
        collector.close()


# ------------------------------------------------------------------ 用例 3：半行
def test_partial_line_then_appended_complete(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    full = make_line(make_flow(1))
    split_at = 40  # 故意在 JSON 中间截断，制造"引擎刚写一半"的状态

    eve.write_bytes(full[:split_at].encode("utf-8"))
    collector = _new_collector(eve, dbp)
    try:
        # 半行既不入库也不能抛异常（抛了说明异常处理没做）
        assert collector.drain() == 0
        assert _count(dbp) == 0

        # 追加剩余内容，但暂时还没有换行：仍不算完整行
        with open(eve, "ab") as fh:
            fh.write(full[split_at:].encode("utf-8"))
        assert collector.drain() == 0
        assert _count(dbp) == 0

        # 补上换行，这一行才成为完整事件
        with open(eve, "ab") as fh:
            fh.write(b"\n")
        assert collector.drain() == 1
        assert _count(dbp) == 1

        raw = _query(dbp, "SELECT raw_json, event_type FROM events")[0]
        assert raw[0] == full, "入库的原始行必须与输入逐字节一致"
        assert raw[1] == "flow"

        # 完整但坏掉的行（例如被截断后又补了换行）：跳过并继续，不能卡住读取位置
        with open(eve, "ab") as fh:
            fh.write(b"{not-a-json\n")
            fh.write(make_line(make_flow(2)).encode("utf-8") + b"\n")
        assert collector.drain() == 1, "坏行之后的新行必须仍能入库"
        assert _count(dbp) == 2
    finally:
        collector.close()


# ------------------------------------------------------------------ 用例 4：轮转 / 截断
def test_rotation_and_truncate_reset_offset(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    write_lines(eve, 100, start=0)

    collector = _new_collector(eve, dbp)
    try:
        assert collector.drain() == 100
        assert _count(dbp) == 100

        # 轮转：eve.json → eve.json.1，新 eve.json 是另一个 inode 且更短
        os.replace(eve, str(eve) + ".1")
        write_lines(eve, 60, start=100)
        assert collector.drain() == 60
        assert _count(dbp) == 160, "轮转后必须从头读新文件，不能沿用旧 offset"

        # 截断重写：同 inode 但 size 小于已读 offset，靠 size 回退信号复位
        write_lines(eve, 30, start=200)
        assert collector.drain() == 30
        assert _count(dbp) == 190
    finally:
        collector.close()


# ------------------------------------------------------------------ 用例 5：类型过滤 / payload / 幂等
def test_unsupported_types_payload_priority_and_idempotent(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"

    stats_line = make_line(
        {"timestamp": make_flow(0)["timestamp"], "event_type": "stats", "stats": {"uptime": 1}}
    )
    printable = make_line(make_alert(1, payload_printable="GET /?id=1 HTTP/1.1"))
    encoded = base64.b64encode(b"POST /login HTTP/1.1").decode("ascii")
    encoded_only = make_line(make_alert(2, payload_b64=encoded))
    no_keys = make_line(make_alert(3, with_payload_keys=False))

    with open(eve, "w", encoding="utf-8", newline="\n") as fh:
        for line in (stats_line, printable, encoded_only, no_keys, printable):  # 末行是重复行
            fh.write(line + "\n")

    collector = _new_collector(eve, dbp)
    try:
        # 4 行有效 + 1 行重复（被指纹吞掉）；stats 不支持，跳过
        assert collector.drain() == 3
        assert _count(dbp) == 3
        assert _query(dbp, "SELECT COUNT(*) FROM events WHERE event_type='stats'")[0][0] == 0

        payloads = [row[0] for row in _query(dbp, "SELECT payload FROM events ORDER BY id")]
        assert payloads[0] == "GET /?id=1 HTTP/1.1", "优先取 payload_printable 明文"
        assert payloads[1] == "POST /login HTTP/1.1", "只有 base64 时要解码成明文"
        assert payloads[2] is None, "两种 payload 都没有时存 NULL，不能伪造成空串"

        # offset 必须与文件大小一致（state 表与文件真实位置对齐）
        state = _query(dbp, "SELECT shard, offset FROM collector_state")
        assert state[0][0] == "eve.json"
        assert int(state[0][1]) == eve.stat().st_size
    finally:
        collector.close()


# ------------------------------------------------------------------ 用例 6：CLI --once
def test_cli_once_mode_drains_and_exits(tmp_path: Path) -> None:
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    write_lines(eve, 500, start=0, alerts_every=50)

    env = os.environ.copy()
    env.update(
        {
            "PYTHONPATH": str(BACKEND_DIR),
            "EVE_PATH": str(eve),
            "DB_PATH": str(dbp),
            "LOG_LEVEL": "WARNING",
        }
    )
    result = subprocess.run(
        [PYTHON, "-m", "app.collector", "--once"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    assert _count(dbp) == 500
    assert _distinct_fingerprints(dbp) == 500


# ------------------------------------------------------------------ 用例 7：五类混排入库
def test_five_event_types_ingested(tmp_path: Path) -> None:
    """M3 验收：采集器把 alert/flow/dns/http/tls 全部落库，且 payload 不是 base64。"""
    eve = tmp_path / "eve.json"
    dbp = tmp_path / "td.db"
    # 每 10 行一条 alert，其余在 flow/dns/http/tls 之间轮换
    write_lines(eve, 40, kinds=("flow", "dns", "http", "tls"), alerts_every=10)

    collector = _new_collector(eve, dbp)
    try:
        assert collector.drain() == 40
    finally:
        collector.close()

    types = {row[0] for row in _query(dbp, "SELECT DISTINCT event_type FROM events")}
    assert types == {"alert", "flow", "dns", "http", "tls"}, f"实际入库类型：{sorted(types)}"

    # payload 只能是明文或 NULL，不能出现 base64 原文；本批造数没有 payload，应全为 NULL
    assert _query(dbp, "SELECT COUNT(*) FROM events WHERE payload IS NOT NULL")[0][0] == 0

    # ts_utc 必须写入（M3 新增列），格式以 Z 结尾
    bad_ts = _query(
        dbp,
        "SELECT COUNT(*) FROM events WHERE ts_utc IS NULL OR ts_utc NOT LIKE '%Z'",
    )[0][0]
    assert bad_ts == 0, "ts_utc 缺失或格式不对"
