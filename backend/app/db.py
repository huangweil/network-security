"""SQLite 存储层：表结构、连接参数、批量幂等写入。

为什么单独一层：采集器（写）和 M4 的 API（读）共用同一个库文件。
PRAGMA 与表结构如果两边各写一份，迟早出现"采集器写得进、API 读不到"的错位，
所以 schema 与连接参数只在这里定义，其它模块 import 使用。

为什么只用标准库 sqlite3 不用 ORM：本项目单表写入、批量插入为主，
ORM 只会把 SQL 变成不可见的东西，反而不利于审计参数化是否到位。
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from typing import Iterable, Sequence

# 事件表：alert / flow / dns / http / tls 五类统一入库（M3 起），stats 等统计事件跳过。
# fingerprint 唯一索引是"重复写入不产生重复行"的最后一道闸：
# offset 保证正常续传不重读，这道闸保证 kill -9 后重放同一批也不会翻倍。
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint  TEXT    NOT NULL UNIQUE,  -- sha1(原始行字节)，幂等键
    timestamp    TEXT    NOT NULL,         -- Suricata 原样 ISO8601（保留时区写法）
    ts_utc       TEXT,                     -- 规范 UTC 串（...Z），前端展示/字符串排序用
    ts_epoch     REAL,                     -- 时间窗过滤用；解析失败为 NULL，但行不丢
    event_type   TEXT    NOT NULL,
    flow_id      INTEGER,
    src_ip       TEXT,
    src_port     INTEGER,
    dest_ip      TEXT,
    dest_port    INTEGER,
    proto        TEXT,
    app_proto    TEXT,
    signature_id INTEGER,
    signature    TEXT,
    severity     INTEGER,
    payload      TEXT,                     -- 明文摘要；无 payload 的事件为 NULL
    raw_json     TEXT    NOT NULL,         -- 原始行，便于详情页展示与回溯
    -- 处置状态（M4/F4，M10/E2 起可流转）：默认 'new'，变更时同步写 alert_audit。
    -- 为什么 NOT NULL DEFAULT：新增列后 INSERT 会显式列出该列，缺失值必须能安全回落，
    -- 否则一次 NULL 就会让整批写入失败（见 write_batch 的 _COLUMN_DEFAULTS）。
    status       TEXT    NOT NULL DEFAULT 'new',  -- new / confirmed / false_positive / ignored
    updated_at   TEXT,                     -- 最近一次状态变更时间（UTC ISO8601），未处置为 NULL
    operator     TEXT,                     -- 操作人（X-Operator 头，缺省 anonymous）
    -- 入库墙钟（UTC ISO8601，采集器按批次打点，同批行共享同一时刻）。
    -- 为什么需要：M9 要算"告警时延 = 入库时间 - 报文时间"，没有入库时间就只能拿
    -- 文件 mtime 猜，属于伪造指标。放在写库最后一刻打点，parser 不参与（它只管 eve.json）。
    received_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts         ON events (ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_type_ts    ON events (event_type, ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_sig        ON events (signature_id);
-- 注意：status 相关索引不放这里。老库执行这段 SCHEMA 时 status 列还没被 migrate 补上，
-- CREATE INDEX 会直接报 "no such column: status"，所以它放在 migrate() 的 ALTER 之后。

-- 处置审计（M10/E2）：每次状态变更写一行，谁在什么时候把哪条告警从什么状态改成了什么状态。
-- 为什么单独一张表而不是只依赖 events.operator/updated_at：
--   后者只能回答"最近一次是谁"，回答不了"改过几次、改之前是什么"，出事时无法复述过程。
-- alert_id 存的是单条原始告警 id：一次组级操作会写 N 行，
--   前端按（时间+操作人+目标状态）折叠展示为一条"影响 N 条"的记录。
CREATE TABLE IF NOT EXISTS alert_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id    INTEGER NOT NULL,          -- 被处置的原始告警（events.id）
    group_key   TEXT,                      -- 聚合组标识（可读字符串，仅便于排查，不作为外键）
    from_status TEXT,                      -- 变更前状态；NULL 表示历史行没有状态
    to_status   TEXT NOT NULL,
    operator    TEXT NOT NULL,             -- 操作人（X-Operator，缺省 anonymous）
    changed_at  TEXT NOT NULL,             -- UTC ISO8601（毫秒）
    note        TEXT                       -- 备注，可空
);

CREATE INDEX IF NOT EXISTS idx_audit_alert ON alert_audit (alert_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_audit_group ON alert_audit (group_key, changed_at);

-- 引擎统计快照（M10/E3）：eve.json 的 stats 事件，用于"引擎可观测"面板。
-- 为什么单独一张表而不是塞进 events：stats 没有五元组/签名，列表页、评测、聚合都不想看到它；
-- 但它需要保留"每次快照"，因为丢包/吞吐是增量指标，只看最新一行算不出速率。
-- fingerprint 与 events 同源（sha1 原始行）：kill -9 重放同一批不会产生重复快照。
CREATE TABLE IF NOT EXISTS engine_stats (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint         TEXT    NOT NULL UNIQUE,
    timestamp           TEXT    NOT NULL,   -- eve.json 原始时间戳
    ts_utc              TEXT,
    ts_epoch            REAL,
    uptime              INTEGER,            -- 引擎运行秒数（pcap 单次回放恒为 0）
    kernel_packets      INTEGER,            -- 抓包层收到的包
    kernel_drops        INTEGER,            -- 内核丢包（面板的"丢包计数"）
    kernel_ifdrops      INTEGER,            -- 网卡层丢包（部分版本才有，缺失存 NULL）
    capture_errors      INTEGER,
    decoder_pkts        INTEGER,
    decoder_bytes       INTEGER,
    flow_total          INTEGER,
    flow_active         INTEGER,
    rules_loaded        INTEGER,
    rules_failed        INTEGER,
    rules_skipped       INTEGER,
    engine_last_reload  TEXT,
    alerts_total        INTEGER,            -- 引擎累计告警（detect.alert）
    alerts_suppressed   INTEGER,            -- 被 threshold 压制的条数
    raw_json            TEXT    NOT NULL,
    received_at         TEXT                -- 入库墙钟，判断快照新鲜度用
);

CREATE INDEX IF NOT EXISTS idx_engine_stats_ts ON engine_stats (ts_epoch);

-- 读取位置：与事件写入放在同一事务里提交。
-- 这是"行已入库 <=> offset 已前进"的原子保证，单独一个 offset 文件做不到。
CREATE TABLE IF NOT EXISTS collector_state (
    shard      TEXT PRIMARY KEY,           -- 目前固定 'eve.json'
    inode      INTEGER NOT NULL,
    offset     INTEGER NOT NULL,
    updated_at TEXT    NOT NULL
);
"""

# 列顺序必须与 _row_values 一致，改这里要同步改 db.COLUMNS
COLUMNS: tuple[str, ...] = (
    "fingerprint",
    "timestamp",
    "ts_utc",
    "ts_epoch",
    "event_type",
    "flow_id",
    "src_ip",
    "src_port",
    "dest_ip",
    "dest_port",
    "proto",
    "app_proto",
    "signature_id",
    "signature",
    "severity",
    "payload",
    "raw_json",
    # 处置状态三列固定放末尾：INSERT_EVENT_SQL 由 COLUMNS 顺序拼成，
    # 老代码按位置取值不会因为中间插列而错位。
    "status",
    "updated_at",
    "operator",
    # 入库墙钟：与状态列一样放在末尾，位置取值不受中间插列影响
    "received_at",
)

# 写入侧兜底默认值：parser 只负责"从 eve.json 里能取到什么"，不负责状态字段。
# status 是 NOT NULL，缺值时必须回落 'new'；updated_at/operator 允许 NULL。
_COLUMN_DEFAULTS: dict[str, object] = {"status": "new"}

INSERT_EVENT_SQL = (
    f"INSERT OR IGNORE INTO events ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in COLUMNS)})"
)

UPSERT_STATE_SQL = """
INSERT INTO collector_state (shard, inode, offset, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(shard) DO UPDATE SET
    inode      = excluded.inode,
    offset     = excluded.offset,
    updated_at = excluded.updated_at
"""


# 引擎统计快照的列顺序（stats 表独立维护，不复用 events.COLUMNS）
ENGINE_STATS_COLUMNS: tuple[str, ...] = (
    "fingerprint",
    "timestamp",
    "ts_utc",
    "ts_epoch",
    "uptime",
    "kernel_packets",
    "kernel_drops",
    "kernel_ifdrops",
    "capture_errors",
    "decoder_pkts",
    "decoder_bytes",
    "flow_total",
    "flow_active",
    "rules_loaded",
    "rules_failed",
    "rules_skipped",
    "engine_last_reload",
    "alerts_total",
    "alerts_suppressed",
    "raw_json",
    "received_at",
)

INSERT_ENGINE_STATS_SQL = (
    f"INSERT OR IGNORE INTO engine_stats ({', '.join(ENGINE_STATS_COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in ENGINE_STATS_COLUMNS)})"
)


def connect(db_path: str, *, writable: bool = True) -> sqlite3.Connection:
    """打开连接并设置 PRAGMA。

    - isolation_level=None：关掉 sqlite3 模块的隐式事务，由调用方显式 BEGIN/COMMIT，
      这样"事件写入 + offset 更新"能准确落在同一个事务里。
    - journal_mode=WAL：读写不互斥，采集器写入时 API 仍能查询（跨容器同理）。
    - synchronous=NORMAL：崩溃/被 kill 不会丢已提交事务，代价是极端断电可能丢最后一批；
      本系统是本地评测环境，这个取舍换来的写入速度更有价值。
    - busy_timeout=5000：跨容器偶发锁冲突时退避重试，而不是直接抛 database is locked。
    """
    if not writable:
        # 只读方（未来的 API）不需要改 WAL 模式；用 URI 模式打开避免误写
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    else:
        directory = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(directory, exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)

    conn.execute("PRAGMA busy_timeout=5000")
    if writable:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """取表已有列名；表不存在时返回空集合。"""
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def migrate(conn: sqlite3.Connection) -> None:
    """幂等列迁移：给已存在的老库补新列。

    为什么需要：`CREATE TABLE IF NOT EXISTS` 对已存在的表不会加列，而
    `INSERT INTO events (<COLUMNS>)` 一旦列数对不上会直接报 "table events has no
    column named ts_utc"，采集器就再也写不进去。线上卷 db-data 已有历史数据，
    不能靠"删卷重建"绕过，所以显式检查并 ALTER。
    老行的 ts_utc 为 NULL（不回填）：回填要全表改写，代价与风险都不值得，
    需要时用一次性脚本处理，查询侧用 COALESCE(ts_utc, timestamp) 兜底即可。

    处置状态三列同理：status 用 `ADD COLUMN ... NOT NULL DEFAULT 'new'`，
    SQLite 允许带常量默认值的 NOT NULL 加列，老行会被一次性填成 'new'，
    不需要 UPDATE 回填；updated_at/operator 保持 NULL（表示"从未处置"）。
    每列都先查 PRAGMA，重复调用不会报 duplicate column name。
    """
    existing = _table_columns(conn, "events")
    if "ts_utc" not in existing:
        conn.execute("ALTER TABLE events ADD COLUMN ts_utc TEXT")
    if "status" not in existing:
        conn.execute("ALTER TABLE events ADD COLUMN status TEXT NOT NULL DEFAULT 'new'")
    if "updated_at" not in existing:
        conn.execute("ALTER TABLE events ADD COLUMN updated_at TEXT")
    if "operator" not in existing:
        conn.execute("ALTER TABLE events ADD COLUMN operator TEXT")
    if "received_at" not in existing:
        # 老库补列：历史行保持 NULL（当年没有打点，不回填假时间）
        conn.execute("ALTER TABLE events ADD COLUMN received_at TEXT")
    # 索引必须在补列之后建：老库缺 status 列时，先建索引会报 no such column
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_status_ts ON events (status, ts_epoch)"
    )


def init_schema(conn: sqlite3.Connection) -> None:
    """建表建索引 + 补列，幂等，每次启动都可以安全调用。"""
    conn.executescript(SCHEMA)
    migrate(conn)


def read_state(conn: sqlite3.Connection, shard: str) -> tuple[int, int]:
    """返回 (inode, offset)。没有记录时返回 (0, 0)，表示从文件头开始读。"""
    row = conn.execute(
        "SELECT inode, offset FROM collector_state WHERE shard = ?", (shard,)
    ).fetchone()
    if row is None:
        return 0, 0
    return int(row[0]), int(row[1])


def _row_values(row: dict, received_at: str | None = None) -> tuple:
    """把一行业务 dict 转成与 COLUMNS 同序的值元组。

    为什么不在 parser 里补 status：parser 的职责是"从 eve.json 解出能解出的字段"，
    状态字段根本不是引擎产出的概念。把兜底放在写库前的最后一刻，风险面只有这一个函数：
    缺键或显式 None 时按 _COLUMN_DEFAULTS 回落，保证 NOT NULL 列永远有合法值。
    received_at 同理：它是"何时入库"的墙钟，由 write_batch 按批次传入，
    parser 产出的行里即使带同名键也会被显式传入的值覆盖（以写入时刻为准）。
    """
    values = []
    for col in COLUMNS:
        if col == "received_at":
            values.append(received_at)
            continue
        value = row.get(col)
        if value is None and col in _COLUMN_DEFAULTS:
            value = _COLUMN_DEFAULTS[col]
        values.append(value)
    return tuple(values)


def write_batch(
    conn: sqlite3.Connection,
    shard: str,
    inode: int,
    offset: int,
    rows: Sequence[dict],
    stats: Sequence[dict] = (),
) -> int:
    """一个事务内写入一批事件（+ 同批的 stats 快照）并推进 offset，返回新增事件行数。

    stats 与事件同事务的原因：两者来自同一段字节流，offset 一起前进；
    若 stats 单独提交，kill -9 落在两步之间就会出现"offset 前进了但快照没入库"，
    而这种缺失在面板上表现为"丢了一分钟指标"，排查时极难对上号。
    快照用 INSERT OR IGNORE + fingerprint 唯一索引，重复重读不会翻倍。

    为什么把 offset 放在这里而不是交给调用方再单独写：
    一旦两步分开，kill -9 恰好落在中间就会出现"行入库了 offset 没动"（重启重复）
    或"offset 动了行没入库"（丢行）。同事务提交把这两种错位都消灭掉。
    """
    inserted = 0
    # 入库打点：整批共用同一时刻（executemany 在同一事务内提交，行与行之间没有可观测差异）。
    # 用毫秒精度而不是 datetime.isoformat() 默认的微秒，避免时延统计里出现无意义的 6 位小数。
    batch_received_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    conn.execute("BEGIN IMMEDIATE")
    try:
        if rows:
            before = conn.total_changes
            conn.executemany(
                INSERT_EVENT_SQL,
                [_row_values(row, batch_received_at) for row in rows],
            )
            inserted = conn.total_changes - before
        if stats:
            conn.executemany(
                INSERT_ENGINE_STATS_SQL,
                [
                    tuple(
                        batch_received_at if col == "received_at" else stat.get(col)
                        for col in ENGINE_STATS_COLUMNS
                    )
                    for stat in stats
                ],
            )
        conn.execute(
            UPSERT_STATE_SQL,
            (shard, inode, offset, datetime.now(timezone.utc).isoformat()),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return inserted


def count_events(conn: sqlite3.Connection, where: str = "", params: Iterable = ()) -> int:
    """计数辅助（自验与 M4 的 /api/stats 都会用到）。where 只允许拼固定片段，不拼用户输入。"""
    sql = "SELECT COUNT(*) FROM events"
    if where:
        sql = f"{sql} WHERE {where}"
    return int(conn.execute(sql, tuple(params)).fetchone()[0])
