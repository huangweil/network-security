"""只读查询层：M4 的所有 SELECT 都集中在这里。

为什么单独一层：
  1) 验收要求"所有 SQL 参数化"，SQL 收口到一个文件后，审查只需要看这一份；
     api.py 里出现任何 SQL 字符串都算违规，grep 就能查。
  2) WHERE 条件、COUNT 与列表查询必须共用同一个构造器，否则 total 与 items
     会因为条件不一致对不上，前端翻页直接错位。
  3) 显式列清单，禁止 SELECT *：将来加列不会把 payload/raw_json 这类大字段
     无意中塞进列表响应。

时间口径：
  - ts_epoch 是 REAL（epoch 秒），可能为 NULL（时间解析失败的老行）。
  - 时间过滤统一 `start <= ts_epoch < end`，NULL 行不参与时间窗但不会丢；
    这是有意的：无法确定时间的事件放进任何时间窗都会污染统计。
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from . import db

# 处置状态枚举：与 db.SCHEMA 的注释保持一致，供接口层校验
ALERT_STATUSES: tuple[str, ...] = ("new", "confirmed", "false_positive", "ignored")

# 列表返回的列（不含 raw_json：10 万行列表里带原始 JSON 会把响应撑爆）
LIST_COLUMNS: tuple[str, ...] = (
    "id",
    "timestamp",
    "ts_utc",
    "ts_epoch",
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
    "status",
    "updated_at",
    "operator",
)

# 排序白名单：列名只从这里取，用户输入的 sort 值永远不参与 SQL 拼接
SORT_COLUMNS: dict[str, str] = {
    "ts_epoch": "ts_epoch",
    "severity": "severity",
    "id": "id",
    "dest_port": "dest_port",
}
SORT_ORDERS: tuple[str, ...] = ("asc", "desc")

# 列表里 payload 只给摘要：完整 payload 在详情接口里看
LIST_PAYLOAD_LIMIT = 120


@dataclass(frozen=True)
class AlertFilters:
    """已规整过的查询条件；None 表示不限制。"""

    start: float | None = None
    end: float | None = None
    src_ip: str | None = None
    signature_id: int | None = None
    signature: str | None = None
    severity: int | None = None
    status: str | None = None


def _escape_like(value: str) -> str:
    """转义 LIKE 元字符。

    为什么要转义：签名里常出现 `_`（LOCAL_SYN...）和 `%`，不转义时
    `_` 会变成"任意单字符"，用户搜 LOCAL_SYN 反而匹配到 LOCALXSYN，
    模糊查询结果不可解释。ESCAPE 子句在 SQL 里固定为反斜杠。
    """
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def excerpt(text: str | None, limit: int) -> str | None:
    """截断长文本并加省略号；None 保持 None（区分"无 payload"和"空 payload"）。"""
    if text is None:
        return None
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def _alert_where(filters: AlertFilters) -> tuple[str, list[Any]]:
    """构造 WHERE：只拼固定片段，所有值走占位符。"""
    clauses = ["event_type = 'alert'"]
    params: list[Any] = []
    if filters.start is not None:
        clauses.append("ts_epoch >= ?")
        params.append(filters.start)
    if filters.end is not None:
        clauses.append("ts_epoch < ?")
        params.append(filters.end)
    if filters.src_ip:
        clauses.append("src_ip = ?")
        params.append(filters.src_ip)
    if filters.signature_id is not None:
        clauses.append("signature_id = ?")
        params.append(filters.signature_id)
    if filters.signature:
        clauses.append("signature LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(filters.signature)}%")
    if filters.severity is not None:
        clauses.append("severity = ?")
        params.append(filters.severity)
    if filters.status:
        clauses.append("status = ?")
        params.append(filters.status)
    return " AND ".join(clauses), params


def _rows(cursor: sqlite3.Cursor, rows: Iterable[Sequence[Any]]) -> list[dict]:
    """按 cursor.description 把行转成 dict，避免手写列名与顺序两处维护。"""
    columns = [item[0] for item in cursor.description]
    return [dict(zip(columns, row)) for row in rows]


def list_alerts(
    conn: sqlite3.Connection,
    filters: AlertFilters,
    *,
    page: int,
    page_size: int,
    sort: str = "ts_epoch",
    order: str = "desc",
) -> dict:
    """分页查询告警。page 越界时 items 为空、total 仍是真实总数（前端据此判断翻过头）。"""
    if sort not in SORT_COLUMNS:
        raise ValueError(f"不支持的排序字段: {sort}")
    if order not in SORT_ORDERS:
        raise ValueError(f"不支持的排序方向: {order}")

    where, params = _alert_where(filters)
    total = int(conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0])

    # 第二排序键固定 id：时间相同的多条告警也要有稳定顺序，否则翻页会重复/漏行
    sql = (
        f"SELECT {', '.join(LIST_COLUMNS)} FROM events WHERE {where} "
        f"ORDER BY {SORT_COLUMNS[sort]} {order.upper()}, id {order.upper()} "
        f"LIMIT ? OFFSET ?"
    )
    cursor = conn.execute(sql, [*params, page_size, (page - 1) * page_size])
    items = _rows(cursor, cursor.fetchall())
    for item in items:
        item["payload_excerpt"] = excerpt(item.pop("payload"), LIST_PAYLOAD_LIMIT)
        item.setdefault("event_type", "alert")
    pages = (total + page_size - 1) // page_size if total else 0
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


_DETAIL_COLUMNS = (*LIST_COLUMNS, "raw_json")


def get_alert(conn: sqlite3.Connection, alert_id: int) -> dict | None:
    """按 id 取单条告警（详情页用），保留原始行供前端/人工回溯。"""
    cursor = conn.execute(
        f"SELECT {', '.join(_DETAIL_COLUMNS)} FROM events WHERE id = ? AND event_type = 'alert'",
        (alert_id,),
    )
    row = cursor.fetchone()
    if row is None:
        return None
    item = _rows(cursor, [row])[0]
    item["payload_excerpt"] = excerpt(item.pop("payload"), 512)
    return item


def get_related_flows(conn: sqlite3.Connection, flow_id: int | None) -> list[dict]:
    """同一 flow_id 的 flow 事件（进出两个方向最多 2 条）。

    为什么需要：告警只说明"命中了规则"，研判还要看这条流发了多少字节、
    持续多久、应用层协议是什么，这些只在 flow 事件里。
    """
    if flow_id is None:
        return []
    cursor = conn.execute(
        "SELECT id, timestamp, ts_utc, src_ip, src_port, dest_ip, dest_port,"
        " proto, app_proto, raw_json"
        " FROM events WHERE flow_id = ? AND event_type = 'flow'"
        " ORDER BY ts_epoch IS NULL, ts_epoch, id LIMIT 2",
        (flow_id,),
    )
    return _rows(cursor, cursor.fetchall())


_TREND_FORMATS = {
    "hour": "%Y-%m-%dT%H:00:00Z",
    "day": "%Y-%m-%d",
}


def stats(
    conn: sqlite3.Connection,
    *,
    start: float,
    end: float,
    bucket: str = "hour",
    top_n: int = 10,
) -> dict:
    """时间趋势 + Top 源 IP / 签名 / 目的端口（全部限定 alert 事件）。

    为什么按小时/天而不是自动粒度：前端要能预测桶的宽度，自动粒度会让
    "同一张图刷新后 x 轴变了"；时间段长了自己切 day 即可。
    """
    if bucket not in _TREND_FORMATS:
        raise ValueError(f"不支持的聚合粒度: {bucket}")
    fmt = _TREND_FORMATS[bucket]
    window = ("event_type = 'alert' AND ts_epoch >= ? AND ts_epoch < ?", [start, end])

    trend_cursor = conn.execute(
        "SELECT strftime(?, ts_epoch, 'unixepoch') AS bucket, COUNT(*) AS count"
        " FROM events WHERE " + window[0] + " GROUP BY bucket ORDER BY bucket",
        [fmt, *window[1]],
    )
    trend = _rows(trend_cursor, trend_cursor.fetchall())

    def _top(column: str) -> list[dict]:
        # column 只来自本函数内写死的常量，不是用户输入
        sql = (
            f"SELECT {column} AS value, COUNT(*) AS count FROM events"
            f" WHERE {window[0]} AND {column} IS NOT NULL"
            f" GROUP BY {column} ORDER BY count DESC, value ASC LIMIT ?"
        )
        cursor = conn.execute(sql, [*window[1], top_n])
        return _rows(cursor, cursor.fetchall())

    return {
        "window": {"start": start, "end": end, "bucket": bucket},
        "trend": trend,
        "top_src_ip": _top("src_ip"),
        "top_signature": _top("signature"),
        "top_dest_port": _top("dest_port"),
    }


# ================================================================ 告警聚合（M10/E1）
#
# 为什么在查询时聚合，而不是入库时生成一张 group 表：
#   1) 窗口 N 来自 .env，改了 N 历史数据就该按新窗口重算。落表意味着还要写回填脚本，
#      回填逻辑与增量逻辑一旦不同步，就会出现"老数据按 60s、新数据按 120s"的错位；
#   2) 聚合结果必须可复算：同一份 events + 同一个 N，任何时候查都得到同一分组；
#   3) "原始告警 ID 列表"本来就在 events 里，聚合只是把它们拼起来，不需要第二份真相。
#
# 为什么用"链式"（相邻两条间隔 ≤ N）而不是 floor(ts/N) 切桶：
#   切桶会把 t=59 与 t=61（相差 2 秒）的两条告警分到两个桶，用户看像 bug；
#   链式的语义是"相邻两条间隔不超过 N 就算同一串"，与"在 N 秒内合并"更吻合。
#
# 不同 signature_id 永不合并：分组键（PARTITION BY）里包含 signature_id。
#   多阶段攻击（扫描 → 注入）的 sid 不同，合并会直接抹掉攻击链路。

# 分组键：同签名 + 同五元组。NULL 在 PARTITION BY 里视为同值（与 GROUP BY 一致），
# 所以缺端口等字段的告警不会被拆成 N 份。
GROUP_PARTITION = "signature_id, src_ip, src_port, dest_ip, dest_port, proto"

# 列表排序白名单（用户输入的 sort 只用来查表，不参与 SQL 拼接）
GROUP_SORT_COLUMNS: dict[str, str] = {
    "ts_epoch": "first_epoch",
    "severity": "severity",
    "id": "alert_id",
    "dest_port": "dest_port",
}

# 聚合 CTE：filtered → chained(打新链标记) → keyed(链号) → ranked(组内序号) → groups
# 每一层都保留 id，最后一层用 GROUP_CONCAT 把"原始告警 ID 列表"带出来。
_GROUP_CTE_TEMPLATE = """
WITH filtered AS (
    SELECT id, ts_epoch, ts_utc, timestamp,
           src_ip, src_port, dest_ip, dest_port, proto, app_proto,
           signature_id, signature, severity, payload, flow_id,
           status, operator, updated_at
    FROM events
    WHERE {where}
),
chained AS (
    SELECT filtered.*,
           CASE
               WHEN LAG(ts_epoch) OVER win IS NULL           -- 分组内第一条
                    OR ts_epoch IS NULL                       -- 时间缺失：无法判断间隔，自成一组
                    OR ts_epoch - LAG(ts_epoch) OVER win > :window
               THEN 1 ELSE 0 END AS starts_new
    FROM filtered
    WINDOW win AS (PARTITION BY {partition} ORDER BY ts_epoch, id)
),
keyed AS (
    SELECT chained.*,
           SUM(starts_new) OVER (PARTITION BY {partition} ORDER BY ts_epoch, id) AS chain_no
    FROM chained
),
ranked AS (
    SELECT keyed.*,
           ROW_NUMBER() OVER (PARTITION BY {partition}, chain_no ORDER BY ts_epoch, id) AS rn_first,
           ROW_NUMBER() OVER (
               PARTITION BY {partition}, chain_no
               ORDER BY COALESCE(updated_at, '') DESC, ts_epoch DESC, id DESC
           ) AS rn_latest,
           GROUP_CONCAT(id) OVER (PARTITION BY {partition}, chain_no) AS ids_csv
    FROM keyed
),
groups AS (
    SELECT signature_id, src_ip, src_port, dest_ip, dest_port, proto, chain_no,
           COUNT(*)                                  AS hit_count,
           MIN(ts_epoch)                             AS first_epoch,
           MAX(ts_epoch)                             AS last_epoch,
           -- 代表 id = 组内最早的一条：详情页/状态变更都用它做入口，语义稳定
           MAX(CASE WHEN rn_first = 1 THEN id END)    AS alert_id,
           MAX(CASE WHEN rn_first = 1 THEN COALESCE(ts_utc, timestamp) END) AS first_seen,
           MAX(COALESCE(ts_utc, timestamp))           AS last_seen,
           -- 组状态取"最近一次被处置的那条"的状态：组级操作会同时改全组，
           -- 只有历史遗留的混排数据才会出现 status_kinds > 1
           MAX(CASE WHEN rn_latest = 1 THEN status END)     AS status,
           MAX(CASE WHEN rn_latest = 1 THEN operator END)   AS operator,
           MAX(CASE WHEN rn_latest = 1 THEN updated_at END) AS updated_at,
           MAX(CASE WHEN rn_latest = 1 THEN severity END)   AS severity,
           MAX(CASE WHEN rn_latest = 1 THEN signature END)  AS signature,
           MAX(CASE WHEN rn_latest = 1 THEN payload END)    AS payload,
           MAX(CASE WHEN rn_latest = 1 THEN app_proto END)  AS app_proto,
           MAX(CASE WHEN rn_latest = 1 THEN flow_id END)    AS flow_id,
           MAX(ids_csv)                              AS ids_csv,
           COUNT(DISTINCT status)                    AS status_kinds
    FROM ranked
    GROUP BY {partition}, chain_no
)
"""


def _alert_filter_sql(filters: AlertFilters) -> tuple[str, dict[str, Any]]:
    """聚合查询的 WHERE（命名占位符）。

    与 `_alert_where` 的区别：**不过滤 status**。
    组状态由"组内最近一次处置"决定，如果先按 status 过滤原始行，同一组的命中计数
    会随筛选条件变化（5 条里 2 条已确认 → 只剩 count=2），既不可解释也不可复算。
    所以 status 在聚合完成后的外层过滤，见 list_alert_groups。
    """
    clauses = ["event_type = 'alert'"]
    params: dict[str, Any] = {}
    if filters.start is not None:
        clauses.append("ts_epoch >= :start")
        params["start"] = filters.start
    if filters.end is not None:
        clauses.append("ts_epoch < :end")
        params["end"] = filters.end
    if filters.src_ip:
        clauses.append("src_ip = :src_ip")
        params["src_ip"] = filters.src_ip
    if filters.signature_id is not None:
        clauses.append("signature_id = :signature_id")
        params["signature_id"] = filters.signature_id
    if filters.signature:
        clauses.append("signature LIKE :signature ESCAPE '\\'")
        params["signature"] = f"%{_escape_like(filters.signature)}%"
    if filters.severity is not None:
        clauses.append("severity = :severity")
        params["severity"] = filters.severity
    return " AND ".join(clauses), params


def _group_sql(where: str) -> str:
    """把 WHERE 片段填进聚合 CTE。where 只来自 _alert_filter_sql 的固定片段。"""
    return _GROUP_CTE_TEMPLATE.format(where=where, partition=GROUP_PARTITION)


def _split_ids(ids_csv: str | None) -> list[int]:
    """GROUP_CONCAT 出来的 id 串 → 升序整数列表。

    为什么要排序：SQLite 3.37（Python 3.10 自带）的 group_concat 不支持 ORDER BY，
    不排序会让"原始告警 ID 列表"顺序随执行计划变化，前端与测试都无法稳定断言。
    """
    if not ids_csv:
        return []
    return sorted(int(part) for part in str(ids_csv).split(",") if part.strip())


def group_key_of(row: dict) -> str:
    """可读的组标识，写进审计表便于人工排查。

    只做展示用，不作为外键：链式分组在"新来一条更早的告警"时首条时间会变，
    靠它做关联会丢历史，所以审计的记录归属以 alert_id 为准。
    """
    return (
        f"sid{row.get('signature_id')}|{row.get('src_ip')}:{row.get('src_port')}"
        f"->{row.get('dest_ip')}:{row.get('dest_port')}/{row.get('proto')}"
        f"@{row.get('first_epoch')}"
    )


def _group_item(row: dict) -> dict:
    """数据库行 → 接口条目：补 alert_ids / group_key / payload 摘要。"""
    item = dict(row)
    # 组内最早一条的 id 作为组的入口 id：列表点进去、状态变更都用它，
    # 字段名沿用原始列表的 "id"，前端不需要区分"这是组还是原始行"。
    item["id"] = item.pop("alert_id")
    item["alert_ids"] = _split_ids(item.pop("ids_csv", None))
    item["hit_count"] = int(item.get("hit_count") or 0)
    # chain_no 是分组中间结果，不对外暴露：它随数据增减而变号，前端拿它做任何判断都会失效
    item.pop("chain_no", None)
    item["status_mixed"] = int(item.pop("status_kinds", 1) or 1) > 1
    item["group_key"] = group_key_of(item)
    item["ts_epoch"] = item.get("first_epoch")
    item["ts_utc"] = item.get("first_seen")
    item["timestamp"] = item.get("first_seen")
    item["payload_excerpt"] = excerpt(item.pop("payload", None), LIST_PAYLOAD_LIMIT)
    item.pop("first_epoch", None)
    item.pop("last_epoch", None)
    item.setdefault("event_type", "alert")
    return item


def list_alert_groups(
    conn: sqlite3.Connection,
    filters: AlertFilters,
    *,
    window: int,
    page: int,
    page_size: int,
    sort: str = "ts_epoch",
    order: str = "desc",
) -> dict:
    """按聚合组分页查询告警。

    返回结构在 raw 列表的基础上多三个键：
      grouped=True、window_seconds、raw_total（原始告警条数）。
    raw_total 与 total 一起就是"去重率"的分子分母，前端和报告都用它复算。
    """
    if sort not in GROUP_SORT_COLUMNS:
        raise ValueError(f"不支持的排序字段: {sort}")
    if order not in SORT_ORDERS:
        raise ValueError(f"不支持的排序方向: {order}")

    where, params = _alert_filter_sql(filters)
    cte = _group_sql(where)
    direction = order.upper()
    column = GROUP_SORT_COLUMNS[sort]
    # 组状态过滤放在聚合之后：组状态 = 组内最近一次处置的状态
    status_clause = "(:status IS NULL OR status = :status)"
    query_params = {**params, "window": window, "status": filters.status}

    raw_total = int(
        conn.execute(f"{cte} SELECT COUNT(*) FROM filtered", query_params).fetchone()[0]
    )
    total = int(
        conn.execute(
            f"{cte} SELECT COUNT(*) FROM groups WHERE {status_clause}", query_params
        ).fetchone()[0]
    )
    cursor = conn.execute(
        f"{cte} SELECT * FROM groups WHERE {status_clause} "
        f"ORDER BY {column} {direction}, alert_id {direction} LIMIT :limit OFFSET :offset",
        {**query_params, "limit": page_size, "offset": (page - 1) * page_size},
    )
    # 用 cursor.description 取列名：组字段来自 CTE，手写列清单会与 SQL 两处维护
    items = [_group_item(item) for item in _rows(cursor, cursor.fetchall())]

    pages = (total + page_size - 1) // page_size if total else 0
    merged = raw_total - total
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "grouped": True,
        "window_seconds": window,
        "raw_total": raw_total,
        "merged_count": merged,
        "reduction_rate": round(merged / raw_total, 4) if raw_total else 0.0,
    }


def _target_alert(conn: sqlite3.Connection, alert_id: int) -> dict | None:
    """取目标告警的分组键字段。"""
    cursor = conn.execute(
        "SELECT id, ts_epoch, signature_id, src_ip, src_port, dest_ip, dest_port, proto"
        " FROM events WHERE id = ? AND event_type = 'alert'",
        (alert_id,),
    )
    row = cursor.fetchone()
    return dict(zip([item[0] for item in cursor.description], row)) if row else None


def get_alert_group(
    conn: sqlite3.Connection, alert_id: int, window: int
) -> dict | None:
    """取某条告警所在的聚合组（详情页与状态变更都用它）。

    只在目标告警所属的 (sid, 五元组) 分区里重算，不扫全表；
    再用"id 是否出现在组内 id 列表里"确认归属，避免用时间区间做模糊匹配。
    """
    target = _target_alert(conn, alert_id)
    if target is None:
        return None
    where = (
        "event_type = 'alert' AND signature_id IS :signature_id AND src_ip IS :src_ip"
        " AND src_port IS :src_port AND dest_ip IS :dest_ip"
        " AND dest_port IS :dest_port AND proto IS :proto"
    )
    params: dict[str, Any] = {
        "signature_id": target["signature_id"],
        "src_ip": target["src_ip"],
        "src_port": target["src_port"],
        "dest_ip": target["dest_ip"],
        "dest_port": target["dest_port"],
        "proto": target["proto"],
        "window": window,
    }
    cte = _group_sql(where)
    cursor = conn.execute(f"{cte} SELECT * FROM groups ORDER BY first_epoch, alert_id", params)
    columns = [item[0] for item in cursor.description]
    for row in cursor.fetchall():
        item = _group_item(dict(zip(columns, row)))
        if alert_id in item["alert_ids"]:
            return item
    return None


# ------------------------------------------------ 处置流转（M10/E2）
def set_group_status(
    conn: sqlite3.Connection,
    group: dict,
    status: str,
    operator: str,
    note: str | None = None,
) -> dict:
    """把整组告警的状态改成 status，并逐条写审计。

    为什么一次改全组而不是只改代表行：列表按组展示、按组状态筛选，
    若组内状态不一致，"已确认"的筛选结果就会一半有、一半没有，前后矛盾。
    为什么审计按原始告警逐条写：想知道"这次操作影响了哪几条"，
    用 alert_id 是最直接可回查的关联；前端再按（时间+操作人+状态）折叠展示。

    返回值里的 updated_count 是真正发生变化的行数：
    重复提交同一状态不会产生审计噪音，也不会把 updated_at 刷新成"刚刚处置过"。
    """
    ids = list(group.get("alert_ids") or [])
    if not ids:
        raise ValueError("聚合组为空，无法变更状态")
    placeholders = ", ".join("?" for _ in ids)
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    changed: list[tuple[int, str | None]] = []

    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = conn.execute(
            f"SELECT id, status FROM events WHERE id IN ({placeholders})", ids
        ).fetchall()
        changed = [(int(rid), old) for rid, old in rows if old != status]
        if changed:
            conn.executemany(
                "UPDATE events SET status = ?, updated_at = ?, operator = ? WHERE id = ?",
                [(status, now, operator, rid) for rid, _ in changed],
            )
            conn.executemany(
                "INSERT INTO alert_audit"
                " (alert_id, group_key, from_status, to_status, operator, changed_at, note)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (rid, group.get("group_key"), old, status, operator, now, note)
                    for rid, old in changed
                ],
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    return {
        "status": status,
        "operator": operator,
        # 没有真实变更时给 None：这个字段的回答是"什么时候改的"，
        # 把"尝试过但状态没变"的时刻填进来，审计口径就说不清了
        "changed_at": now if changed else None,
        "updated_count": len(changed),
        "alert_ids": ids,
        "previous_statuses": sorted({old for _, old in changed}, key=str),
    }


def group_audit(
    conn: sqlite3.Connection, alert_ids: Sequence[int], limit: int = 100
) -> list[dict]:
    """取一组告警的处置历史（新→旧）。"""
    ids = [int(item) for item in alert_ids]
    if not ids:
        return []
    placeholders = ", ".join("?" for _ in ids)
    cursor = conn.execute(
        "SELECT alert_id, group_key, from_status, to_status, operator, changed_at, note"
        f" FROM alert_audit WHERE alert_id IN ({placeholders})"
        " ORDER BY changed_at DESC, id DESC LIMIT ?",
        [*ids, limit],
    )
    return _rows(cursor, cursor.fetchall())


# ================================================================ 引擎可观测（M10/E3）
#
# 数据来源只有两处，不编造：
#   1) engine_stats 表（eve.json 的 stats 事件，采集器写入）；
#   2) events 表里已入库的 alert 行（算"告警吞吐"的入库口径）。
# "规则加载耗时"不在 stats 里，由 API 侧读实测文件合并，见 api.get_engine_status。

# 快照"新鲜度"阈值下限：stats 默认 8 秒一条，3 个周期没更新就该提示 stale；
# 但离线回放时可能只有一两条快照，阈值太紧会一直显示"引擎离线"，故设 30 秒下限。
ENGINE_STALE_MIN_SEC = 30


def _stat_row(cursor: sqlite3.Cursor, row: Sequence[Any]) -> dict:
    return dict(zip([item[0] for item in cursor.description], row))


def engine_status(
    conn: sqlite3.Connection,
    *,
    now: float,
    alert_window_sec: int = 300,
) -> dict:
    """引擎状态面板的数据：运行状态、丢包、告警吞吐，全部来自真实快照。

    速率口径：
      - 包速率 / 引擎告警速率 = 相邻两条快照的增量 ÷ 两条快照的时间差
        （stats 是累计值，只有两条才能算速率）；时间差为 0 时返回 None 而不是 0，
        避免"离线回放的 uptime 恒为 0"被误读成"没流量"。
      - 告警吞吐的面板主口径用"最近 N 秒入库的 alert 条数 / N"（按 received_at 墙钟），
        因为它和用户在前端看到的告警列表是同一份数据；引擎累计值作为附注。
    """
    cursor = conn.execute(
        f"SELECT {', '.join(db.ENGINE_STATS_COLUMNS)} FROM engine_stats"
        " ORDER BY ts_epoch DESC, id DESC LIMIT 2"
    )
    rows = [_stat_row(cursor, row) for row in cursor.fetchall()]
    latest = rows[0] if rows else None
    previous = rows[1] if len(rows) > 1 else None

    if latest is None:
        return {
            "engine": {"state": "no_data", "last_seen": None, "stats_age_sec": None},
            "rules": {"loaded": None, "failed": None, "skipped": None, "last_reload": None},
            "capture": {"packets": None, "drops": None, "ifdrops": None, "errors": None,
                        "drop_rate": None},
            "alerts": {"throughput_per_sec": _ingest_throughput(conn, now, alert_window_sec),
                        "window_sec": alert_window_sec, "count_in_window": None,
                        "engine_total": None, "suppressed": None},
            "packets_per_sec": None,
            "flow": {"total": None, "active": None},
            "decoder": {"pkts": None, "bytes": None},
            "stats_age_sec": None,
        }

    # 快照时间用 ts_epoch；eve 的 stats 用引擎墙钟，离线回放下也是真实时间
    last_seen_epoch = latest.get("ts_epoch")
    age = None if last_seen_epoch is None else max(0.0, now - float(last_seen_epoch))
    interval = None
    if previous and last_seen_epoch is not None and previous.get("ts_epoch") is not None:
        delta = float(last_seen_epoch) - float(previous["ts_epoch"])
        if delta > 0:
            interval = delta
    stale_after = max(ENGINE_STALE_MIN_SEC, (interval or 0) * 3)
    state = "running" if age is not None and age <= stale_after else "stale"

    def _delta(key: str) -> float | None:
        """相邻两快照的累计值增量 ÷ 时间差。

        计数器变小说明"换了一次引擎运行"（如回放与在线共用同一份 eve.json，
        或者容器重启后累计值归零）。这时算出来的是负速率，没有任何意义，
        所以直接返回 None（面板显示"—"），而不是把 -201 包/秒 摆在屏幕上。
        """
        if not previous or interval is None:
            return None
        current, prior = latest.get(key), previous.get(key)
        if current is None or prior is None:
            return None
        current_value, prior_value = float(current), float(prior)
        if current_value < prior_value:
            return None
        return (current_value - prior_value) / interval

    packets = latest.get("kernel_packets")
    drops = latest.get("kernel_drops")
    drop_rate = None
    if packets and drops is not None:
        # 只有 kernel_packets > 0 时才算比例：pcap 回放模式下该值为 0，
        # 算成 0.0% 会让人误以为"在线抓包零丢包"
        drop_rate = round(float(drops) / float(packets), 6)
    elif packets == 0 and drops is not None:
        drop_rate = 0.0 if drops == 0 else None

    window_start = datetime.fromtimestamp(
        now - alert_window_sec, timezone.utc
    ).isoformat(timespec="milliseconds")
    count_in_window = int(
        conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'alert' AND received_at >= ?",
            (window_start,),
        ).fetchone()[0]
    )
    ingest_rate = round(count_in_window / alert_window_sec, 4)

    return {
        "engine": {
            "state": state,
            "last_seen": latest.get("ts_utc") or latest.get("timestamp"),
            "stats_age_sec": None if age is None else round(age, 1),
            "stats_interval_sec": None if interval is None else round(interval, 1),
            "uptime_sec": latest.get("uptime"),
            "received_at": latest.get("received_at"),
        },
        "rules": {
            "loaded": latest.get("rules_loaded"),
            "failed": latest.get("rules_failed"),
            "skipped": latest.get("rules_skipped"),
            "last_reload": latest.get("engine_last_reload"),
        },
        "capture": {
            "packets": packets,
            "drops": drops,
            "ifdrops": latest.get("kernel_ifdrops"),
            "errors": latest.get("capture_errors"),
            "drop_rate": drop_rate,
        },
        "alerts": {
            "throughput_per_sec": ingest_rate,
            "window_sec": alert_window_sec,
            "count_in_window": count_in_window,
            "engine_total": latest.get("alerts_total"),
            "suppressed": latest.get("alerts_suppressed"),
            "engine_rate_per_sec": _delta("alerts_total"),
        },
        "packets_per_sec": _delta("decoder_pkts"),
        "flow": {"total": latest.get("flow_total"), "active": latest.get("flow_active")},
        "decoder": {"pkts": latest.get("decoder_pkts"), "bytes": latest.get("decoder_bytes")},
        "stats_age_sec": None if age is None else round(age, 1),
        "raw": latest.get("raw_json"),
    }


def _ingest_throughput(conn: sqlite3.Connection, now: float, window_sec: int) -> float:
    """最近 window_sec 内入库的 alert 条数 ÷ 窗口长度（条/秒）。

    no_data 分支也要这个数字：引擎没上报快照时，"库里有告警"仍然是事实，
    面板不该整块变空。
    """
    start = now - window_sec
    count = conn.execute(
        "SELECT COUNT(*) FROM events WHERE event_type = 'alert' AND received_at >= ?",
        (datetime.fromtimestamp(start, timezone.utc).isoformat(timespec="milliseconds"),),
    ).fetchone()[0]
    return round(int(count) / window_sec, 4)


def aggregation_summary(
    conn: sqlite3.Connection, *, start: float, end: float, window: int
) -> dict:
    """聚合口径的去重率：原始告警条数 vs 聚合组数。

    组数用"新链起点个数"直接数，不必跑完整分组聚合，10 万行也不会慢。
    """
    base = (
        "event_type = 'alert' AND ts_epoch IS NOT NULL AND ts_epoch >= :start AND ts_epoch < :end"
    )
    params = {"start": start, "end": end, "window": window}
    raw = int(
        conn.execute(f"SELECT COUNT(*) FROM events WHERE {base}", params).fetchone()[0]
    )
    cte = _group_sql(base)
    groups = int(
        conn.execute(f"{cte} SELECT COUNT(*) FROM chained WHERE starts_new = 1", params).fetchone()[0]
    )
    merged = raw - groups
    return {
        "window": {"start": start, "end": end},
        "window_seconds": window,
        "raw_alerts": raw,
        "groups": groups,
        "merged_count": merged,
        "reduction_rate": round(merged / raw, 4) if raw else 0.0,
    }
