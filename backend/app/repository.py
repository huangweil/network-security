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
from typing import Any, Iterable, Sequence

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
