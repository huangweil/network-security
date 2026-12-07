"""FastAPI 接口：告警列表/详情（含聚合）、处置流转、统计、规则管理。

分层约定（详见 .codebuddy/rules/collector-and-api.md）：
  - 本文件只做参数校验、连接管理、响应组装与错误码，不写 SQL；
  - 所有 SQL 在 repository.py，规则文件操作在 rules.py；
  - 读接口用只读连接（db.connect(..., writable=False)）；
  - M10 起唯一的数据库写操作是"处置状态变更"（events.status + alert_audit），
    走 _write_conn()，SQL 仍在 repository.set_group_status 里参数化。

错误码口径：
  400 —— 参数不合法（时间格式、status 枚举、page_size 越界、sort/order 非白名单）
  404 —— 资源不存在（告警 id、规则 sid）
  503 —— 数据库暂时打不开/被锁（不是请求方的问题）
  page 越界不报错：返回 200 + 空 items + 真实 total，前端据此提示"没有更多"。
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from fastapi import APIRouter, Body, Header, HTTPException, Path, Query

from app import db, parser, repository, rules, settings

logger = logging.getLogger("td.api")

router = APIRouter(prefix="/api", tags=["threat-detection"])

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 200
DEFAULT_TOP_N = 10
MAX_TOP_N = 50
DEFAULT_STATS_HOURS = 24

_OPERATOR_RE = re.compile(r"[^A-Za-z0-9._@\u4e00-\u9fff-]")
_OPERATOR_MAX_LEN = 64


# ---------------------------------------------------------------- 基础设施
@contextmanager
def _read_conn() -> Iterator[sqlite3.Connection | None]:
    """打开只读连接；库文件不存在时返回 None，由调用方给空结果。

    为什么不直接连：骨架阶段 `make up` 后引擎可能还没产出第一行，
    td.db 可能尚未生成，此时让 /api/alerts 报 500 会让前端以为接口写错了。
    """
    path = settings.db_path()
    if not os.path.exists(path):
        logger.warning("数据库文件不存在，返回空结果: %s", path)
        yield None
        return
    try:
        conn = db.connect(path, writable=False)
    except sqlite3.Error as exc:
        logger.error("数据库打开失败: %s (%s)", path, exc)
        raise HTTPException(status_code=503, detail="数据库暂时不可用") from exc
    try:
        yield conn
    except sqlite3.Error as exc:
        # 只读连接也可能遇到 "database is locked" 之外的异常（例如文件损坏），
        # 统一转 503，不把 sqlite 的英文堆栈直接甩给前端
        logger.error("查询失败: %s", exc)
        raise HTTPException(status_code=503, detail="数据库查询失败") from exc
    finally:
        conn.close()


@contextmanager
def _write_conn() -> Iterator[sqlite3.Connection]:
    """可写连接（处置状态变更用）。

    为什么在写路径里调 init_schema：老卷里可能还没有 alert_audit 表，
    API 先于采集器被访问时写审计会直接报 "no such table"。
    init_schema 是幂等的（CREATE IF NOT EXISTS + PRAGMA 检查补列），
    把它当作"连接到库时确保结构就位"的一部分，比依赖启动顺序可靠。
    """
    path = settings.db_path()
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="告警不存在（数据库尚未生成）")
    try:
        conn = db.connect(path)
        db.init_schema(conn)
    except (sqlite3.Error, OSError) as exc:
        logger.error("数据库打开失败（写）: %s (%s)", path, exc)
        raise HTTPException(status_code=503, detail="数据库暂时不可用") from exc
    try:
        yield conn
    except sqlite3.Error as exc:
        logger.error("写入失败: %s", exc)
        raise HTTPException(status_code=503, detail="数据库写入失败") from exc
    finally:
        conn.close()


def _parse_time(value: str | None, name: str) -> float | None:
    """把 ISO8601 / epoch 秒 / 纯日期统一成 epoch float；非法返回 400。

    复用 parser.parse_timestamp：eve.json 里的 "+0000" 写法宿主机 Python 3.10
    的 fromisoformat 不认，时间解析只应该有一套实现。
    """
    if value is None or value == "":
        return None
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    dt = parser.parse_timestamp(text)
    if dt is None:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"{name} 不是合法时间（支持 ISO8601 或 epoch 秒）: {value}",
            ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _validate_status(status: str | None) -> str | None:
    if status is None or status == "":
        return None
    if status not in repository.ALERT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status 取值非法，允许: {', '.join(repository.ALERT_STATUSES)}",
        )
    return status


def _validate_paging(page: int, page_size: int) -> None:
    """手工校验而不是 Query(le=200)：FastAPI 默认返回 422，验收要求 400。"""
    if page < 1:
        raise HTTPException(status_code=400, detail="page 必须 >= 1")
    if page_size < 1 or page_size > MAX_PAGE_SIZE:
        raise HTTPException(status_code=400, detail=f"page_size 必须在 1–{MAX_PAGE_SIZE} 之间")


def _validate_sort(sort: str, order: str) -> tuple[str, str]:
    if sort not in repository.SORT_COLUMNS:
        raise HTTPException(
            status_code=400,
            detail=f"sort 取值非法，允许: {', '.join(repository.SORT_COLUMNS)}",
        )
    if order not in repository.SORT_ORDERS:
        raise HTTPException(status_code=400, detail="order 只能是 asc 或 desc")
    return sort, order


def _sanitize_operator(raw: str | None) -> str:
    """操作人只用于日志与审计 JSON，不进 SQL；仍要过滤，防日志注入。

    允许中文（运维/业务同学的真实花名），但去掉控制字符与其它符号，
    超长截断到 64，空值回落 anonymous。
    """
    if not raw:
        return "anonymous"
    cleaned = _OPERATOR_RE.sub("", raw.strip())[:_OPERATOR_MAX_LEN]
    return cleaned or "anonymous"


# ---------------------------------------------------------------- 告警列表
@router.get("/alerts")
def list_alerts(
    start: str | None = Query(None, description="起始时间（含），ISO8601 或 epoch 秒"),
    end: str | None = Query(None, description="结束时间（不含），ISO8601 或 epoch 秒"),
    src_ip: str | None = Query(None, description="源 IP 精确匹配"),
    signature_id: int | None = Query(None, description="规则 sid 精确匹配"),
    signature: str | None = Query(None, description="签名名称模糊匹配"),
    severity: int | None = Query(None, description="严重级别精确匹配（1–3）"),
    status: str | None = Query(None, description="处置状态：new/confirmed/false_positive/ignored"),
    group: bool = Query(True, description="按聚合组展示（false 返回原始告警逐条）"),
    sort: str = Query("ts_epoch", description="排序字段：ts_epoch/severity/id/dest_port"),
    order: str = Query("desc", description="asc 或 desc"),
    page: int = Query(1),
    page_size: int = Query(DEFAULT_PAGE_SIZE),
) -> dict:
    """告警分页列表。默认按聚合组返回（同 sid + 同五元组、间隔 ≤ 窗口的合并为一条）。

    status 过滤作用于"组状态"（组内最近一次处置的状态），保证条数与命中计数
    不随筛选条件漂移；窗口 N 来自 DEDUP_WINDOW_SEC，不开放给调用方随意指定，
    否则同一个页面上"组"的含义会变来变去。
    """
    _validate_paging(page, page_size)
    sort, order = _validate_sort(sort, order)
    filters = repository.AlertFilters(
        start=_parse_time(start, "start"),
        end=_parse_time(end, "end"),
        src_ip=src_ip or None,
        signature_id=signature_id,
        signature=signature or None,
        severity=severity,
        status=_validate_status(status),
    )
    if filters.start is not None and filters.end is not None and filters.start > filters.end:
        raise HTTPException(status_code=400, detail="start 不能晚于 end")

    if not group:
        with _read_conn() as conn:
            if conn is None:
                return {"items": [], "total": 0, "page": page, "page_size": page_size, "pages": 0}
            data = repository.list_alerts(
                conn, filters, page=page, page_size=page_size, sort=sort, order=order
            )
            data["grouped"] = False
            return data

    window = settings.aggregate_window()
    with _read_conn() as conn:
        if conn is None:
            return {
                "items": [],
                "total": 0,
                "page": page,
                "page_size": page_size,
                "pages": 0,
                "grouped": True,
                "window_seconds": window,
                "raw_total": 0,
                "merged_count": 0,
                "reduction_rate": 0.0,
            }
        return repository.list_alert_groups(
            conn,
            filters,
            window=window,
            page=page,
            page_size=page_size,
            sort=sort,
            order=order,
        )


# ---------------------------------------------------------------- 告警详情
@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int = Path(..., ge=1)) -> dict:
    """单条告警详情：原始 eve JSON、规则原文、关联 flow、所在聚合组与处置历史。"""
    window = settings.aggregate_window()
    with _read_conn() as conn:
        if conn is None:
            raise HTTPException(status_code=404, detail=f"告警 {alert_id} 不存在")
        item = repository.get_alert(conn, alert_id)
        if item is None:
            raise HTTPException(status_code=404, detail=f"告警 {alert_id} 不存在")
        related = repository.get_related_flows(conn, item.get("flow_id"))
        group = repository.get_alert_group(conn, alert_id, window)
        audit = (
            repository.group_audit(conn, group["alert_ids"]) if group is not None else []
        )

    # 原始行解析失败要回落原文而不是 500：raw_json 是审计证据，展示原文同样有意义
    eve: Any = item.pop("raw_json", None)
    if eve is not None:
        try:
            eve = json.loads(eve)
        except json.JSONDecodeError:
            logger.warning("告警 id=%s 的 raw_json 不是合法 JSON，按原文返回", alert_id)

    rule_info = _rule_for_signature(item.get("signature_id"))
    item["rule"] = rule_info
    item["eve"] = eve
    item["related_flow"] = related
    item["group"] = group
    item["audit"] = _fold_audit(audit)
    item["aggregate_window_seconds"] = window
    return item


def _fold_audit(rows: list[dict]) -> list[dict]:
    """把"逐条原始告警审计"折叠成"一次操作一条"。

    一次组级处置会给组内每条告警各写一行审计；直接展示会出现 5 行内容几乎相同
    的记录，看起来像重复点击。按（时间 + 操作人 + 状态流转 + 备注）折叠后
    用 affected 表示影响条数，既保留了每条的原始证据，也读得懂。
    """
    folded: dict[tuple, dict] = {}
    for row in rows:
        key = (
            row.get("changed_at"),
            row.get("operator"),
            row.get("from_status"),
            row.get("to_status"),
            row.get("note"),
        )
        entry = folded.get(key)
        if entry is None:
            entry = {
                "changed_at": row.get("changed_at"),
                "operator": row.get("operator"),
                "from_status": row.get("from_status"),
                "to_status": row.get("to_status"),
                "note": row.get("note"),
                "alert_ids": [],
            }
            folded[key] = entry
        entry["alert_ids"].append(row.get("alert_id"))
    result = []
    for entry in folded.values():
        entry["alert_ids"] = sorted(int(item) for item in entry["alert_ids"] if item is not None)
        entry["affected"] = len(entry["alert_ids"])
        result.append(entry)
    # 最新的操作排在最前：changed_at 是毫秒级 ISO 串，字符串序即时间序
    result.sort(key=lambda entry: str(entry["changed_at"] or ""), reverse=True)
    return result


def _rule_for_signature(signature_id: int | None) -> dict | None:
    """按 sid 找规则原文；规则文件缺失/不可读只记 warning，不影响详情接口可用性。"""
    if signature_id is None:
        return None
    try:
        rule = rules.find_rule(settings.rules_path(), int(signature_id))
    except rules.RuleFileError as exc:
        logger.warning("规则文件不可用，详情里 rule 置空: %s", exc)
        return None
    if rule is None:
        return None
    return rule.as_dict()


# ---------------------------------------------------------------- 处置流转（M10/E2）
NOTE_MAX_LEN = 200
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _sanitize_note(raw: Any) -> str | None:
    """备注只入库、不参与任何 SQL 拼接；仍要清洗控制字符与长度。

    控制字符会把审计表写成一行"看起来正常、实际带换行"的记录，
    导出来按行解析时直接错位，所以在这里就掐掉。
    """
    if raw is None:
        return None
    text = _CONTROL_RE.sub(" ", str(raw)).strip()
    return text[:NOTE_MAX_LEN] or None


@router.post("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: int = Path(..., ge=1),
    payload: dict | None = Body(None),
    x_operator: str | None = Header(None, alias="X-Operator"),
) -> dict:
    """把告警所在聚合组的状态改成指定值（new/confirmed/false_positive/ignored）。

    - 改的是"整组"：列表按组展示、按组筛选，组内状态不一致会让筛选结果自相矛盾；
    - 每次变更逐条写 alert_audit（谁/何时/从什么改成什么），可回查；
    - operator 来自 X-Operator 头，缺失回落 anonymous 并在响应里如实返回，
      不假装"系统自动处置"。
    """
    if payload is None or not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="请求体必须是 JSON 对象，且包含 status")
    target = payload.get("status")
    if not isinstance(target, str) or target not in repository.ALERT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status 取值非法，允许: {', '.join(repository.ALERT_STATUSES)}",
        )
    operator = _sanitize_operator(x_operator)
    note = _sanitize_note(payload.get("note"))
    window = settings.aggregate_window()

    with _write_conn() as conn:
        group = repository.get_alert_group(conn, alert_id, window)
        if group is None:
            raise HTTPException(status_code=404, detail=f"告警 {alert_id} 不存在")
        result = repository.set_group_status(conn, group, target, operator, note)
        audit = _fold_audit(repository.group_audit(conn, group["alert_ids"]))

    logger.info(
        "处置状态变更 alert=%s group=%s %s -> %s operator=%s affected=%s",
        alert_id,
        group.get("group_key"),
        result["previous_statuses"],
        target,
        operator,
        result["updated_count"],
    )
    return {
        "alert_id": alert_id,
        "group": group,
        "status": result["status"],
        "previous_statuses": result["previous_statuses"],
        "updated_count": result["updated_count"],
        "changed": result["updated_count"] > 0,
        "alert_ids": result["alert_ids"],
        "operator": result["operator"],
        "changed_at": result["changed_at"],
        "note": note,
        "window_seconds": window,
        "audit": audit,
    }


@router.get("/aggregation")
def get_aggregation(
    start: str | None = Query(None, description="起始时间（含），缺省为全部数据"),
    end: str | None = Query(None, description="结束时间（不含），缺省为当前时间+1天"),
) -> dict:
    """聚合口径的去重率：原始告警条数 vs 聚合组数。

    默认时间窗取"全部 + 未来一天"：回放数据的时间戳是历史时间，
    用统计接口那种"最近 24 小时"的默认值会得到 0 条，指标就没法复算了。
    """
    start_ts = _parse_time(start, "start")
    end_ts = _parse_time(end, "end")
    if start_ts is None:
        start_ts = 0.0
    if end_ts is None:
        end_ts = datetime.now(timezone.utc).timestamp() + 86400
    if start_ts > end_ts:
        raise HTTPException(status_code=400, detail="start 不能晚于 end")

    window = settings.aggregate_window()
    with _read_conn() as conn:
        if conn is None:
            return {
                "window": {"start": start_ts, "end": end_ts},
                "window_seconds": window,
                "raw_alerts": 0,
                "groups": 0,
                "merged_count": 0,
                "reduction_rate": 0.0,
            }
        return repository.aggregation_summary(conn, start=start_ts, end=end_ts, window=window)


# ---------------------------------------------------------------- 引擎可观测（M10/E3）
def _load_engine_meta() -> dict | None:
    """读"规则加载耗时"实测文件；读不到就返回 None，让面板显示"未测量"。

    为什么不在这里兜底成 0：0ms 是个看起来正常的假数字，
    会让人相信"规则加载瞬间完成"，而事实是根本没测过。
    """
    path = settings.engine_meta_path()
    try:
        with open(path, encoding="utf-8") as handle:
            meta = json.load(handle)
    except FileNotFoundError:
        logger.warning("规则加载耗时实测文件不存在: %s（可跑 make engine-cost）", path)
        return None
    except (OSError, ValueError) as exc:
        logger.warning("规则加载耗时实测文件不可解析: %s (%s)", path, exc)
        return None
    if not isinstance(meta, dict) or not isinstance(meta.get("duration_ms"), (int, float)):
        logger.warning("规则加载耗时实测文件缺 duration_ms: %s", path)
        return None
    return {
        "duration_ms": round(float(meta["duration_ms"]), 1),
        "measured_at": meta.get("measured_at"),
        "rules_loaded": meta.get("rules_loaded"),
        "engine_version": meta.get("engine_version"),
        "source": meta.get("source"),
        "command": meta.get("command"),
    }


@router.get("/engine/status")
def get_engine_status(
    window: int = Query(300, ge=30, le=86400, description="告警吞吐统计窗口（秒）")
) -> dict:
    """引擎状态面板：运行状态 / 丢包计数 / 告警吞吐 / 规则情况。

    数据来源：
      - 运行状态、丢包、包速率、流表、规则条数 ← eve.json 的 stats 事件（engine_stats 表）
      - 告警吞吐 ← events 表最近 window 秒入库的 alert 条数 ÷ window（与列表同源）
      - 规则加载耗时 ← out/rules_load.json（宿主侧 `suricata -T` 实测），stats 里没有该字段
    """
    now = time.time()
    with _read_conn() as conn:
        if conn is None:
            data = {
                "engine": {"state": "no_data", "last_seen": None, "stats_age_sec": None},
                "rules": {"loaded": None, "failed": None, "skipped": None, "last_reload": None},
                "capture": {"packets": None, "drops": None, "ifdrops": None,
                            "errors": None, "drop_rate": None},
                "alerts": {"throughput_per_sec": 0.0, "window_sec": window,
                           "count_in_window": 0, "engine_total": None, "suppressed": None,
                           "engine_rate_per_sec": None},
                "packets_per_sec": None,
                "flow": {"total": None, "active": None},
                "decoder": {"pkts": None, "bytes": None},
                "stats_age_sec": None,
            }
        else:
            data = repository.engine_status(conn, now=now, alert_window_sec=window)
    load = _load_engine_meta()
    data["rules"]["load"] = load
    data["rules"]["load_missing_hint"] = (
        None if load else "未测量：在仓库根目录跑 make engine-cost（冷启动 suricata -T 计时）"
    )
    return data


# ---------------------------------------------------------------- 统计
@router.get("/stats")
def get_stats(
    start: str | None = Query(None, description="起始时间（含），缺省为 end-24h"),
    end: str | None = Query(None, description="结束时间（不含），缺省为当前时间"),
    bucket: str = Query("hour", description="聚合粒度：hour 或 day"),
    top_n: int = Query(DEFAULT_TOP_N, description=f"Top N（1–{MAX_TOP_N}）"),
) -> dict:
    """时间趋势 + Top 源 IP / 签名 / 目的端口，全部基于 alert 事件。"""
    if bucket not in ("hour", "day"):
        raise HTTPException(status_code=400, detail="bucket 只能是 hour 或 day")
    if top_n < 1 or top_n > MAX_TOP_N:
        raise HTTPException(status_code=400, detail=f"top_n 必须在 1–{MAX_TOP_N} 之间")

    end_ts = _parse_time(end, "end")
    if end_ts is None:
        end_ts = datetime.now(timezone.utc).timestamp()
    start_ts = _parse_time(start, "start")
    if start_ts is None:
        start_ts = end_ts - DEFAULT_STATS_HOURS * 3600
    if start_ts > end_ts:
        raise HTTPException(status_code=400, detail="start 不能晚于 end")

    empty = {
        "window": {"start": start_ts, "end": end_ts, "bucket": bucket},
        "trend": [],
        "top_src_ip": [],
        "top_signature": [],
        "top_dest_port": [],
    }
    with _read_conn() as conn:
        if conn is None:
            return empty
        return repository.stats(conn, start=start_ts, end=end_ts, bucket=bucket, top_n=top_n)


# ---------------------------------------------------------------- 规则管理
@router.get("/rules")
def list_rules() -> dict:
    """列出规则文件里的每条规则及启停状态。

    启停状态以规则文件内容为准；operator/updated_at 来自审计 JSON，
    只表示"最近一次是谁在什么时候操作的"，不参与 enabled 判断。
    """
    path = settings.rules_path()
    try:
        parsed = rules.parse_rules(path)
    except rules.RuleFileError as exc:
        logger.error("读取规则文件失败: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    audit = rules.read_audit_state(settings.rules_state_path())
    items = []
    for rule in parsed:
        extra = audit.get(str(rule.sid), {})
        item = rule.as_dict()
        item["operator"] = extra.get("operator")
        item["updated_at"] = extra.get("updated_at")
        items.append(item)

    return {
        "rules_file": path,
        "rule_count": len(items),
        "enabled_count": sum(1 for item in items if item["enabled"]),
        "applied_via": "next_replay",
        "items": items,
    }


@router.post("/rules/{sid}/toggle")
def toggle_rule(
    sid: int = Path(..., ge=1),
    payload: dict | None = Body(None),
    x_operator: str | None = Header(None, alias="X-Operator"),
) -> dict:
    """启用/禁用规则。

    只改文件，不热重载引擎（backend 没有 suricata 二进制与 docker socket）。
    响应里 applied_via=next_replay 是把这件事说清楚，而不是假装已经生效。
    """
    operator = _sanitize_operator(x_operator)
    path = settings.rules_path()

    try:
        current = rules.find_rule(path, sid)
    except rules.RuleFileError as exc:
        logger.error("读取规则文件失败: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if current is None:
        raise HTTPException(status_code=404, detail=f"规则 sid={sid} 不存在")

    requested: bool | None = None
    if payload is not None:
        if "enabled" in payload and payload["enabled"] is not None:
            if not isinstance(payload["enabled"], bool):
                raise HTTPException(status_code=400, detail="enabled 必须是布尔值")
            requested = payload["enabled"]
    target = (not current.enabled) if requested is None else requested

    try:
        updated, updated_at = rules.set_rule_enabled(
            path, sid, target, operator, state_path=settings.rules_state_path()
        )
    except rules.RuleNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rules.RuleFileError as exc:
        logger.error("规则启停失败 sid=%s: %s", sid, exc)
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    logger.info("规则启停完成 sid=%s enabled=%s operator=%s", sid, updated.enabled, operator)
    return {
        "sid": updated.sid,
        "enabled": updated.enabled,
        "previous_enabled": current.enabled,
        "applied_via": "next_replay",
        "rule_check": "parser_only",
        "verified": updated.enabled == target,
        "operator": operator,
        "updated_at": updated_at,
        "note": (
            "规则文件已更新，在线引擎未热重载：下次 make replay / make up 时生效。"
            "语法请用 make rules-check 复核。"
        ),
    }
