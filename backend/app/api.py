"""FastAPI 查询接口（M4）：告警列表/详情、统计、规则管理。

分层约定（详见 .codebuddy/rules/collector-and-api.md）：
  - 本文件只做参数校验、连接管理、响应组装与错误码，不写 SQL；
  - 所有 SQL 在 repository.py，规则文件操作在 rules.py；
  - 连接一律只读（db.connect(..., writable=False)），API 不写事件表；
    唯一的写操作是规则文件与它的审计 JSON。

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
    sort: str = Query("ts_epoch", description="排序字段：ts_epoch/severity/id/dest_port"),
    order: str = Query("desc", description="asc 或 desc"),
    page: int = Query(1),
    page_size: int = Query(DEFAULT_PAGE_SIZE),
) -> dict:
    """告警分页列表。固定只返回 event_type='alert' 的行。"""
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

    with _read_conn() as conn:
        if conn is None:
            return {"items": [], "total": 0, "page": page, "page_size": page_size, "pages": 0}
        return repository.list_alerts(
            conn, filters, page=page, page_size=page_size, sort=sort, order=order
        )


# ---------------------------------------------------------------- 告警详情
@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int = Path(..., ge=1)) -> dict:
    """单条告警详情：原始 eve JSON、规则原文、同一 flow 的关联 flow。"""
    with _read_conn() as conn:
        if conn is None:
            raise HTTPException(status_code=404, detail=f"告警 {alert_id} 不存在")
        item = repository.get_alert(conn, alert_id)
        if item is None:
            raise HTTPException(status_code=404, detail=f"告警 {alert_id} 不存在")
        related = repository.get_related_flows(conn, item.get("flow_id"))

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
    return item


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
