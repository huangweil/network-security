"""eve.json 单行 → 归一化记录（纯函数，便于单测）。

为什么单独成文件：字段映射是 F3 的对外契约，字段名写错会让整条链路（API、前端、
评测）一起错。做成不碰文件、不碰数据库的纯函数后，可以拿真实样例行直接单测。

字段以真实 out/eve.json 为准（不是凭记忆）：
  alert 行 = timestamp / flow_id / pcap_cnt / event_type / 五元组 / proto /
             alert{signature_id, signature, severity, category, ...} / flow{}
  flow  行 = timestamp / flow_id / event_type / 五元组 / proto / flow{} / tcp{}
注意：SYN 这类无载荷的告警，alert 对象里根本没有 payload / payload_printable 两个键，
解析器必须容忍缺失，不能假设它们存在。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
from datetime import datetime

logger = logging.getLogger("td.collector.parser")

# 本轮只归一化这两类；stats 这类统计事件没有五元组，前端也用不上，直接跳过。
SUPPORTED_EVENT_TYPES = frozenset({"alert", "flow"})

_TS_FORMATS = ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z")


def fingerprint(raw: bytes) -> str:
    """sha1(原始行字节) 作为幂等键。

    为什么不用 (event_type, flow_id, timestamp, signature_id) 组合键：
    同一条流在同一时刻可能产生同签名的多条告警（pcap_cnt 不同），组合键会把
    两条真实告警误合并成一条，直接违反"入库行数与输入一致"。
    sha1 只会合并"字节完全相同的重读"，语义上正好对应 kill -9 重放与重复回放。
    代价：语义相同但字节不同的行不会合并——这类重复由 offset 精确续传保证不会产生。
    """
    return hashlib.sha1(raw).hexdigest()


def to_epoch(ts: str | None) -> float | None:
    """把 Suricata 的 ISO8601 转成 epoch 秒，失败返回 None（行照常入库）。

    真实样例：2026-01-01T10:00:00.098000+0000
    这种 "+0000"（无冒号）写法在旧版 datetime.fromisoformat 里不支持，
    所以先按 strptime 两个格式解析，再回退 fromisoformat，避免因时区写法差异丢时间。
    """
    if not ts:
        return None
    text = ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def extract_payload(alert: dict) -> str | None:
    """payload 优先级：payload_printable 明文 → base64 解 alert.payload → None。

    为什么优先明文：Suricata 的 alert.payload 是 base64，直接入库前端会显示乱码；
    payload_printable 是引擎已经转好的可打印摘要，能省一次解码且与引擎一致。
    """
    printable = alert.get("payload_printable")
    if isinstance(printable, str) and printable:
        return printable

    encoded = alert.get("payload")
    if isinstance(encoded, str) and encoded:
        try:
            return base64.b64decode(encoded).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            # payload 损坏不该让整行丢失：记 debug，payload 存 NULL
            logger.debug("base64 解码失败，payload 存 NULL")
    return None


def parse_line(raw: bytes) -> dict | None:
    """解析单行，返回归一化 dict；不支持的事件类型返回 None。

    JSON 损坏时抛 json.JSONDecodeError / UnicodeDecodeError，由采集器捕获记账：
    这种行通常是引擎写盘被截断，跳过即可，不能让它卡住整个读取位置。
    """
    obj = json.loads(raw)
    event_type = obj.get("event_type")
    if event_type not in SUPPORTED_EVENT_TYPES:
        return None

    alert = obj.get("alert") or {}
    return {
        "fingerprint": fingerprint(raw),
        "timestamp": obj.get("timestamp") or "",
        "ts_epoch": to_epoch(obj.get("timestamp")),
        "event_type": event_type,
        "flow_id": obj.get("flow_id"),
        "src_ip": obj.get("src_ip"),
        "src_port": obj.get("src_port"),
        "dest_ip": obj.get("dest_ip"),
        "dest_port": obj.get("dest_port"),
        "proto": obj.get("proto"),
        "app_proto": obj.get("app_proto"),
        # 这三个字段只存在于 alert 行；flow 行里 alert 为空 dict，取到的都是 None
        "signature_id": alert.get("signature_id"),
        "signature": alert.get("signature"),
        "severity": alert.get("severity"),
        "payload": extract_payload(alert) if alert else None,
        "raw_json": raw.decode("utf-8", errors="replace"),
    }
