"""eve.json 单行 → 归一化记录（纯函数，便于单测）。

为什么单独成文件：字段映射是 F3 的对外契约，字段名写错会让整条链路（API、前端、
评测）一起错。做成不碰文件、不碰数据库的纯函数后，可以拿真实样例行直接单测。

字段来源（不是凭印象，全部取自真实 out/eve.json 回放，样例行见
`data/samples/web_dns_tls.eve.jsonl`）：
  alert = timestamp / flow_id / pcap_cnt / event_type / 五元组 / proto /
          alert{signature_id, signature, severity, category, action, gid, rev} / flow{}
  flow  = timestamp / flow_id / event_type / 五元组 / proto / app_proto / flow{} / tcp{}
  dns   = timestamp / flow_id / pcap_cnt / event_type / 五元组 / proto /
          dns{version, type(query|answer), id, rrname, rrtype, ...}
  http  = timestamp / flow_id / pcap_cnt / event_type / 五元组 / proto / tx_id /
          http{hostname, url, http_user_agent, http_content_type}
  tls   = timestamp / flow_id / event_type / 五元组 / proto / tls{sni, version, session_resumed}
三者都没有 app_proto 与 signature_* 字段：缺失一律存 NULL，不能 KeyError。
无载荷的告警（如 SYN 扫描）里 alert 对象根本没有 payload / payload_printable 键。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
from datetime import datetime, timezone

logger = logging.getLogger("td.collector.parser")

# 五类事件统一入库到 events 表；stats 没有五元组，走独立的 engine_stats 表
# （M10/E3 引擎可观测：运行状态、丢包、规则加载、告警吞吐都从 stats 事件取）。
SUPPORTED_EVENT_TYPES = frozenset({"alert", "flow", "dns", "http", "tls"})
STATS_EVENT_TYPE = "stats"

_TS_FORMATS = ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z")


def fingerprint(raw: bytes) -> str:
    """sha1(原始行字节) 作为幂等键。

    为什么不用 (event_type, flow_id, timestamp, signature_id) 组合键：
    同一条流在同一时刻可能产生同签名的多条告警（pcap_cnt 不同），组合键会把
    两条真实告警误合并成一条，直接违反"入库行数与输入一致"。
    sha1 只会合并"字节完全相同的重读"，语义上正好对应 kill -9 重放。
    代价：语义相同但字节不同的行不会合并（重复回放属于"又跑了一次检测"，
    见 agent-log/bugs.md B5）。
    """
    return hashlib.sha1(raw).hexdigest()


def parse_timestamp(ts: str | None) -> datetime | None:
    """解析 Suricata 的 ISO8601，返回带时区的 datetime；失败返回 None。

    真实样例：2026-01-01T10:00:00.098000+0000
    这种 "+0000"（无冒号）写法在旧版 datetime.fromisoformat 里不支持，
    所以先按 strptime 两个格式解析，再回退 fromisoformat。
    只解析一次、供 epoch 与 utc 两种输出复用，避免同一行重复 parse。
    """
    if not ts or not isinstance(ts, str):
        return None
    text = ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in _TS_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def to_epoch(ts: str | None) -> float | None:
    """ISO8601 → epoch 秒，失败返回 None（行照常入库）。"""
    dt = parse_timestamp(ts)
    return dt.timestamp() if dt is not None else None


def to_utc(ts: str | None) -> str | None:
    """ISO8601 → 规范 UTC 串 `2026-01-01T10:00:00.098000Z`，失败返回 None。

    为什么单独存一列：原始串带 "+0000"，前端展示、跨工具比对都要各写一套解析；
    统一成 Z 结尾的 UTC 串后，字符串排序即时间排序。失败存 NULL 而不是空串，
    避免"空串"被当成合法时间参与过滤。
    """
    dt = parse_timestamp(ts)
    if dt is None:
        return None
    if dt.tzinfo is None:
        # 引擎理论上总带时区；真缺时按 UTC 处理，不悄悄用本地时区（会让指标偏移 8 小时）
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def extract_payload(alert: dict) -> str | None:
    """payload 优先级：payload_printable 明文 → base64 解 alert.payload → None。

    为什么优先明文：Suricata 的 alert.payload 是 base64，直接入库前端会显示乱码；
    payload_printable 是引擎已经转好的可打印摘要，能省一次解码且与引擎一致。
    绝不能把 SGVsbG8= 这类 base64 原文存进库。
    """
    if not isinstance(alert, dict):
        return None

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


def _alert_fields(alert) -> dict:
    """签名类字段只存在于 alert 事件；其余四类一律 None。

    为什么集中成一个函数：五类事件共用同一份取值逻辑，将来加 severity 归一
    （1–3 映射到高/中/低）只改这一处。
    """
    if not isinstance(alert, dict) or not alert:
        return {"signature_id": None, "signature": None, "severity": None, "payload": None}
    return {
        "signature_id": alert.get("signature_id"),
        "signature": alert.get("signature"),
        "severity": alert.get("severity"),
        # payload 只有 alert 有语义；dns/http/tls 事件不存在 alert.payload
        "payload": extract_payload(alert),
    }


def _as_int(value) -> int | None:
    """stats 里的数字一律按整数落库；缺失/非法存 None，不写 0。

    为什么区分 None 与 0：`kernel_drops: 0` 是"确实没丢包"，
    字段缺失是"这个引擎/运行模式不提供该指标"。把两者都写成 0 会让面板
    理直气壮地显示"零丢包"，而实际只是没数据。
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value))
        except ValueError:
            return None
    return None


def parse_stats(raw: bytes) -> dict | None:
    """解析 stats 事件 → engine_stats 行；非 stats 事件返回 None。

    字段全部取自真实 `out/eve.json` 的 stats 样例（2026-12-07 在线抓包产出），
    不按印象补字段。真实结构：
      stats.uptime                          引擎运行秒数（pcap 单次回放时恒为 0）
      stats.capture{kernel_packets,kernel_drops,errors,afpacket{...}}
                                            抓包层计数（pcap 文件模式下可能整段缺失）
      stats.decoder{pkts,bytes,...}          解码包数/字节
      stats.flow{total,active,...}           流表
      stats.detect{alert,alerts_suppressed,engines[{id,last_reload,rules_loaded,...}]}
                                            检测层：累计告警、被阈值压制的条数、各 engine 的规则加载情况
    注意：**stats 事件里没有"规则加载耗时"**，只有 rules_loaded/last_reload。
    耗时由 `validation/measure_rules_load.py` 冷启动 `suricata -T` 实测后落盘，
    由 API 合并进响应（见 docs/自验报告.md）。
    """
    obj = json.loads(raw)
    if obj.get("event_type") != STATS_EVENT_TYPE:
        return None

    stats = obj.get("stats") if isinstance(obj.get("stats"), dict) else {}
    capture = stats.get("capture") if isinstance(stats.get("capture"), dict) else {}
    decoder = stats.get("decoder") if isinstance(stats.get("decoder"), dict) else {}
    flow = stats.get("flow") if isinstance(stats.get("flow"), dict) else {}
    detect = stats.get("detect") if isinstance(stats.get("detect"), dict) else {}
    engines = detect.get("engines") if isinstance(detect.get("engines"), list) else []
    engine = engines[0] if engines and isinstance(engines[0], dict) else {}

    ts = obj.get("timestamp")
    return {
        "fingerprint": fingerprint(raw),
        "timestamp": ts or "",
        "ts_utc": to_utc(ts),
        "ts_epoch": to_epoch(ts),
        "uptime": _as_int(stats.get("uptime")),
        "kernel_packets": _as_int(capture.get("kernel_packets")),
        "kernel_drops": _as_int(capture.get("kernel_drops")),
        "kernel_ifdrops": _as_int(capture.get("kernel_ifdrops")),
        "capture_errors": _as_int(capture.get("errors")),
        "decoder_pkts": _as_int(decoder.get("pkts")),
        "decoder_bytes": _as_int(decoder.get("bytes")),
        "flow_total": _as_int(flow.get("total")),
        "flow_active": _as_int(flow.get("active")),
        "rules_loaded": _as_int(engine.get("rules_loaded")),
        "rules_failed": _as_int(engine.get("rules_failed")),
        "rules_skipped": _as_int(engine.get("rules_skipped")),
        "engine_last_reload": engine.get("last_reload"),
        "alerts_total": _as_int(detect.get("alert")),
        "alerts_suppressed": _as_int(detect.get("alerts_suppressed")),
        "raw_json": raw.decode("utf-8", errors="replace"),
    }


def parse_line(raw: bytes) -> dict | None:
    """解析单行，返回归一化 dict；不支持的事件类型返回 None。

    JSON 损坏时抛 json.JSONDecodeError / UnicodeDecodeError，由采集器捕获记账：
    这种行通常是引擎写盘被截断，跳过即可，不能让它卡住整个读取位置。
    """
    obj = json.loads(raw)
    event_type = obj.get("event_type")
    if event_type not in SUPPORTED_EVENT_TYPES:
        return None

    ts = obj.get("timestamp")
    dt = parse_timestamp(ts)

    row = {
        "fingerprint": fingerprint(raw),
        "timestamp": ts or "",
        "ts_utc": to_utc(ts),
        "ts_epoch": dt.timestamp() if dt is not None else None,
        "event_type": event_type,
        # 五元组与协议对五类事件都存在；个别事件缺字段时留 None（例如 dns 也有端口）
        "flow_id": obj.get("flow_id"),
        "src_ip": obj.get("src_ip"),
        "src_port": obj.get("src_port"),
        "dest_ip": obj.get("dest_ip"),
        "dest_port": obj.get("dest_port"),
        "proto": obj.get("proto"),
        # dns/http/tls 事件本身没有 app_proto 键，只有 flow 事件有 → 缺失存 NULL
        "app_proto": obj.get("app_proto"),
    }
    row.update(_alert_fields(obj.get("alert")))
    row["raw_json"] = raw.decode("utf-8", errors="replace")
    return row
