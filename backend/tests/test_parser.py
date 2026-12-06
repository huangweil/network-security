"""解析器用例（M3 验收）。

覆盖三件事：
1. 五类事件都能归一化，缺字段一律 null 兜底；
2. payload 的三种状态（payload_printable 有值 / 为空回退 base64 / 两键都缺），
   以及"绝不能把 base64 原文入库"；
3. ts_utc 规范化与非法时间兜底。

样例行全部照着真实回放结果构造（真实样本见 data/samples/web_dns_tls.eve.jsonl），
不凭印象编字段名。
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from app import parser
from conftest import make_alert, make_flow, make_line, make_dns, make_http, make_tls

REAL_SAMPLE = Path(__file__).resolve().parents[2] / "data" / "samples" / "web_dns_tls.eve.jsonl"


def _parse(obj: dict) -> dict | None:
    return parser.parse_line(make_line(obj).encode("utf-8"))


# ------------------------------------------------------------------ 真实样本
def test_real_alert_and_flow_lines() -> None:
    """验收第一条：真实结构的 alert + flow 各一条 → 两条结构化记录。"""
    alert_row = _parse(make_alert(0, with_payload_keys=False))  # 真实 SYN 告警没有 payload 键
    flow_row = _parse(make_flow(1))

    assert alert_row is not None and flow_row is not None
    assert alert_row["event_type"] == "alert"
    assert alert_row["signature_id"] == 1000001
    assert alert_row["signature"] == "LOCAL SYN port scan detected"
    assert alert_row["severity"] == 2
    assert alert_row["payload"] is None, "无载荷告警的 payload 必须是 NULL"

    assert flow_row["event_type"] == "flow"
    assert flow_row["signature_id"] is None, "flow 事件没有签名，必须 NULL"
    assert flow_row["src_ip"] == "10.0.0.66"
    assert flow_row["dest_port"] == (1 % 1024) + 1


def test_real_sample_file_parses() -> None:
    """把仓库里留档的真实 dns/http/tls 行喂给解析器，防止字段名漂移。"""
    assert REAL_SAMPLE.exists(), f"缺少真实样本文件：{REAL_SAMPLE}"
    rows = []
    for line in REAL_SAMPLE.read_bytes().splitlines():
        if not line.strip():
            continue
        row = parser.parse_line(line)
        assert row is not None
        rows.append(row)

    types = [r["event_type"] for r in rows]
    assert types.count("dns") == 2 and types.count("http") == 1 and types.count("tls") == 1

    tls_row = next(r for r in rows if r["event_type"] == "tls")
    assert tls_row["dest_port"] == 443
    assert tls_row["payload"] is None
    assert "example.com" in tls_row["raw_json"], "tls.sni 必须保留在 raw_json 里"


# ------------------------------------------------------------------ payload 三态
def test_payload_printable_preferred() -> None:
    row = _parse(make_alert(2, payload_printable="GET /?id=1 HTTP/1.1"))
    assert row is not None
    assert row["payload"] == "GET /?id=1 HTTP/1.1"


def test_payload_printable_empty_falls_back_to_base64() -> None:
    """payload_printable 是空串时必须回退解码 base64，且结果是明文。"""
    encoded = base64.b64encode(b"POST /login HTTP/1.1").decode("ascii")
    obj = make_alert(3, payload_b64=encoded)
    obj["alert"]["payload_printable"] = ""  # 真实场景：字段存在但为空
    row = _parse(obj)

    assert row is not None
    assert row["payload"] == "POST /login HTTP/1.1"
    assert encoded not in (row["payload"] or ""), "绝不能把 base64 原文当明文入库"


def test_payload_keys_missing_is_null() -> None:
    row = _parse(make_alert(4, with_payload_keys=False))
    assert row is not None
    assert row["payload"] is None


def test_invalid_base64_is_null_not_crash() -> None:
    row = _parse(make_alert(5, payload_b64="这不是base64!!"))
    assert row is not None
    assert row["payload"] is None


def test_base64_never_stored_verbatim() -> None:
    """SGV... 这类串绝不能原样出现在 payload 里（用户点名的硬要求）。"""
    encoded = base64.b64encode("Hello".encode("utf-8")).decode("ascii")
    assert encoded.startswith("SGVsbG8")
    row = _parse(make_alert(6, payload_b64=encoded))
    assert row is not None
    assert row["payload"] == "Hello"


# ------------------------------------------------------------------ 五类归一化
@pytest.mark.parametrize(
    "kind,builder,proto,dest_port,builder_kwargs",
    [
        ("flow", make_flow, "TCP", (0 % 1024) + 1, {}),
        ("dns", make_dns, "UDP", 53, {}),
        ("http", make_http, "TCP", 80, {}),
        ("tls", make_tls, "TCP", 443, {}),
    ],
)
def test_protocol_events_normalized(kind, builder, proto, dest_port, builder_kwargs) -> None:
    obj = builder(0, **builder_kwargs)
    row = _parse(obj)

    assert row is not None
    assert row["event_type"] == kind
    assert row["proto"] == proto
    assert row["dest_port"] == dest_port
    assert row["src_ip"] == "10.0.0.66"
    # dns/http/tls/flow 都没有签名信息 → NULL
    assert row["signature_id"] is None and row["signature"] is None and row["severity"] is None
    # 只有 alert 才有 payload
    assert row["payload"] is None
    # 这三类事件不携带 app_proto，必须 NULL 而不是 KeyError
    assert row["app_proto"] is None


def test_unsupported_event_type_returns_none() -> None:
    stats = {
        "timestamp": "2026-01-01T10:00:00.000000+0000",
        "event_type": "stats",
        "stats": {"uptime": 1},
    }
    assert _parse(stats) is None


def test_missing_fields_do_not_crash() -> None:
    """极端情况：只有 event_type，其余全缺 → 仍返回记录，字段为 NULL。"""
    row = _parse({"event_type": "dns"})
    assert row is not None
    assert row["src_ip"] is None
    assert row["dest_port"] is None
    assert row["timestamp"] == ""
    assert row["ts_epoch"] is None and row["ts_utc"] is None


# ------------------------------------------------------------------ 时间字段
def test_ts_utc_and_ts_epoch_consistent() -> None:
    row = _parse(make_flow(0))
    assert row is not None
    assert row["timestamp"] == "2026-01-01T10:00:00.000000+0000"
    assert row["ts_utc"] == "2026-01-01T10:00:00.000000Z"
    assert row["ts_epoch"] == pytest.approx(1767261600.0)


def test_ts_utc_normalizes_non_utc_offset() -> None:
    """带 +0800 的时间要换算到 UTC，不能原样贴个 Z 了事。"""
    obj = make_flow(0)
    obj["timestamp"] = "2026-01-01T18:00:00.000000+0800"
    row = _parse(obj)

    assert row is not None
    assert row["ts_utc"] == "2026-01-01T10:00:00.000000Z"
    assert row["ts_epoch"] == pytest.approx(1767261600.0)


def test_invalid_timestamp_keeps_row_with_null_time() -> None:
    obj = make_flow(0)
    obj["timestamp"] = "not-a-time"
    row = _parse(obj)

    assert row is not None, "时间解析失败不能丢行"
    assert row["ts_epoch"] is None
    assert row["ts_utc"] is None


# ------------------------------------------------------------------ 辅助函数契约
def test_fingerprint_stable_and_distinct() -> None:
    line = make_line(make_flow(0)).encode("utf-8")
    assert parser.fingerprint(line) == parser.fingerprint(line)
    assert parser.fingerprint(line) != parser.fingerprint(make_line(make_flow(1)).encode("utf-8"))
