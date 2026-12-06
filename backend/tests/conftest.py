"""pytest 公共准备：把 backend/ 放进 sys.path，并提供 eve.json 造数工具。

为什么造数要照着真实字段写：字段名一旦和真实 out/eve.json 不一致，
测试会"通过但线上错"。下面的行结构与 M1 回放出来的真实样本逐字段对齐：
  flow 行：timestamp / flow_id / event_type / 五元组 / proto / flow{}
  alert 行：在上面基础上多了 pcap_cnt、alert{signature_id,signature,category,severity,gid,rev,action}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# kill -9 用例要用同一套解释器启动子进程，避免宿主机上多个 python 混用
PYTHON = sys.executable

BASE_TIMESTAMP = "2026-01-01T10:00:00"


def _ts(idx: int) -> str:
    """真实写法带 6 位微秒和 +0000 时区（不是 +00:00），解析器要能吃这种格式。"""
    return f"{BASE_TIMESTAMP}.{idx % 1_000_000:06d}+0000"


def make_flow(idx: int) -> dict:
    """一条 flow 事件；flow_id 固定递增，保证 10 万行每行指纹互不相同。"""
    return {
        "timestamp": _ts(idx),
        "flow_id": 1_000_000 + idx,
        "event_type": "flow",
        "src_ip": "10.0.0.66",
        "src_port": 40000 + (idx % 20000),
        "dest_ip": "10.0.0.5",
        "dest_port": (idx % 1024) + 1,
        "proto": "TCP",
        "flow": {
            "pkts_toserver": 1,
            "pkts_toclient": 0,
            "bytes_toserver": 40,
            "bytes_toclient": 0,
            "state": "new",
            "reason": "shutdown",
        },
    }


def make_alert(
    idx: int,
    *,
    payload_printable: str | None = None,
    payload_b64: str | None = None,
    with_payload_keys: bool = True,
) -> dict:
    """一条 alert 事件。

    注意 with_payload_keys=False 用来复现真实场景：SYN 告警里 alert 对象
    根本没有 payload / payload_printable 键，解析器不能假设它们存在。
    """
    alert = {
        "action": "allowed",
        "gid": 1,
        "signature_id": 1000001,
        "rev": 1,
        "signature": "LOCAL SYN port scan detected",
        "category": "Attempted Information Leak",
        "severity": 2,
    }
    if with_payload_keys:
        if payload_printable is not None:
            alert["payload_printable"] = payload_printable
        if payload_b64 is not None:
            alert["payload"] = payload_b64

    obj = make_flow(idx)
    obj["event_type"] = "alert"
    obj["pcap_cnt"] = idx + 1
    obj["alert"] = alert
    return obj


def make_dns(idx: int, *, qtype: str = "query") -> dict:
    """一条 dns 事件。

    字段名取自真实回放（data/samples/web_dns_tls.eve.jsonl）：
    dns{version,type,id,rrname,rrtype,tx_id,opcode}，answer 另有 qr/rcode/answers/grouped。
    注意 dns 事件没有 app_proto，也没有 signature_*：解析器必须存 NULL。
    """
    dns = {
        "version": 2,
        "type": qtype,
        "id": 4660,
        "rrname": "example.com",
        "rrtype": "A",
        "tx_id": 0,
        "opcode": 0,
    }
    if qtype == "answer":
        dns.update({"qr": True, "aa": True, "rd": True, "rcode": "NOERROR", "flags": "8500"})
    return {
        "timestamp": _ts(idx),
        "flow_id": 5_000_000 + idx,
        "pcap_cnt": idx + 1,
        "event_type": "dns",
        "src_ip": "10.0.0.66",
        "src_port": 53000,
        "dest_ip": "10.0.0.5",
        "dest_port": 53,
        "proto": "UDP",
        "pkt_src": "wire/pcap",
        "dns": dns,
    }


def make_http(idx: int) -> dict:
    """一条 http 事件，字段名取自真实样本。

    真实行里 http 对象只有 hostname / url / http_user_agent / http_content_type，
    没有 http_method（不是漏写，是 Suricata 7 这版输出就这样），不要想当然补字段。
    """
    return {
        "timestamp": _ts(idx),
        "flow_id": 6_000_000 + idx,
        "pcap_cnt": idx + 1,
        "event_type": "http",
        "src_ip": "10.0.0.66",
        "src_port": 51000,
        "dest_ip": "10.0.0.5",
        "dest_port": 80,
        "proto": "TCP",
        "pkt_src": "wire/pcap",
        "tx_id": 0,
        "http": {
            "hostname": "example.com",
            "url": "/index.html",
            "http_user_agent": "td-probe/1.0",
            "http_content_type": "text/html",
        },
    }


def make_tls(idx: int) -> dict:
    """一条 tls 事件：真实缺失 app_proto，只有 tls{sni,version,session_resumed}。"""
    return {
        "timestamp": _ts(idx),
        "flow_id": 7_000_000 + idx,
        "event_type": "tls",
        "src_ip": "10.0.0.66",
        "src_port": 51001,
        "dest_ip": "10.0.0.5",
        "dest_port": 443,
        "proto": "TCP",
        "pkt_src": "stream (flow timeout)",
        "tls": {"session_resumed": True, "sni": "example.com", "version": "TLS 1.2"},
    }


_KIND_BUILDERS = {
    "flow": make_flow,
    "alert": make_alert,
    "dns": make_dns,
    "http": make_http,
    "tls": make_tls,
}


def make_event(idx: int, kind: str = "flow") -> dict:
    """按事件类型造一行，供混排写文件使用。"""
    return _KIND_BUILDERS[kind](idx)


def make_line(obj: dict) -> str:
    """JSON Lines 一行（不带换行符）。"""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def write_lines(
    path: Path,
    count: int,
    *,
    start: int = 0,
    alerts_every: int = 0,
    append: bool = False,
    kinds: tuple[str, ...] = ("flow",),
) -> int:
    """写 count 行事件，返回写入行数。

    alerts_every=N 表示每 N 行放一条 alert；
    kinds 决定其余行按顺序轮换哪几类事件（例如 ("flow","dns","http","tls") 做五类混排）。
    """
    mode = "a" if append else "w"
    with open(path, mode, encoding="utf-8", newline="\n") as fh:
        for i in range(start, start + count):
            is_alert = bool(alerts_every) and (i - start) % alerts_every == 0
            if is_alert:
                obj = make_alert(i)
            else:
                kind = kinds[(i - start) % len(kinds)]
                obj = make_event(i, kind)
            fh.write(make_line(obj) + "\n")
    return count
