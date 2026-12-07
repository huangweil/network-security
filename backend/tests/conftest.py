"""pytest 公共准备：把 backend/ 放进 sys.path，并提供 eve.json 造数工具。

为什么造数要照着真实字段写：字段名一旦和真实 out/eve.json 不一致，
测试会"通过但线上错"。下面的行结构与 M1 回放出来的真实样本逐字段对齐：
  flow 行：timestamp / flow_id / event_type / 五元组 / proto / flow{}
  alert 行：在上面基础上多了 pcap_cnt、alert{signature_id,signature,category,severity,gid,rev,action}
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn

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


def make_stats(
    idx: int,
    *,
    timestamp: str | None = None,
    uptime: int = 0,
    kernel_packets: int = 0,
    kernel_drops: int = 0,
    decoder_pkts: int = 0,
    alerts: int = 0,
    suppressed: int = 0,
    rules_loaded: int = 6,
    rules_failed: int = 0,
    rules_skipped: int = 3,
    last_reload: str = "2026-12-07T10:00:00.000000+0000",
) -> dict:
    """一条 stats 事件，字段逐项对齐真实 out/eve.json 的 stats 样本。

    注意真实样本里的几个"坑"：
      - detect.engines 是数组，规则条数在 engines[0] 里，不在 detect 顶层；
      - capture 在 pcap 文件模式下可能整段缺失（这里用参数控制，默认给全）；
      - stats 里**没有**规则加载耗时字段，只有 rules_loaded/last_reload。
    """
    return {
        "timestamp": timestamp or _ts(idx),
        "event_type": "stats",
        "stats": {
            "uptime": uptime,
            "capture": {
                "kernel_packets": kernel_packets,
                "kernel_drops": kernel_drops,
                "errors": 0,
            },
            "decoder": {"pkts": decoder_pkts, "bytes": decoder_pkts * 60},
            "flow": {"total": idx, "active": 1},
            "detect": {
                "alert": alerts,
                "alerts_suppressed": suppressed,
                "engines": [
                    {
                        "id": 0,
                        "last_reload": last_reload,
                        "rules_loaded": rules_loaded,
                        "rules_failed": rules_failed,
                        "rules_skipped": rules_skipped,
                    }
                ],
            },
        },
    }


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

# ---------------------------------------------------------------- 接口层测试公共件
def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_ready(base: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{base}/health", timeout=1):
                return
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.05)
    raise RuntimeError(f"uvicorn 未在 {timeout}s 内就绪")


def http_json(base: str, path: str, method: str = "GET", body: dict | None = None,
              headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"Content-Type": "application/json"} if body is not None else {}
    merged.update(headers or {})
    req = urllib.request.Request(base + path, data=data, method=method, headers=merged)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@pytest.fixture()
def api_server(tmp_path, monkeypatch):
    """真实 uvicorn + 空临时库；用例自己往库里造数（库按请求打开，先起服务后造数没问题）。

    为什么起真服务而不是调函数：状态码、header、响应序列化都是接口契约的一部分，
    直接调函数会把这些层跳过，等于没测。
    """
    db_path = tmp_path / "td.db"
    monkeypatch.setenv("DB_PATH", str(db_path))
    from app.main import app as fastapi_app

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    server = uvicorn.Server(
        uvicorn.Config(fastapi_app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    wait_ready(base)
    try:
        yield {"base": base, "db_path": db_path}
    finally:
        server.should_exit = True
        thread.join(timeout=10)
