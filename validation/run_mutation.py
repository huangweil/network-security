#!/usr/bin/env python3
"""M10 变异测试：生成 4 个变种 pcap → 逐个回放 → 记录每条 sid 的命中数 → 与预判对比。

变种（预判写在 validation/predictions.md，先写再做）：
  V1 scan_highports：扫描目的端口 1–1500 → 1025–2524（其余不变）
  V2 scan_slow    ：间隔 2ms → 1000ms（整段扫描 3 秒 → 25 分钟）
  V3 sqli_encoded ：SQLi URI 全编码（%2527 双重编码 / 关键字逐字符编码 / 拆词）
  V4 sqli_case    ：关键字大小写混写 + 分隔符换成 + / %20 / /**/

为什么把"生成"和"回放"放同一个脚本：
  变异测试的价值是"同一个变种、同一份预判、同一次回放"的可复现对照。分成两个脚本后，
  很容易出现"预判里写的是 A 变种、回放的是 B 文件"这种对不上的情况。

为什么 pcap 落在 validation/variants/ 而不是 data/：
  data/ 是 M7 样本目录，契约是"恰好 6 个 pcap"；变种是实验产物，不该混进去。
  引擎只挂了 ./data 到 /data，所以回放前把文件临时复制成 data/_mut_<name>.pcap，回放完立刻删除。

依赖：宿主机需要 scapy（生成 pcap）+ docker compose（回放）；其余为运行 run_validation 的工具函数。
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_validation as rv  # noqa: E402  复用 Docker 编排与回放工具，避免两份实现漂移

sys.path.insert(0, str(rv.ROOT / "data"))
from scapy.all import IP, TCP, wrpcap  # noqa: E402
import gen_pcap as gp  # noqa: E402  复用已成型的会话构造函数（握手/双向数据/FIN 都验证过）

VARIANTS_DIR = rv.ROOT / "validation" / "variants"
RESULTS_JSON = VARIANTS_DIR / "results.json"
BASE_TS = gp.BASE_TS
SQLI_BASE_TS = gp.SQLI_BASE_TS
ATTACK_SRC = gp.ATTACK_SRC
DST_IP = gp.DST_IP
SCAN_SPORT = 40000  # 与基线一致，便于把"变的是什么、没变的是什么"说清楚


# --------------------------------------------------------------- 变种构造
def _scan(dport_start: int, interval: float, count: int = 1500) -> list:
    """SYN 扫描变种：只改 dport 起点或发送间隔，其余（源、目的、包数）保持不变。

    为什么固定源端口从 40000 连续递增：Scapy 的 RandShort() 每次不同，会破坏"同一变种重跑一致"。
    """
    pkts = []
    for idx in range(count):
        pkt = IP(src=ATTACK_SRC, dst=DST_IP) / TCP(
            sport=SCAN_SPORT + idx, dport=dport_start + idx, flags="S"
        )
        pkt.time = BASE_TS + idx * interval
        pkts.append(pkt)
    return pkts


def _sqli(payloads: tuple[str, ...], count: int = 150) -> list:
    """SQLi 变种：payload 列表循环 count 次，每条独立建连（与基线同样的 7 包/会话结构）。

    为什么源 IP 也按 5 台轮转：与基线一致，避免"单源 150 次建连偶发触发 1000001"这种跨规则噪声
    污染"1000003 检出了几条"的结论（见 agent-log/bugs.md B17）。
    """
    pkts = []
    for idx in range(count):
        payload = payloads[idx % len(payloads)]
        req = (
            f"GET /search?q={payload} HTTP/1.1\r\n"
            "Host: shop.example.com\r\n"
            "User-Agent: td-mutation/1.0\r\n"
            "Accept: */*\r\n"
            "\r\n"
        ).encode()
        pkts += gp._tcp_session(
            SQLI_BASE_TS + idx * 1.0,
            52000 + idx,
            80,
            req,
            gp._http_pair("500 Internal Server Error", b"error"),
            cseq=1000 + idx * 50,
            src=f"10.0.0.{66 + idx % 5}",
        )
    return pkts


# V3：全编码形态——规则只认明文字面，这里刻意不给任何明文关键字
_SQLI_ENCODED: tuple[str, ...] = (
    "1%2527%2520OR%2520%25271%2527%253D%25271",              # 双重编码
    "1%20%55%4E%49%4F%4E%20%53%45%4C%45%43%54%20username",    # union select 逐字符编码
    "1%20UN%2F**%2FION%20SEL%2F**%2FECT%20NULL",              # 关键字拆词 + 编码注释
)

# V4：大小写混写 + 三种分隔符——关键字本身保持明文，只改"写法"
_SQLI_CASE: tuple[str, ...] = (
    "1%27+Or+%271%27%3D%271",
    "1+uNiOn+SeLeCt+username",
    "1%27%20UnIoN/**/SeLeCt%20NULL--",
    "1+aNd+sLeEp(5)",
)


# V3 的事后定位实验（不是预判的一部分）：把三种编码拆开单独回放，
# 用来回答"为什么全编码样本还有 100 条命中"——是哪种编码被引擎/规则还原了。
V3_BREAKDOWN: tuple[dict, ...] = (
    {"id": "V3a", "name": "sqli_v3_double_encoded.pcap", "payload": _SQLI_ENCODED[0],
     "label": "双重编码 %2527%2520OR…"},
    {"id": "V3b", "name": "sqli_v3_char_encoded.pcap", "payload": _SQLI_ENCODED[1],
     "label": "关键字逐字符编码 %55%4E%49%4F%4E…"},
    {"id": "V3c", "name": "sqli_v3_split_word.pcap", "payload": _SQLI_ENCODED[2],
     "label": "关键字拆词 UN%2F**%2FION…"},
)


VARIANTS: tuple[dict, ...] = (
    {
        "id": "V1",
        "name": "scan_highports.pcap",
        "scenario": "SYN 扫描",
        "change": "目的端口 1–1500 → 1025–2524（仍是 1500 个端口，间隔仍 2ms）",
        "target_sid": 1000001,
        "predicted_detected": False,
        "predicted_count": 0,
        "reason": "1000001 目的端口限定 1:1024，高端口不匹配；1000002 源限 $EXTERNAL_NET，本变种源是内网 10.0.0.66",
        "build": lambda: _scan(dport_start=1025, interval=0.002),
    },
    {
        "id": "V2",
        "name": "scan_slow.pcap",
        "scenario": "SYN 扫描",
        "change": "间隔 2ms → 1000ms（1500 个端口 ≈ 25 分钟，端口仍 1–1500）",
        "target_sid": 1000001,
        "predicted_detected": False,
        "predicted_count": 0,
        "reason": "1000001 要求同源 10 秒内 ≥50 个 SYN，1 秒一个只有约 10 个；风险：threshold 计数压缩可能偶发 1–2 条（B17）",
        "build": lambda: _scan(dport_start=1, interval=1.0),
    },
    {
        "id": "V3",
        "name": "sqli_encoded.pcap",
        "scenario": "HTTP SQLi",
        "change": "150 条 URI 全编码：%2527 双重编码 / 关键字 %55%4E%49%4F%4E / 拆词 UN%2F**%2FION",
        "target_sid": 1000003,
        "predicted_detected": False,
        "predicted_count": 0,
        "reason": "1000003 的 pcre 只匹配明文 union/select、'/%27、/**/，规则不做解码与规范化",
        "build": lambda: _sqli(_SQLI_ENCODED),
    },
    {
        "id": "V4",
        "name": "sqli_case.pcap",
        "scenario": "HTTP SQLi",
        "change": "150 条 URI 大小写混写 + 分隔符 + / %20 / /**/（关键字保持明文）",
        "target_sid": 1000003,
        "predicted_detected": True,
        "predicted_count": 150,
        "reason": "1000003 的 pcre 带 /i 且分隔符分支显式覆盖 \\s/+/%20//**/，形态变化不影响命中",
        "build": lambda: _sqli(_SQLI_CASE),
    },
)


# --------------------------------------------------------------- 回放与统计
def write_variant(variant: dict) -> tuple[Path, int]:
    """生成变种 pcap（固定时间戳、固定端口），返回路径与包数。"""
    return _write_pkts(variant["name"], variant["build"]())


def _write_pkts(name: str, pkts: list) -> tuple[Path, int]:
    """排序后写盘。排序是必须的：Suricata 按文件顺序处理，乱序会让同一变种跑出不同结果。"""
    pkts.sort(key=lambda p: float(p.time))
    path = VARIANTS_DIR / name
    wrpcap(str(path), pkts)
    return path, len(pkts)


def alerts_by_sid(eve_path: Path) -> tuple[dict[int, int], dict[int, str]]:
    """解析 eve.json，返回 {sid: 条数} 与 {sid: 首条告警时间}。

    为什么自己解析而不复用 run_validation 的采集链路：变异测试只关心规则在变种上的命中，
    不需要入库与时延；直接读引擎输出能少一层（采集器）变量，出了问题也更容易定位。
    """
    counts: dict[int, int] = {}
    first_ts: dict[int, str] = {}
    if not eve_path.exists():
        return counts, first_ts
    with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("event_type") != "alert":
                continue
            sid = obj.get("alert", {}).get("signature_id")
            if sid is None:
                continue
            counts[sid] = counts.get(sid, 0) + 1
            first_ts.setdefault(sid, obj.get("timestamp", ""))
    return counts, first_ts


def replay_variant(path: Path) -> dict:
    """把变种临时放进 data/（引擎只挂载了 ./data）→ 回放 → 删临时文件。

    用 try/finally 保证临时文件不会留在 data/ 里：M7/M8 的契约是 data/ 恰好 6 个样本。
    """
    temp_name = f"_mut_{path.name}"
    temp_path = rv.PCAP_DIR / temp_name
    shutil.copy2(path, temp_path)
    try:
        rv.clear_engine_logs()
        return rv.replay(temp_name)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="M10 变异测试：生成变种并回放对比")
    parser.add_argument("--skip-replay", action="store_true", help="只生成变种，不回放")
    parser.add_argument(
        "--repeat",
        type=int,
        default=0,
        metavar="N",
        help="对 V2（慢扫）额外重复回放 N 次，记录阈值类规则的条数分布（默认 0）",
    )
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

    VARIANTS_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[mutation] 变种目录：{VARIANTS_DIR.relative_to(rv.ROOT)}")

    generated = []
    for variant in VARIANTS:
        path, count = write_variant(variant)
        generated.append({"variant": variant, "path": path, "packets": count})
        print(f"[mutation] 生成 {path.name}: {count} 包")

    if args.skip_replay:
        return 0

    rv.check_docker()
    previously_running = rv.running_services()
    results = []
    breakdown = []
    try:
        rv.stop_engine_and_collector()
        for item in generated:
            variant, path = item["variant"], item["path"]
            print(f"[mutation] 回放 {variant['id']} {path.name} …", flush=True)
            meta = replay_variant(path)
            counts, first_ts = alerts_by_sid(rv.EVE_HOST)
            target = variant["target_sid"]
            target_count = counts.get(target, 0)
            detected = target_count > 0
            consistent = detected == variant["predicted_detected"]
            note = ""
            if not consistent and variant["id"] == "V2":
                note = "出现告警但按包时间只有约 10 SYN/10s，属 threshold 计数压缩的偶发误报（B17），不代表慢扫被检出"
            results.append({
                "id": variant["id"],
                "pcap": variant["name"],
                "scenario": variant["scenario"],
                "change": variant["change"],
                "target_sid": target,
                "predicted_detected": variant["predicted_detected"],
                "predicted_count": variant["predicted_count"],
                "actual_count": target_count,
                "actual_detected": detected,
                "consistent": consistent,
                "predicted_reason": variant["reason"],
                "note": note,
                "alerts_by_sid": {str(k): v for k, v in sorted(counts.items())},
                "first_alert_by_sid": {str(k): v for k, v in sorted(first_ts.items())},
                "replay": meta,
                "packets": item["packets"],
            })
            print(
                f"[mutation]   {variant['id']}: 目标 sid {target} 命中 {target_count} 条，"
                f"预判 {'检出' if variant['predicted_detected'] else '漏报'} → "
                f"{'一致' if consistent else '不一致'}；全部 sid={counts}",
                flush=True,
            )

        # 事后定位：V3 的三种编码拆开单独跑，看是哪一种被还原成了可匹配的明文
        for item in V3_BREAKDOWN:
            path, count = _write_pkts(item["name"], _sqli((item["payload"],), count=50))
            print(f"[mutation] 定位 {item['id']} {path.name}（{count} 包，50 条请求）…", flush=True)
            meta = replay_variant(path)
            counts, _ = alerts_by_sid(rv.EVE_HOST)
            breakdown.append({
                "id": item["id"],
                "pcap": item["name"],
                "payload": item["payload"],
                "label": item["label"],
                "requests": 50,
                "target_sid": 1000003,
                "actual_count": counts.get(1000003, 0),
                "alerts_by_sid": {str(k): v for k, v in sorted(counts.items())},
                "replay": meta,
            })
            print(
                f"[mutation]   {item['id']}: 50 条请求命中 {counts.get(1000003, 0)} 条",
                flush=True,
            )

        # V2 的重复回放：慢扫是否"稳定漏报"取决于 threshold 计数是否被压缩，
        # 单次回放的 0 条或 N 条都不足以下结论，必须给分布（见 agent-log/bugs.md B23）。
        v2_repeat = {"runs": [], "distribution": []}
        if args.repeat > 0:
            v2_item = next(item for item in generated if item["variant"]["id"] == "V2")
            for idx in range(args.repeat):
                meta = replay_variant(v2_item["path"])
                counts, first_ts = alerts_by_sid(rv.EVE_HOST)
                n = counts.get(1000001, 0)
                v2_repeat["runs"].append({
                    "run": idx + 1,
                    "count_1000001": n,
                    "first_alert": first_ts.get(1000001),
                    "replay": meta,
                })
                v2_repeat["distribution"].append(n)
                print(f"[mutation]   V2 重复#{idx + 1}: 1000001={n}", flush=True)
    finally:
        rv.start_services(previously_running)

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": "validation/run_mutation.py",
        # 用相对路径：结果文件要入库，绝对路径换台机器就没意义，还带出本机目录结构
        "rules_file": "rules/local.rules",
        "variants": results,
        "v3_breakdown": breakdown,
        "v2_repeat": v2_repeat,
    }
    RESULTS_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[mutation] 结果：{RESULTS_JSON.relative_to(rv.ROOT)}")

    mismatches = [r for r in results if not r["consistent"]]
    print(
        f"[mutation] 完成：{len(results)} 个变种，预判一致 {len(results) - len(mismatches)} 个，"
        f"不一致 {len(mismatches)} 个"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
