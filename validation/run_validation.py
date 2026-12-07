#!/usr/bin/env python3
"""M9 评测脚本：回放全部 pcap → 采集入库 → 与 ground truth 比对 → report.json / report.md。

一条命令（make validate / python validation/run_validation.py）完成四件事：
  1. 逐个 pcap 离线回放，结果写 out/eve.json（每次先清空，避免上一份的告警串到下一份）；
  2. 用仓库里的采集器代码（backend/app/collector.py）把 eve.json 收进 SQLite；
  3. 按 ground truth 的 sid + 五元组 + 时间窗逐条比对，算出每场景 P/R/F1 与总体指标；
  4. 把同一份结果数据同时写成 report.json 与 report.md（md 不重新算数，避免两份数字打架）。

为什么采集器跑在宿主机而不是容器里：
  - 容器里写的是命名卷 db-data，宿主机读不到文件，只能再起一个容器把库拷出来，
    多一层拷贝就多一处可能失败的地方；
  - 采集器只依赖标准库（sqlite3 / json），在宿主机上跑的是**同一份代码**，只换路径；
  - 用独立的 validation/.tmp/td_eval.db，不碰线上 td.db，重复跑结果可复现（每次开始前删库）。
这个偏差写在报告"口径与假设"里，不藏着。

为什么重复告警默认算误报（可用 --no-repeats-as-fp 关掉）：
  ground truth 的 max_count 是"这条期望最多该产生几条告警"，超出部分要么是对正常请求
  误报（如 SQLi 规则打了正常搜索词），要么是同一条攻击被反复告警。两种都会让指标虚高，
  所以默认计入 FP，并在报告里逐条列出可解释的原因；关掉开关时改用 min_count 作为计数上限。

退出码口径：只要报告生成成功就返回 0。评测结果（有漏报/误报）是**数据**，不是脚本错误，
用非 0 退出码会让 CI/人工把"检出率不达标"误当成"脚本挂了"。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
GT_DIR = ROOT / "validation" / "ground_truth"
REPORT_JSON = ROOT / "validation" / "report.json"
REPORT_MD = ROOT / "validation" / "report.md"
EVAL_DB = ROOT / "validation" / ".tmp" / "td_eval.db"
EVE_HOST = ROOT / "out" / "eve.json"
PCAP_DIR = ROOT / "data"
RULE_STATE = ROOT / "rules" / ".rule_state.json"

SURICATA_CFG = "/etc/suricata/suricata.yaml"
EVE_IN_CONTAINER = "/var/log/suricata/eve.json"
FAST_IN_CONTAINER = "/var/log/suricata/fast.log"

# 引擎输出里的致命/错误行；只用来提示"回放本身是否健康"，不参与命中判定
_ERROR_RE = re.compile(r"(?i)\b(error|fatal|failed to)\b")

REPEATS_AS_FP_DEFAULT = True


# --------------------------------------------------------------- 通用小工具
def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds")


def to_epoch(value: Any) -> float | None:
    """把 '2026-01-01T10:00:00Z' / '...+0000' / datetime / float 统一转 epoch 秒。"""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.timestamp()
    text = str(value).strip()
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(str(value).strip(), fmt).timestamp()
        except ValueError:
            continue
    return None


def run_cmd(cmd: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None,
            timeout: int = 900) -> subprocess.CompletedProcess:
    """跑外部命令并收集输出。不吞异常：调用方决定失败算什么。"""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        timeout=timeout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


# --------------------------------------------------------------- Docker 编排
def compose(*args: str, timeout: int = 900) -> subprocess.CompletedProcess:
    return run_cmd(["docker", "compose", *args], timeout=timeout)


def check_docker() -> str:
    """确认 docker compose 可用，返回版本串；不可用直接给能照做的错误信息。"""
    try:
        result = compose("version", timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"[validate] 无法执行 docker compose：{exc}") from exc
    if result.returncode != 0:
        raise SystemExit(
            "[validate] docker compose 不可用，请先启动 Docker Desktop。\n"
            f"stdout: {result.stdout.strip()}\nstderr: {result.stderr.strip()}"
        )
    return (result.stdout or result.stderr).strip().splitlines()[0]


def running_services() -> list[str]:
    """记录评测前哪些服务在跑，结束后原样恢复（不擅自改变用户环境）。"""
    result = compose("ps", "--services", "--filter", "status=running", timeout=60)
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def stop_engine_and_collector() -> None:
    """回放前必须停掉常驻引擎与采集器：
    常驻引擎也在往同一份 eve.json 写，会和离线回放互相截断；采集器边写边读会读到半截。
    """
    compose("stop", "collector", "suricata", timeout=180)


def start_services(names: list[str]) -> None:
    if not names:
        return
    compose("start", *names, timeout=300)


def clear_engine_logs() -> None:
    """清空 eve.json / fast.log。用容器删而不是宿主机删：
    文件由容器内的 root 创建，宿主机用户不一定有删除权限；这里复用同一份挂载最稳。
    """
    compose(
        "run", "--rm", "--entrypoint", "sh", "suricata",
        "-c", f"rm -f {EVE_IN_CONTAINER} {FAST_IN_CONTAINER}",
        timeout=300,
    )


def replay(pcap_name: str) -> dict:
    """单文件离线回放，返回退出码/耗时/错误行（不在此处判定命中）。"""
    started = time.monotonic()
    result = compose(
        "run", "--rm", "suricata",
        "-r", f"/data/{pcap_name}",
        "-l", "/var/log/suricata",
        "-c", SURICATA_CFG,
        timeout=900,
    )
    elapsed = time.monotonic() - started
    output = f"{result.stdout}\n{result.stderr}"
    error_lines = [line.strip() for line in output.splitlines() if _ERROR_RE.search(line)]
    return {
        "exit_code": result.returncode,
        "wall_seconds": round(elapsed, 3),
        "error_lines": len(error_lines),
        "error_samples": error_lines[:5],
    }


# --------------------------------------------------------------- 采集与读取
def count_raw_alerts() -> tuple[int, int]:
    """统计 eve.json 里的 alert 行数（原始条数，用于算去重率）与坏行数。

    为什么不用 jq/Scapy：宿主机可能没装，而"没装工具"被当成"没告警"是典型假阴性。
    """
    if not EVE_HOST.exists():
        return 0, 0
    raw = 0
    bad = 0
    with EVE_HOST.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if isinstance(obj, dict) and obj.get("event_type") == "alert":
                raw += 1
    return raw, bad


def collect_once() -> dict:
    """跑一次采集器（--once：追平文件末尾就退出）。

    环境变量指向宿主机路径，库写到 validation/.tmp，不污染 db-data 卷里的 td.db。
    """
    env = dict(os.environ)
    env["EVE_PATH"] = str(EVE_HOST)
    env["DB_PATH"] = str(EVAL_DB)
    env["POLL_INTERVAL_SEC"] = "0"
    env["COLLECTOR_BATCH_BYTES"] = str(4 * 1024 * 1024)
    env["LOG_LEVEL"] = "WARNING"
    result = run_cmd(
        [sys.executable, "-m", "app.collector", "--once"],
        cwd=ROOT / "backend",
        env=env,
        timeout=600,
    )
    return {
        "exit_code": result.returncode,
        "stdout_tail": result.stdout.strip().splitlines()[-3:],
        "stderr_tail": result.stderr.strip().splitlines()[-3:],
    }


def last_event_id() -> int:
    if not EVAL_DB.exists():
        return 0
    conn = sqlite3.connect(str(EVAL_DB))
    try:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
        return int(row[0] or 0)
    finally:
        conn.close()


def read_alerts(after_id: int) -> list[dict]:
    """读本轮新入库的 alert 行。按 id 而不是按时间筛：
    场景之间时间窗不重叠，但"这一轮到底写进来哪些行"只有 id 边界能精确回答。
    """
    if not EVAL_DB.exists():
        return []
    conn = sqlite3.connect(str(EVAL_DB))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, ts_epoch, received_at, src_ip, src_port,
                   dest_ip, dest_port, proto, signature_id, signature, raw_json
              FROM events
             WHERE event_type = 'alert' AND id > ?
             ORDER BY ts_epoch, id
            """,
            (after_id,),
        ).fetchall()
    finally:
        conn.close()

    alerts = []
    for row in rows:
        item = dict(row)
        epoch = to_epoch(item.get("ts_epoch"))
        if epoch is None:
            epoch = to_epoch(item.get("timestamp"))
        item["epoch"] = epoch
        item["flow_start_epoch"] = _flow_start(item.get("raw_json"), epoch)
        alerts.append(item)
    return alerts


def _flow_start(raw_json: str | None, fallback: float | None) -> float | None:
    """取该告警所属流的首包时间（eve 的 flow.start）。

    为什么不用告警自身时间戳充数：threshold 类规则的告警发生在流开始之后，
    用告警时间会把时延算小。取不到 flow.start 时才回落到告警时间，并在报告里注明。
    """
    if raw_json:
        try:
            obj = json.loads(raw_json)
            start = (obj.get("flow") or {}).get("start")
            epoch = to_epoch(start)
            if epoch is not None:
                return epoch
        except (json.JSONDecodeError, AttributeError):
            pass
    return fallback


# --------------------------------------------------------------- ground truth
def load_ground_truth(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    # 字段缺失时给出可定位的错误，而不是在后面某处 KeyError
    for key in ("pcap", "scenario", "benign", "expected_alerts"):
        if key not in data:
            raise SystemExit(f"[validate] {path.name} 缺少字段 {key}")
    for idx, exp in enumerate(data["expected_alerts"]):
        for key in ("sid", "src_ip", "dst_ip", "dst_port_range", "window", "min_count"):
            if key not in exp:
                raise SystemExit(f"[validate] {path.name} expected_alerts[{idx}] 缺少字段 {key}")
        window = exp["window"]
        if not window.get("start") or not window.get("end"):
            raise SystemExit(f"[validate] {path.name} expected_alerts[{idx}] 时间窗为空")
        lo, hi = exp["dst_port_range"]
        if lo > hi:
            raise SystemExit(f"[validate] {path.name} expected_alerts[{idx}] 端口区间颠倒")
    return data


def alert_matches(alert: dict, exp: dict) -> bool:
    """命中口径：sid + 五元组（目的端口在区间内）+ 时间落在窗口内，全部满足才算命中。"""
    if alert.get("signature_id") != exp["sid"]:
        return False
    if alert.get("src_ip") != exp["src_ip"] or alert.get("dest_ip") != exp["dst_ip"]:
        return False
    lo, hi = exp["dst_port_range"]
    port = alert.get("dest_port")
    if port is None or not (lo <= int(port) <= hi):
        return False
    proto = str(alert.get("proto") or "").upper()
    if exp.get("proto") and proto != str(exp["proto"]).upper():
        return False
    start = to_epoch(exp["window"]["start"])
    end = to_epoch(exp["window"]["end"])
    epoch = alert.get("epoch")
    if start is None or end is None or epoch is None:
        return False
    return start <= epoch <= end


def evaluate(gt: dict, alerts: list[dict], *, repeats_as_fp: bool) -> dict:
    """按期望逐条比对，返回该场景的全部指标与可解释明细。

    每条告警最多归属一条期望（先到先得，按 ground truth 中的顺序）：
    本项目的期望之间按 src_ip / 场景互斥，不会出现"一条告警同时算给两条期望"的重复计数。
    """
    expectations = gt["expected_alerts"]
    assignment = [-1] * len(alerts)
    matched_by_exp: list[list[dict]] = [[] for _ in expectations]

    for i, alert in enumerate(alerts):
        for j, exp in enumerate(expectations):
            if alert_matches(alert, exp):
                assignment[i] = j
                matched_by_exp[j].append(alert)
                break

    tp = 0
    fp = 0
    exp_rows = []
    latency_pkg: list[float] = []
    latency_replay: list[float] = []
    replay_started_epoch = gt["_replay_started_epoch"]

    for j, exp in enumerate(expectations):
        matched = matched_by_exp[j]
        min_count = int(exp["min_count"])
        max_count = int(exp.get("max_count", min_count))
        if max_count < min_count:
            max_count = min_count
        count = len(matched)
        hit = count >= min_count
        # 重复告警口径：超出 max_count 的部分算 FP；关掉开关时一律算 TP（但会在报告里注明）
        over = max(0, count - max_count) if repeats_as_fp else 0
        tp_j = count - over
        tp += tp_j
        fp += over
        exp_rows.append({
            "sid": exp["sid"],
            "msg": exp.get("msg", ""),
            "src_ip": exp["src_ip"],
            "dst_ip": exp["dst_ip"],
            "dst_port_range": list(exp["dst_port_range"]),
            "proto": exp.get("proto"),
            "window": exp["window"],
            "min_count": min_count,
            "max_count": max_count,
            "matched_count": count,
            "hit": hit,
            "shortfall": max(0, min_count - count),
            "repeat_alerts": over,
        })
        # 时延只统计被认定为 TP 的那部分告警（超出的重复告警时延无意义）
        for alert in matched[:tp_j]:
            _add_latency(alert, replay_started_epoch, latency_pkg, latency_replay)

    # 未归属任何期望的告警 = 五元组/时间窗完全对不上 → 误报
    unmatched = [alerts[i] for i in range(len(alerts)) if assignment[i] < 0]
    fp += len(unmatched)

    hits = sum(1 for row in exp_rows if row["hit"])
    total_min = sum(int(exp["min_count"]) for exp in expectations)
    total_matched_for_recall = sum(min(row["matched_count"], row["min_count"]) for row in exp_rows)

    recall_expectation = (hits / len(exp_rows)) if exp_rows else None
    recall_alert = (total_matched_for_recall / total_min) if total_min else None
    precision = (tp / (tp + fp)) if (tp + fp) else 1.0  # 无告警时按"没有误报"记 1.0，报告中注明

    f1 = None
    if recall_alert is not None and (precision + recall_alert) > 0:
        f1 = 2 * precision * recall_alert / (precision + recall_alert)

    missing = [row for row in exp_rows if not row["hit"]]

    false_positives = []
    fp_reason = (
        "负样本：按定义产生任何告警都是误报"
        if gt["benign"]
        else "未命中任何期望（sid/五元组/时间窗不匹配）"
    )
    for alert in unmatched:
        false_positives.append(_fp_row(alert, fp_reason))
    for j, exp in enumerate(expectations):
        if not repeats_as_fp:
            continue
        max_count = int(exp.get("max_count", exp["min_count"]))
        for alert in matched_by_exp[j][max_count:]:
            false_positives.append(
                _fp_row(alert, f"重复告警：sid={exp['sid']} 期望最多 {max_count} 条，该条超出上界")
            )

    return {
        "benign": bool(gt["benign"]),
        "expectations": exp_rows,
        "tp": tp,
        "fp": fp,
        "fn": len(missing),
        "fp_unmatched": len(unmatched),
        "fp_repeats": fp - len(unmatched),
        "recall_expectation": recall_expectation,
        "recall_alert": recall_alert,
        "precision": precision,
        "f1": f1,
        "latency_pkg_to_ingest_ms": _stats(latency_pkg),
        "latency_replay_to_ingest_ms": _stats(latency_replay),
        "missing": missing,
        "false_positives": false_positives,
    }


def _add_latency(alert: dict, replay_started_epoch: float, pkg: list[float], replay: list[float]) -> None:
    received = to_epoch(alert.get("received_at"))
    if received is None:
        return
    flow_start = alert.get("flow_start_epoch")
    if flow_start is not None:
        pkg.append((received - flow_start) * 1000.0)
    replay.append((received - replay_started_epoch) * 1000.0)


def _stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "mean": None, "max": None}
    return {"n": len(values), "mean": round(sum(values) / len(values), 1), "max": round(max(values), 1)}


def _fp_row(alert: dict, reason: str) -> dict:
    return {
        "id": alert.get("id"),
        "timestamp": alert.get("timestamp"),
        "sid": alert.get("signature_id"),
        "signature": alert.get("signature"),
        "src": f"{alert.get('src_ip')}:{alert.get('src_port')}",
        "dst": f"{alert.get('dest_ip')}:{alert.get('dest_port')}",
        "proto": alert.get("proto"),
        "reason": reason,
    }


# --------------------------------------------------------------- 场景执行
def reset_eval_db(keep: bool) -> None:
    EVAL_DB.parent.mkdir(parents=True, exist_ok=True)
    if keep:
        return
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(EVAL_DB) + suffix)
        if path.exists():
            path.unlink()


def run_scenario(gt: dict, *, repeats_as_fp: bool) -> dict:
    pcap_name = gt["pcap"]
    pcap_path = PCAP_DIR / pcap_name
    if not pcap_path.exists():
        raise SystemExit(f"[validate] 找不到 {pcap_path}，请先跑 python data/gen_pcap.py")

    clear_engine_logs()
    before_id = last_event_id()
    replay_started = now_utc()
    replay_meta = replay(pcap_name)
    raw_alerts, bad_lines = count_raw_alerts()
    ingest_meta = collect_once()
    alerts = read_alerts(before_id)

    gt = dict(gt)
    gt["_replay_started_epoch"] = replay_started.timestamp()
    metrics = evaluate(gt, alerts, repeats_as_fp=repeats_as_fp)

    inserted = len(alerts)
    dedup_removed = max(0, raw_alerts - inserted)
    dedup_rate = (dedup_removed / raw_alerts) if raw_alerts else 0.0

    return {
        "scenario": gt["scenario"],
        "pcap": pcap_name,
        "benign": bool(gt["benign"]),
        "description": gt.get("description", ""),
        "replay": replay_meta,
        "ingest": {
            **ingest_meta,
            "raw_alerts": raw_alerts,
            "inserted_alerts": inserted,
            "dedup_removed": dedup_removed,
            "dedup_rate": round(dedup_rate, 4),
            "bad_lines": bad_lines,
        },
        "expectation_count": len(gt["expected_alerts"]),
        # 期望明细里把 max_count 也带上，报告里不用回头翻 ground truth
        **{k: metrics[k] for k in (
            "tp", "fp", "fn", "fp_unmatched", "fp_repeats",
            "recall_expectation", "recall_alert", "precision", "f1",
            "latency_pkg_to_ingest_ms", "latency_replay_to_ingest_ms",
            "expectations", "missing", "false_positives",
        )},
        "known_limitations": list(gt.get("known_limitations", [])),
        "result": _result_label(metrics, gt),
    }


def _result_label(metrics: dict, gt: dict) -> str:
    """场景判定：负样本看有没有告警；攻击样本看有没有漏检/误报。"""
    if gt["benign"]:
        return "PASS" if metrics["fp"] == 0 else "FAIL"
    if metrics["fn"] == 0 and metrics["fp"] == 0:
        return "PASS"
    return "FAIL"


# --------------------------------------------------------------- 报告
def build_totals(scenarios: list[dict], repeats_as_fp: bool) -> dict:
    expectations_total = sum(s["expectation_count"] for s in scenarios)
    hits = sum(sum(1 for row in s["expectations"] if row["hit"]) for s in scenarios)
    tp = sum(s["tp"] for s in scenarios)
    fp = sum(s["fp"] for s in scenarios)
    raw = sum(s["ingest"]["raw_alerts"] for s in scenarios)
    inserted = sum(s["ingest"]["inserted_alerts"] for s in scenarios)

    total_min = sum(row["min_count"] for s in scenarios for row in s["expectations"])
    matched_for_recall = sum(
        min(row["matched_count"], row["min_count"]) for s in scenarios for row in s["expectations"]
    )
    recall_alert = (matched_for_recall / total_min) if total_min else None
    precision = (tp / (tp + fp)) if (tp + fp) else 1.0
    f1 = None
    if recall_alert is not None and (precision + recall_alert) > 0:
        f1 = 2 * precision * recall_alert / (precision + recall_alert)

    return {
        "scenarios_total": len(scenarios),
        "scenarios_pass": sum(1 for s in scenarios if s["result"] == "PASS"),
        "scenarios_fail": sum(1 for s in scenarios if s["result"] == "FAIL"),
        "expectations_total": expectations_total,
        "expectations_hit": hits,
        "tp_alerts": tp,
        "fp_alerts": fp,
        "fn_expectations": expectations_total - hits,
        "recall_expectation": round(hits / expectations_total, 4) if expectations_total else None,
        "recall_alert": round(recall_alert, 4) if recall_alert is not None else None,
        "precision": round(precision, 4),
        "f1": round(f1, 4) if f1 is not None else None,
        "raw_alerts": raw,
        "inserted_alerts": inserted,
        "dedup_rate": round((raw - inserted) / raw, 4) if raw else 0.0,
        "latency_pkg_to_ingest_ms": _merge_stats(scenarios, "latency_pkg_to_ingest_ms"),
        "latency_replay_to_ingest_ms": _merge_stats(scenarios, "latency_replay_to_ingest_ms"),
        "repeats_as_fp": repeats_as_fp,
    }


def _merge_stats(scenarios: list[dict], key: str) -> dict:
    stats = [s[key] for s in scenarios if s[key]["n"]]
    if not stats:
        return {"n": 0, "mean": None, "max": None}
    total_n = sum(s["n"] for s in stats)
    weighted_mean = sum((s["mean"] or 0) * s["n"] for s in stats) / total_n
    return {"n": total_n, "mean": round(weighted_mean, 1), "max": max(s["max"] or 0 for s in stats)}


def load_rule_states() -> dict:
    """读规则启停状态：规则被人工关掉时必然漏报，报告要能指出这一层原因。"""
    if not RULE_STATE.exists():
        return {}
    try:
        with RULE_STATE.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


GLOBAL_DEFECTS = [
    "1000002（外部慢速/高端口扫描）没有对应样本：样本约束要求目的 IP 固定、源只用内网段，"
    "而该规则要求源在 $EXTERNAL_NET，用内网源回放只能得到结构性漏报，因此不写期望、不计指标。",
    "本轮没有告警聚合能力（M10 才实现）：报告里的 precision 是按告警条数算的，"
    "同一次攻击被逐条告警会自然压低 precision，这不是规则误检。",
    "离线回放的时延口径：pcap 时间戳固定为 2026-01-01，与入库墙钟相差约一年，"
    "\"包时间→入库\" 只作为绝对量记录；真实处理时延看 \"回放墙钟→入库\" 那一列。",
    "重复告警默认计误报，阈值类规则（1000001/1000004/1000006）的首次触发点会随回放线程浮动，"
    "条数在 max_count 上界内波动属于已知现象，超出上界才计 FP。",
    "采集器在宿主机运行（同一份 backend/app 代码、独立库文件），不经过容器网络与 API；"
    "这条偏差只会让时延偏小，不会改变告警条数与判定。",
]


def render_markdown(report: dict) -> str:
    """report.md 只渲染 report.json 里的数据，不重新计算任何指标。"""
    totals = report["totals"]
    lines: list[str] = []
    lines.append("# 评测报告（M9）")
    lines.append("")
    lines.append(f"- 生成时间：`{report['generated_at']}`")
    lines.append(f"- 生成脚本：`{report['tool']}`（指标全部来自同目录 `report.json`）")
    lines.append(f"- 样本数：{totals['scenarios_total']}（PASS {totals['scenarios_pass']} / FAIL {totals['scenarios_fail']}）")
    lines.append(f"- 重复告警计误报：{'是' if totals['repeats_as_fp'] else '否'}（开关见脚本 `--repeats-as-fp/--no-repeats-as-fp`）")
    lines.append("")

    lines.append("## 1. 总体指标")
    lines.append("")
    lines.append("| 指标 | 数值 | 口径 |")
    lines.append("|---|---|---|")
    lines.append(f"| 期望命中 | {totals['expectations_hit']} / {totals['expectations_total']} | 每条期望是否至少达到 min_count |")
    lines.append(f"| Recall（按期望） | {_fmt_pct(totals['recall_expectation'])} | 命中期望数 / 期望总数 |")
    lines.append(f"| Recall（按条数） | {_fmt_pct(totals['recall_alert'])} | Σ min(命中数, min_count) / Σ min_count |")
    lines.append(f"| Precision | {_fmt_pct(totals['precision'])} | TP / (TP + FP)，按告警条数 |")
    lines.append(f"| F1 | {_fmt_num(totals['f1'])} | 由上面的 Precision 与 Recall（按条数）计算 |")
    lines.append(f"| TP / FP / FN | {totals['tp_alerts']} / {totals['fp_alerts']} / {totals['fn_expectations']} | TP、FP 按告警条数；FN 按期望条数 |")
    lines.append(f"| 原始告警 / 入库 | {totals['raw_alerts']} / {totals['inserted_alerts']} | eve.json alert 行数 vs SQLite 新增行数 |")
    lines.append(f"| 去重率 | {_fmt_pct(totals['dedup_rate'])} | 1 - 入库条数 / 原始条数（指纹唯一约束吞掉的重读行） |")
    lines.append("")
    lines.append("> 无告警时 Precision 记为 100%（没有误报可扣），并在场景表里标明告警条数为 0。")
    lines.append("")

    lines.append("## 2. 场景结果")
    lines.append("")
    lines.append("| 场景 | pcap | 期望 | 命中 | 原始告警 | 入库 | 去重率 | TP | FP | FN | Recall(期望) | Precision | F1 | 判定 |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for s in report["scenarios"]:
        lines.append(
            "| {scenario} | `{pcap}` | {expectation_count} | {hit} | {raw} | {ins} | {dedup} | {tp} | {fp} | {fn} | {rec} | {prec} | {f1} | {res} |".format(
                scenario=s["scenario"],
                pcap=s["pcap"],
                expectation_count=s["expectation_count"],
                hit=sum(1 for row in s["expectations"] if row["hit"]),
                raw=s["ingest"]["raw_alerts"],
                ins=s["ingest"]["inserted_alerts"],
                dedup=_fmt_pct(s["ingest"]["dedup_rate"]),
                tp=s["tp"],
                fp=s["fp"],
                fn=s["fn"],
                rec=_fmt_pct(s["recall_alert"]) if s["benign"] else _fmt_pct(s["recall_expectation"]),
                prec=_fmt_pct(s["precision"]),
                f1=_fmt_num(s["f1"]),
                res=s["result"],
            )
        )
    lines.append("")
    lines.append("> 负样本没有期望，Recall 记为 `—`（不适用）；它的判定只看是否产生告警（任何一条都是 FP）。")
    lines.append("")

    lines.append("## 3. 逐期望明细")
    lines.append("")
    for s in report["scenarios"]:
        lines.append(f"### {s['scenario']}（`{s['pcap']}`，{s['result']}）")
        lines.append("")
        if not s["expectations"]:
            lines.append(f"负样本：期望 0 条告警，实际产生 {s['fp']} 条（全部计 FP）。")
            lines.append("")
            continue
        lines.append("| sid | 五元组 | 目的端口 | 时间窗（UTC） | min/max | 命中条数 | 结果 |")
        lines.append("|---|---|---|---|---|---|---|")
        for row in s["expectations"]:
            lines.append(
                "| {sid} | {src} → {dst} | {port} | {ws} ~ {we} | {mn} / {mx} | {cnt} | {res} |".format(
                    sid=row["sid"],
                    src=row["src_ip"],
                    dst=row["dst_ip"],
                    port=f"{row['dst_port_range'][0]}-{row['dst_port_range'][1]}",
                    ws=row["window"]["start"],
                    we=row["window"]["end"],
                    mn=row["min_count"],
                    mx=row["max_count"],
                    cnt=row["matched_count"],
                    res="命中" if row["hit"] else f"漏报（差 {row['shortfall']} 条）",
                )
            )
        lines.append("")

    lines.append("## 4. 误报明细（逐条解释）")
    lines.append("")
    any_fp = False
    for s in report["scenarios"]:
        if not s["false_positives"]:
            continue
        any_fp = True
        lines.append(f"### {s['scenario']}（{len(s['false_positives'])} 条）")
        lines.append("")
        lines.append("| 时间 | sid | 签名 | 源 → 目的 | 判定原因 |")
        lines.append("|---|---|---|---|---|")
        for fp in s["false_positives"]:
            lines.append(
                f"| {fp['timestamp']} | {fp['sid']} | {fp['signature']} | {fp['src']} → {fp['dst']} | {fp['reason']} |"
            )
        lines.append("")
    if not any_fp:
        lines.append("本次没有任何告警落到期望之外（FP=0）。这不代表系统不会误报：负样本只覆盖 80/443/53，"
                     "边界用例见第 6 节的已知缺陷。")
        lines.append("")

    lines.append("## 5. 未检出（FN）")
    lines.append("")
    any_fn = False
    for s in report["scenarios"]:
        if not s["missing"]:
            continue
        any_fn = True
        lines.append(f"### {s['scenario']}")
        lines.append("")
        for row in s["missing"]:
            lines.append(
                f"- sid `{row['sid']}`（{row['src_ip']} → {row['dst_ip']}:"
                f"{row['dst_port_range'][0]}-{row['dst_port_range'][1]}，"
                f"{row['window']['start']} ~ {row['window']['end']}）："
                f"命中 {row['matched_count']} 条，要求至少 {row['min_count']} 条。"
            )
        lines.append("")
    if not any_fn:
        lines.append("本次没有未命中的期望（FN=0）。但 FN=0 不等于规则无缺陷："
                     "没写进期望的攻击形态本来就不会被计入召回，见第 6 节。")
        lines.append("")

    lines.append("## 6. 未检出与已知缺陷")
    lines.append("")
    lines.append("### 6.1 本次实测未覆盖（全局）")
    lines.append("")
    for item in report["global_defects"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("### 6.2 各场景如实登记的已知缺陷")
    lines.append("")
    for s in report["scenarios"]:
        lines.append(f"**{s['scenario']}**")
        lines.append("")
        if s["known_limitations"]:
            for item in s["known_limitations"]:
                lines.append(f"- {item}")
        else:
            lines.append("- ground truth 未登记已知缺陷——这本身就是缺陷：报告不允许用「无」交差。")
        if s["replay"]["error_lines"]:
            lines.append(f"- 回放期间出现 {s['replay']['error_lines']} 行错误输出：{s['replay']['error_samples']}")
        lines.append("")

    lines.append("## 7. 告警时延与去重")
    lines.append("")
    lines.append("| 场景 | 包时间→入库 均值(ms) | 包时间→入库 最大(ms) | 回放墙钟→入库 均值(ms) | 回放墙钟→入库 最大(ms) | 样本数 |")
    lines.append("|---|---|---|---|---|---|")
    for s in report["scenarios"]:
        a = s["latency_pkg_to_ingest_ms"]
        b = s["latency_replay_to_ingest_ms"]
        lines.append(
            f"| {s['scenario']} | {_fmt_ms(a['mean'])} | {_fmt_ms(a['max'])} | {_fmt_ms(b['mean'])} | {_fmt_ms(b['max'])} | {a['n']} |"
        )
    lines.append("")
    lines.append(f"- 总体：包时间→入库 均值 {_fmt_ms(totals['latency_pkg_to_ingest_ms']['mean'])} ms / "
                 f"最大 {_fmt_ms(totals['latency_pkg_to_ingest_ms']['max'])} ms；"
                 f"回放墙钟→入库 均值 {_fmt_ms(totals['latency_replay_to_ingest_ms']['mean'])} ms / "
                 f"最大 {_fmt_ms(totals['latency_replay_to_ingest_ms']['max'])} ms。")
    lines.append("- 时延按 TP 告警统计：起点优先取 eve 的 `flow.start`（该告警所属流的首包时间），"
                 "取不到才回落到告警自身时间戳。")
    lines.append("- \"包时间→入库\"在离线回放里包含 pcap 自身的历史偏移（样本时间固定为 2026-01-01），"
                 "数值以年计属正常；判断采集链路快慢看\"回放墙钟→入库\"。")
    lines.append(f"- 去重率：原始告警 {totals['raw_alerts']} 条，入库 {totals['inserted_alerts']} 条，"
                 f"被指纹唯一约束吞掉 {totals['raw_alerts'] - totals['inserted_alerts']} 条"
                 f"（{_fmt_pct(totals['dedup_rate'])}）。采集器按整行 sha1 去重，语义是\"同一行被重读\"，"
                 "不做业务层聚合——聚合是 M10 的工作，这里不冒充。")
    lines.append("")

    lines.append("## 8. 口径与假设")
    lines.append("")
    lines.append("- 命中：`sid` 相同 + `src_ip`/`dst_ip` 相同 + `dest_port` 落在 `dst_port_range` + "
                 "告警时间落在 `window.start ~ window.end`（闭区间）+ 协议一致。")
    lines.append("- 漏报（FN）：某条期望的命中条数 < `min_count`，按期望条计。")
    lines.append("- 误报（FP）：不匹配任何期望的告警；负样本的任何告警；重复告警超出 `max_count` 的部分"
                 "（`--no-repeats-as-fp` 可关闭后两项，报告会记录口径）。")
    lines.append("- 每条告警最多归属一条期望（按 ground truth 顺序先到先得），避免重复计数。")
    lines.append("- 采集器在宿主机以 `python -m app.collector --once` 运行，写 `validation/.tmp/td_eval.db`；"
                 "与容器内采集器是同一份代码，只改路径，不碰线上 `td.db`。")
    lines.append("- 回放前会 `docker compose stop collector suricata`，结束后恢复评测前正在运行的服务。")
    lines.append("- 退出码恒为 0（只要报告生成成功）：漏报/误报是评测结果，不是脚本故障。")
    lines.append("")

    lines.append("## 9. 环境与复现")
    lines.append("")
    lines.append(f"- Docker：`{report['environment']['docker']}`")
    lines.append(f"- Python：`{report['environment']['python']}`（仅标准库）")
    lines.append("- 规则启停状态（来自 `rules/.rule_state.json`）：" + (
        "、".join(f"`{sid}`={'启用' if st.get('enabled') else '停用'}" for sid, st in report["environment"]["rule_states"].items())
        or "无人工启停记录（全部按文件内容生效）"
    ))
    lines.append("")
    lines.append("```bash")
    lines.append("make validate                 # 或：python validation/run_validation.py")
    lines.append("make validate PYTHON=.venv/Scripts/python.exe   # Windows 指定解释器")
    lines.append("```")
    lines.append("")
    return "\n".join(lines) + "\n"


def _fmt_pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _fmt_num(value: float | None) -> str:
    return "—" if value is None else f"{value:.3f}"


def _fmt_ms(value: float | None) -> str:
    return "—" if value is None else f"{value:,.1f}"


# --------------------------------------------------------------- 入口
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="回放全部 pcap 并与 ground truth 比对")
    parser.add_argument(
        "--no-repeats-as-fp",
        dest="repeats_as_fp",
        action="store_false",
        help="不再把超出 max_count 的重复告警计为误报（默认计）",
    )
    parser.add_argument("--keep-db", action="store_true", help="保留 validation/.tmp/td_eval.db（默认每次重建）")
    parser.add_argument("--only", default=None, help="只跑指定 scenario 或 pcap 名（调试用）")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass

    docker_version = check_docker()
    gt_paths = sorted(GT_DIR.glob("*.json"))
    if not gt_paths:
        raise SystemExit(f"[validate] {GT_DIR} 下没有 ground truth，先写期望再跑评测")
    if args.only:
        gt_paths = [p for p in gt_paths if args.only in p.stem]

    ground_truths = [load_ground_truth(path) for path in gt_paths]
    pcaps = sorted(gt["pcap"] for gt in ground_truths)
    missing_pcaps = [name for name in pcaps if not (PCAP_DIR / name).exists()]
    if missing_pcaps:
        raise SystemExit(f"[validate] 缺少样本：{missing_pcaps}，先跑 python data/gen_pcap.py")

    print(f"[validate] 开始：{len(ground_truths)} 个场景，重复告警计误报={args.repeats_as_fp}")
    print(f"[validate] 评测库：{EVAL_DB}")
    previously_running = running_services()
    reset_eval_db(keep=args.keep_db)

    scenarios: list[dict] = []
    try:
        stop_engine_and_collector()
        for gt in ground_truths:
            print(f"[validate] 回放 {gt['pcap']} …", flush=True)
            scenario = run_scenario(gt, repeats_as_fp=args.repeats_as_fp)
            scenarios.append(scenario)
            print(
                f"[validate]   {scenario['scenario']}: {scenario['result']}  "
                f"TP={scenario['tp']} FP={scenario['fp']} FN={scenario['fn']}  "
                f"原始告警={scenario['ingest']['raw_alerts']} 入库={scenario['ingest']['inserted_alerts']}",
                flush=True,
            )
    finally:
        start_services(previously_running)

    totals = build_totals(scenarios, args.repeats_as_fp)
    report = {
        "generated_at": iso(now_utc()),
        "tool": "validation/run_validation.py",
        "environment": {
            "docker": docker_version,
            "python": sys.version.split()[0],
            "rule_states": load_rule_states(),
            "eval_db": str(EVAL_DB.relative_to(ROOT)),
        },
        "totals": totals,
        "scenarios": scenarios,
        "global_defects": list(GLOBAL_DEFECTS),
        "options": {"repeats_as_fp": args.repeats_as_fp, "only": args.only},
    }

    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    REPORT_MD.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"[validate] 完成：PASS {totals['scenarios_pass']}/{totals['scenarios_total']}，"
        f"Recall={_fmt_pct(totals['recall_alert'])}，Precision={_fmt_pct(totals['precision'])}，"
        f"TP/FP/FN={totals['tp_alerts']}/{totals['fp_alerts']}/{totals['fn_expectations']}"
    )
    print(f"[validate] 报告：{REPORT_JSON.relative_to(ROOT)}、{REPORT_MD.relative_to(ROOT)}")
    if totals["scenarios_fail"]:
        print("[validate] 存在未命中或误报，属评测结果（不是脚本错误），逐条原因见报告。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
