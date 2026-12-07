"""实测 Suricata 规则加载耗时，写 out/rules_load.json 供 /api/engine/status 读取。

为什么需要单独测：
  eve.json 的 stats 事件只给出 `rules_loaded / rules_failed / rules_skipped / last_reload`，
  **没有耗时字段**（已用真实 out/eve.json 核对，见 docs/自验报告.md）。
  所以"规则加载耗时"不能用 stats 里不存在的字段假装，只能实测冷启动的解析耗时。

为什么用 `suricata -T`：
  它是本项目唯一的规则权威校验入口（make rules-check 同一条命令）；
  `-T` 会完整读取配置 + 加载全部规则文件后退出，进程存活期基本就是"加载规则"的耗时。
  口径边界（必须如实写）：
    1) 包含容器 exec 的启动开销（约数十毫秒），所以数值偏大而不是偏小；
    2) 是"冷启动一次"的耗时，不含热重载（reload）；
    3) 只反映本机当前的规则规模（当前 6 条），规则变多这个数会自然变大。

用法：
    python validation/measure_rules_load.py            # 默认跑一次
    python validation/measure_rules_load.py --repeat 3 # 跑 3 次，取中位数（抖动大时用）

输出：out/rules_load.json（out/ 已在 .gitignore 中，属于运行时产物）
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = REPO_ROOT / "out" / "rules_load.json"
SURICATA_CONFIG = "/etc/suricata/suricata.yaml"
CMD = [
    "docker",
    "compose",
    "exec",
    "-T",
    "suricata",
    "suricata",
    "-T",
    "-c",
    SURICATA_CONFIG,
]

RULES_RE = re.compile(r"(\d+)\s+rules successfully loaded")
FAILED_RE = re.compile(r"(\d+)\s+rules failed")
VERSION_RE = re.compile(r"Suricata version\s+([0-9][0-9.]*)")


def run_once() -> tuple[float, int, int, str, str]:
    """跑一次 -T，返回 (耗时毫秒, 成功条数, 失败条数, 版本, 输出尾巴)。"""
    started = time.perf_counter()
    proc = subprocess.run(CMD, cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
    duration_ms = (time.perf_counter() - started) * 1000.0
    output = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0:
        raise SystemExit(
            "suricata -T 失败（exit=%s），先修规则再用这份数据：\n%s"
            % (proc.returncode, output[-2000:])
        )
    rules_match = RULES_RE.search(output)
    failed_match = FAILED_RE.search(output)
    version_match = VERSION_RE.search(output)
    return (
        duration_ms,
        int(rules_match.group(1)) if rules_match else -1,
        int(failed_match.group(1)) if failed_match else 0,
        version_match.group(1) if version_match else "unknown",
        output.strip()[-2000:],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="实测 suricata 规则加载耗时并落盘")
    parser.add_argument("--repeat", type=int, default=1, help="重复次数，>1 时取中位数")
    args = parser.parse_args()
    repeat = max(1, args.repeat)

    samples = [run_once() for _ in range(repeat)]
    durations = [sample[0] for sample in samples]
    last = samples[-1]
    duration_ms = round(statistics.median(durations), 1)

    payload = {
        "duration_ms": duration_ms,
        "samples_ms": [round(item, 1) for item in durations],
        "repeat": repeat,
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rules_loaded": last[1],
        "rules_failed": last[2],
        "engine_version": last[3],
        "source": "宿主机 docker compose exec suricata suricata -T（含容器启动开销）",
        "command": " ".join(CMD),
        "note": "冷启动解析全量规则的耗时；不含热重载，不是 eve.json stats 字段",
        "output_tail": last[4],
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    # 写临时文件再替换，避免面板读到写了一半的 JSON
    tmp = OUT_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(OUT_PATH)

    print(
        f"[engine-cost] 规则加载耗时 {duration_ms} ms（{repeat} 次，"
        f"样本 {payload['samples_ms']}），加载规则 {last[1]} 条，引擎 {last[3]}\n"
        f"[engine-cost] 已写入 {OUT_PATH}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
