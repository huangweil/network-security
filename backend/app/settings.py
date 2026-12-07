"""运行时配置：环境变量在"调用时"读取，而不是 import 时缓存。

为什么不做模块级常量：
  pytest 需要用 monkeypatch 把 DB_PATH / RULES_PATH 指到临时目录，
  模块级常量一旦在 import 阶段固化，测试就只能改全局变量或重建模块，
  很容易测出"改了但没生效"的假绿。函数式读取让每个请求都能反映当前配置。

默认值只在宿主机开发时生效（仓库根 out/td.db、rules/local.rules）；
容器里由 docker-compose 的 environment 显式覆盖成容器内路径。
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

# backend/app/settings.py → parents[0]=app, [1]=backend, [2]=仓库根
REPO_ROOT = Path(__file__).resolve().parents[2]

logger = logging.getLogger("td.settings")


def _env(name: str, default: str) -> str:
    value = os.getenv(name)
    return value if value else default


def db_path() -> str:
    """SQLite 文件路径。容器内是 /data/td.db（命名卷），宿主机默认 out/td.db。"""
    return _env("DB_PATH", str(REPO_ROOT / "out" / "td.db"))


def rules_path() -> str:
    """自研规则文件。容器内是 /etc/suricata/rules/local.rules（与引擎同一个 bind mount）。"""
    return _env("RULES_PATH", str(REPO_ROOT / "rules" / "local.rules"))


def rules_state_path() -> str:
    """规则启停的审计状态 JSON（只记 operator/updated_at，enabled 以规则文件为准）。"""
    return _env("RULES_STATE_PATH", str(REPO_ROOT / "rules" / ".rule_state.json"))


# 聚合窗口的默认值与上限：默认 60 秒对齐 .env.example 的 DEDUP_WINDOW_SEC；
# 上限 1 天是为了挡住"填个 99999999"把整月告警并成一条的误操作。
DEFAULT_AGG_WINDOW_SEC = 60
MAX_AGG_WINDOW_SEC = 86400


def aggregate_window() -> int:
    """告警聚合窗口（秒）：同 signature_id + 同五元组、相邻两条间隔 ≤ N 秒则并成一条。

    为什么在调用时读 env 而不是模块级常量：pytest 要用 monkeypatch 改窗口验证
    "窗口变了分组就变"，模块级缓存会让测试假绿。非法值不抛异常而是回落默认值并告警，
    因为这是展示口径参数，不值得让整个 API 起不来。
    """
    raw = os.getenv("DEDUP_WINDOW_SEC", "")
    if not raw:
        return DEFAULT_AGG_WINDOW_SEC
    try:
        value = int(raw)
    except ValueError:
        logger.warning("DEDUP_WINDOW_SEC 不是整数，回退默认 %s", DEFAULT_AGG_WINDOW_SEC)
        return DEFAULT_AGG_WINDOW_SEC
    if value < 1:
        logger.warning("DEDUP_WINDOW_SEC=%s 小于 1，回退默认 %s", value, DEFAULT_AGG_WINDOW_SEC)
        return DEFAULT_AGG_WINDOW_SEC
    if value > MAX_AGG_WINDOW_SEC:
        logger.warning("DEDUP_WINDOW_SEC=%s 超过上限，按 %s 处理", value, MAX_AGG_WINDOW_SEC)
        return MAX_AGG_WINDOW_SEC
    return value


def engine_meta_path() -> str:
    """规则加载耗时的实测结果文件（`validation/measure_rules_load.py` 产出）。

    为什么用文件而不是库表：这个数字来自"宿主侧冷启动 `suricata -T` 计时"，
    与 stats 事件无关（stats 里只有 rules_loaded / last_reload，没有耗时）。
    宿主机默认写 out/rules_load.json；容器内由 compose 指向只读挂载的
    /var/log/suricata/rules_load.json（与 out/ 同一个目录）。
    """
    return _env("ENGINE_META_PATH", str(REPO_ROOT / "out" / "rules_load.json"))


def frontend_dir() -> str:
    """前端源码目录（index.html / app.js / views / lib）。

    容器内是 /app/frontend/src（compose 只读挂载 ./frontend），
    宿主机默认仓库 frontend/src，方便不启动容器时直接 uvicorn 调试。
    """
    return _env("FRONTEND_DIR", str(REPO_ROOT / "frontend" / "src"))


def frontend_vendor_dir() -> str:
    """第三方前端库目录（目前只有 vendored 的 echarts.min.js）。

    为什么和 src 分开：ECharts 压缩包内部会用到 innerHTML，若混在 src 里，
    "grep -rn innerHTML frontend/src 必须为 0" 这条验收就会被第三方代码污染。
    独立目录 + 独立静态挂载点，约束才可解释。
    """
    return _env("FRONTEND_VENDOR_DIR", str(REPO_ROOT / "frontend" / "vendor"))
