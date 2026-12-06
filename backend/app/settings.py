"""运行时配置：环境变量在"调用时"读取，而不是 import 时缓存。

为什么不做模块级常量：
  pytest 需要用 monkeypatch 把 DB_PATH / RULES_PATH 指到临时目录，
  模块级常量一旦在 import 阶段固化，测试就只能改全局变量或重建模块，
  很容易测出"改了但没生效"的假绿。函数式读取让每个请求都能反映当前配置。

默认值只在宿主机开发时生效（仓库根 out/td.db、rules/local.rules）；
容器里由 docker-compose 的 environment 显式覆盖成容器内路径。
"""

from __future__ import annotations

import os
from pathlib import Path

# backend/app/settings.py → parents[0]=app, [1]=backend, [2]=仓库根
REPO_ROOT = Path(__file__).resolve().parents[2]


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
