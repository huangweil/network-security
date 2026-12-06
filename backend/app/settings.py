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
