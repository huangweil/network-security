"""后端应用入口。

M0 阶段只做一件事：提供 `GET /health`，证明「容器起得来 + 端口通」。
为什么先做这个：骨架验收的第一层是语法/启动层，没有健康检查就只能靠
"看日志好像没报错"来判断，后面接采集器、API 时也无法区分是环境问题还是代码问题。

M2/M3/M4 的采集器、告警接口都会挂到这个 app 上，路由统一以 /api 开头，
唯独 /health 保持裸路径，方便 compose healthcheck 和外部探活工具直接打。
"""

import logging
import os

from fastapi import FastAPI

from app.api import router as api_router

# 日志格式固定为「时间 + 级别 + 模块 + 消息」，便于 docker compose logs 里 grep
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("td.backend")

app = FastAPI(title="流量威胁检测系统", version="0.1.0")

# 查询接口统一挂在 /api 下：/health 是探活，不该混在业务接口前缀里
app.include_router(api_router)


@app.get("/health")
def health() -> dict[str, str]:
    """返回固定结构 {"status":"ok"}。

    为什么返回固定结构而不带版本/时间戳：冒烟脚本和 healthcheck 只需要判断
    "接口活着"，多余字段会让断言变脆；运行状态留给 M4 的 /api/stats。
    """
    return {"status": "ok"}
