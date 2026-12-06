"""后端应用入口。

M0 阶段只做一件事：提供 `GET /health`，证明「容器起得来 + 端口通」。
为什么先做这个：骨架验收的第一层是语法/启动层，没有健康检查就只能靠
"看日志好像没报错"来判断，后面接采集器、API 时也无法区分是环境问题还是代码问题。

M2/M3/M4 的采集器、告警接口都会挂到这个 app 上，路由统一以 /api 开头，
唯独 /health 保持裸路径，方便 compose healthcheck 和外部探活工具直接打。

M5 起同一个端口还要托管前端静态文件（零构建的原生 ES Module）：
  GET /             → frontend/src/index.html
  /static/*         → frontend/src 下的 js / css
  /vendor/*         → frontend/vendor 下的第三方库（echarts.min.js）
为什么同源托管而不是再起 nginx：端口少一个、无 CORS、无额外镜像，
离线环境也能一键起；代价是前后端同容器，M12 文档里记为设计取舍。
"""

import logging
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import settings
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

# check_dir=False：目录不存在时不在这里抛异常。后端镜像在没有挂载前端时也要能起
# （pytest 会 import 本模块，collector 容器也用同一镜像），静态资源缺失只是 404。
app.mount(
    "/static",
    StaticFiles(directory=settings.frontend_dir(), check_dir=False),
    name="static",
)
app.mount(
    "/vendor",
    StaticFiles(directory=settings.frontend_vendor_dir(), check_dir=False),
    name="vendor",
)


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    """返回 SPA 外壳。前端用 hash 路由，服务端只需要处理这一个入口。

    目录缺失时返回 404 而不是 500：这是"部署少了前端文件"，不是服务崩了，
    404 能让排障的人一眼看出是静态资源没挂上。
    """
    index_path = Path(settings.frontend_dir()) / "index.html"
    if not index_path.is_file():
        logger.warning("前端 index.html 不存在，请检查 FRONTEND_DIR: %s", index_path)
        raise HTTPException(status_code=404, detail="前端未安装：找不到 index.html")
    return FileResponse(index_path, media_type="text/html")


@app.get("/health")
def health() -> dict[str, str]:
    """返回固定结构 {"status":"ok"}。

    为什么返回固定结构而不带版本/时间戳：冒烟脚本和 healthcheck 只需要判断
    "接口活着"，多余字段会让断言变脆；运行状态留给 M4 的 /api/stats。
    """
    return {"status": "ok"}
