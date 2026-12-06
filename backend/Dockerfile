# 为什么用 slim 而不是 alpine：uvicorn/fastapi 的依赖在 musl 上偶发编译问题，
# slim(glibc) 更稳，镜像大几十 MB 换来"不会莫名跑不起来"，对复现性更划算。
FROM python:3.12-slim

# 不写 .pyc、日志立即刷出：容器里日志延迟会造成"服务是不是没起"的误判
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# 先装依赖再拷代码：代码改动时不必重装依赖，构建更快
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

EXPOSE 8000

# 单进程单 worker：SQLite 写入 + eve.json 单文件 tail，多 worker 会抢同一份 offset
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
