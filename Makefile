# =============================================================================
# 流量威胁检测系统 —— 操作入口
# 为什么收口到 Makefile：验收命令必须唯一且可复制，避免"我这儿能跑"的扯皮。
# 每个目标都可重复执行，不会因为跑第二遍把状态搞脏。
#
# 端口优先级：命令行 > .env > 这里的默认值。用 make health PORT=8080 覆盖。
# =============================================================================

PORT   ?= 8000
FILE   ?=
PYTHON ?= python
SVC    ?= backend
PCAP   := $(notdir $(FILE))

.PHONY: help up down ps logs health replay collect test validate rules-check engine-cost smoke clean

help:
	@echo "make up                 启动 suricata + backend + collector（后台运行）"
	@echo "make down               停止并删除容器（保留 SQLite 卷）"
	@echo "make ps                 查看服务状态"
	@echo "make logs               跟踪日志（SVC=collector 可切服务，默认 backend）"
	@echo "make health             冒烟测试 GET /health（PORT 可覆盖，默认 8000）"
	@echo "make replay FILE=x.pcap 用引擎单次回放 data/ 下的 pcap，结果写 out/"
	@echo "make collect            让采集器追平 eve.json 当前末尾后退出（离线补数据）"
	@echo "make test               跑 backend 单元测试（pytest）"
	@echo "make validate           回放全部 pcap 并比对 ground_truth（M9 实现）"
	@echo "make rules-check        用引擎自身校验规则语法（suricata -T）"
	@echo "make engine-cost        实测规则加载耗时 → out/rules_load.json（引擎状态面板读取）"
	@echo "make smoke              逐接口 curl 冒烟（需先 make up）"
	@echo "make clean              停服务并删除 SQLite 卷（数据会丢，慎用）"

up:
	docker compose up -d --build
	@echo "[up] 等服务就绪（首次拉镜像/构建较慢），随后执行：make health"

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f $(SVC)

health:
	curl -fsS http://localhost:$(PORT)/health

# 采集器一次性追平：用 compose run 起一次性容器，不干扰常驻的 collector 服务
collect:
	docker compose run --rm collector python -m app.collector --once

# 单元测试跑在宿主机 venv 里（pytest 不进生产镜像），依赖见 backend/requirements-dev.txt
test:
	$(PYTHON) -m pytest backend/tests -q

# 回放是"引擎本体 + 现成 pcap"的最小闭环：
# 用 compose run 起一次性容器，避免和常驻的在线抓包进程抢同一份 eve.json 写入。
ifeq ($(strip $(FILE)),)
replay:
	@echo "[replay] 用法：make replay FILE=sample.pcap（文件需先放在 data/ 下）"
	@exit 1
else
replay:
	@echo "[replay] 回放 data/$(PCAP) → out/eve.json（会先清空上一次的 eve.json/fast.log）"
	@echo "[replay] 注意：常驻的在线抓包服务还在跑时请先 make down，否则截断会让它的写入位置错乱"
	docker compose run --rm --entrypoint sh suricata -c "rm -f /var/log/suricata/eve.json /var/log/suricata/fast.log"
	docker compose run --rm suricata -r /data/$(PCAP) -l /var/log/suricata -c /etc/suricata/suricata.yaml
endif

# 评测脚本 M9 落地；现在调用会直接报文件不存在，属于预期，不要用假数据糊过去
validate:
	@echo "[validate] 调用 validation/run_validation.py（M9 实现）"
	$(PYTHON) validation/run_validation.py

# 规则语法校验：backend 容器里没有 suricata 二进制，唯一权威口径是引擎自己的 -T。
# POST /api/rules/{sid}/toggle 只能保证"文件改对了"，语法是否合法必须用这条命令复核。
rules-check:
	docker compose exec -T suricata suricata -T -c /etc/suricata/suricata.yaml

# 引擎状态面板的"规则加载耗时"：stats 事件里没有这个字段，只能实测冷启动 -T。
# 结果落 out/rules_load.json（运行时产物，不入库）；不跑这个目标时面板显示"未测量"。
engine-cost:
	$(PYTHON) validation/measure_rules_load.py

# 接口冒烟：逐个 curl 并断言 JSON 字段，覆盖 page 越界与规则启停往返
smoke:
	bash backend/tests/smoke_api.sh

clean:
	docker compose down -v
