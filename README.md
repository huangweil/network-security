# network-security · 流量威胁检测系统

基于 Suricata 的流量威胁检测系统（B/S）：pcap 回放 → 引擎出 `eve.json` → 采集器归一入库 → FastAPI → Web 界面研判。

当前进度：**M0–M5 已完成**（骨架 / 引擎 / 采集 / 解析 / 查询接口 / Web 界面），M6 起的自研规则、造流量、评测与文档仍在进行。
未完成部分不做任何指标承诺，`validation/report.json` 尚不存在。

## 快速开始

```bash
cp .env.example .env          # 端口、路径等都可覆盖，默认即可跑
docker compose up -d --build  # 起 suricata + backend + collector
# 浏览器打开 http://localhost:8000/           ← Web 界面（与 API 同源）
```

回放样本流量（引擎单次运行，结果写 `out/eve.json`，采集器随后入库）：

```bash
docker compose down
docker compose run --rm --entrypoint sh suricata -c "rm -f /var/log/suricata/eve.json /var/log/suricata/fast.log"
docker compose run --rm suricata -r /data/scan_syn.pcap -l /var/log/suricata -c /etc/suricata/suricata.yaml
docker compose up -d           # 采集器追平 eve.json 后，界面即可看到告警
```

> Linux/macOS 上可直接用 Makefile：`make up` / `make replay FILE=scan_syn.pcap` / `make test` / `make smoke`。
> Windows 若未安装 make，用上面等价的 `docker compose` 命令。

## 数据流

```
pcap / 在线网卡
   └─▶ Suricata 7（IDS，加载 rules/local.rules）
          └─▶ out/eve.json（append-only）
                 └─▶ collector：按行 tail → 解析五类事件 → SQLite（db-data 卷）
                        ├─▶ FastAPI /api/*（只读查询 + 规则启停）
                        └─▶ Web 界面（原生 ES Module，同源托管）
```

## 功能（已完成部分）

- [x] 告警列表：时间、五元组、签名、severity、协议、处置状态；按时间/源 IP/签名/签名 ID/severity/状态过滤；排序；分页；未处理行高亮
- [x] 告警详情：签名全文、payload 摘录、命中规则原文、原始 eve JSON、同 flow 的关联 flow
- [x] 总览：时间窗（1h/24h/7d/全部）、小时/天粒度、Top N、ECharts 趋势图、Top 源 IP / 签名 / 目的端口
- [x] 规则管理：查看规则原文与启停状态、启停规则（写入 `rules/local.rules`）
- [x] 查询接口：`GET /api/alerts`、`/api/alerts/{id}`、`/api/stats`、`/api/rules`、`POST /api/rules/{sid}/toggle`
- [ ] 自研规则集（M6）、攻击流量生成（M7）、ground truth 与评测（M8–M9）——未做
- [ ] 告警聚合/处置流转/事件串联/登录鉴权（M10–M12）——未做

## Web 界面说明（M5）

- **零构建、零 npm 依赖**：`frontend/src` 下是原生 HTML + ES Module，浏览器直接加载，
  没有打包器、没有 `package.json`、没有 `node_modules`。因此本项目的验收**不包含 `npm run build`**
  （没有构建工具，这一项按"不适用"处理），改用：
  - `node --check` 逐文件语法检查；
  - `node --test "frontend/tests/*.test.mjs"`（Node 内置 test runner，无第三方依赖）；
  - `node frontend/tests/browser_check.mjs --base=http://127.0.0.1:8000`（真实浏览器 DOM 验收）。
- **同源托管**：FastAPI 直接提供界面，`GET /` 返回 `index.html`，`/static/*` 是自研资源，
  `/vendor/*` 是第三方库。单端口 8000、无 CORS、无额外 nginx 镜像。
- **路由**：hash 路由（`#/alerts`、`#/alerts/{id}`、`#/stats`、`#/rules`），刷新与直达都正常。
- **图表**：Apache ECharts 5.5.1 **本地 vendored** 于 `frontend/vendor/echarts.min.js`
  （来源、许可证、sha256 见 `frontend/vendor/README.md`），不走 CDN，断网可用。
- **XSS 防线**：所有接口字段一律经 `frontend/src/lib/dom.js` 的 `text()`/`createTextNode` 写入，
  `frontend/src` 内禁止字符串转标记类 API；payload 里的 `<img src=x onerror=alert(1)>`
  只会显示成文本（有浏览器自动化用例）。

## 接口速查

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | 探活 |
| GET | `/api/alerts` | 分页列表，支持 `start/end/src_ip/signature_id/signature/severity/status/sort/order/page/page_size` |
| GET | `/api/alerts/{id}` | 详情（含 `rule` / `eve` / `related_flow`） |
| GET | `/api/stats` | 趋势与 Top N（`start/end/bucket/top_n`） |
| GET | `/api/rules` | 规则列表与启停状态 |
| POST | `/api/rules/{sid}/toggle` | 启停规则（可选 body `{"enabled": bool}`，请求头 `X-Operator`） |

错误口径：参数非法 400；资源不存在 404；数据库不可用 503；`page` 越界返回 200 + 空列表。

## 配置

所有可变项走 `.env`（见 `.env.example`），`.env` 已被 `.gitignore` 排除：

- `BACKEND_PORT`：宿主端口（默认 8000）
- `DB_PATH` / `EVE_PATH`：容器内路径
- `RULES_PATH` / `RULES_STATE_PATH`：规则文件与启停审计 JSON
- `FRONTEND_DIR` / `FRONTEND_VENDOR_DIR`：静态资源目录
- `POLL_INTERVAL_SEC` / `COLLECTOR_BATCH_BYTES`：采集器参数

## 已知限制

1. **规则启停不热重载**：只改 `rules/local.rules`，在线引擎要等下次回放/重启才生效；
   接口返回 `applied_via=next_replay` 如实说明。语法校验用 `docker compose exec suricata suricata -T -c /etc/suricata/suricata.yaml`。
2. **无鉴权**：任何能访问 8000 端口的人都能启停规则（M11 补）。
3. **处置状态只读**：`status` 恒为 `new`，M10 才提供状态流转接口。
4. **前后端同容器**：少一个端口与一次 CORS 配置，代价是改后端镜像会连前端一起重启；
   静态资源是只读挂载，改前端刷新即可。
5. **无评测指标**：M7–M9 未完成，README 不写 Recall/FP 数字。

## 目录

```
rules/            自研规则 + 规则说明
backend/app/      db（schema）/ collector / parser / repository / rules / api / main / settings
frontend/src/     index.html + styles.css + app.js + lib/ + views/
frontend/vendor/  vendored ECharts（含许可证与校验和）
frontend/tests/   node --test 用例 + 真实浏览器验收脚本
data/             gen_pcap.py 与样本 pcap（pcap 不入库）
docs/             自验报告
agent-log/        prompts / decisions / bugs / review 台账
```
