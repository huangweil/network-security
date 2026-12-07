# network-security · 流量威胁检测系统

基于 Suricata 的流量威胁检测系统（B/S）：pcap 回放 → 引擎出 `eve.json` → 采集器归一入库 → FastAPI → Web 界面研判。

当前进度：**M0–M9 已完成**（骨架 / 引擎 / 采集 / 解析 / 查询接口 / Web 界面 / 自研规则与场景样本 /
规模化流量样本 / ground truth / 自动化评测），M10–M12 仍在进行。
检测指标只从 `validation/report.json` 读取（`report.md` 由它渲染），本文档不摘抄数字，避免两处口径打架。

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
                        ├─▶ FastAPI /api/*（查询聚合 + 处置流转 + 规则启停）
                        └─▶ Web 界面（原生 ES Module，同源托管）
```

## 功能（已完成部分）

- [x] 告警列表：时间、五元组、签名、severity、协议、处置状态；按时间/源 IP/签名/签名 ID/severity/状态过滤；排序；分页；未处理行高亮
- [x] 告警详情：签名全文、payload 摘录、命中规则原文、原始 eve JSON、同 flow 的关联 flow
- [x] 总览：时间窗（1h/24h/7d/全部）、小时/天粒度、Top N、ECharts 趋势图、Top 源 IP / 签名 / 目的端口
- [x] 规则管理：查看规则原文与启停状态、启停规则（写入 `rules/local.rules`）
- [x] 查询接口：`GET /api/alerts`、`/api/alerts/{id}`、`/api/stats`、`/api/rules`、`POST /api/rules/{sid}/toggle`
- [x] 自研规则集（6 条）：SYN 快扫、外部慢速/高端口扫描、HTTP SQLi、SSH 爆破、DNS 超长标签、C2 心跳；
  每条规则在 `rules/README.md` 写清检测内容、设计依据、已知绕过与变异失效场景
- [x] 场景样本（M7）：`python data/gen_pcap.py` 生成 **6 个**固定时间戳、可重跑的 pcap
  （5 攻击 + 1 正常基线），每个 1000–50000 包，两次运行 SHA256 一致
- [x] ground truth（M8）：`validation/ground_truth/*.json` 共 6 份，逐条写 sid / 五元组 / 目的端口区间 /
  时间窗 / min_count / max_count，负样本 `expected_alerts` 为空
- [x] 评测（M9）：`make validate` 一条命令完成「回放 → 采集 → 比对 → 写报告」，
  产出 `validation/report.json` 与 `validation/report.md`（每场景 P/R/F1、总体指标、误报明细、时延、去重率）
- [x] 变异测试（M10 起步）：4 个变种（扫描改端口段/改间隔，SQLi 改编码/改大小写），
  预判写在 `validation/predictions.md`，实测与结论见 `docs/自验报告.md` 的 M10 小节
- [x] 告警聚合（M10/E1）：同 `signature_id` + 同五元组、相邻间隔 ≤ `DEDUP_WINDOW_SEC`（默认 60）合并为一条，
  带命中次数、首末时间、原始告警 ID 列表；不同 sid 永不合并；列表可切回原始逐条
- [x] 处置流转（M10/E2）：new ⇄ 已确认 / 误报 / 忽略，组级写入 + `alert_audit` 审计
  （操作人、时间、前后状态、影响条数），详情页可操作，列表可按状态筛选
- [x] 引擎可观测（M10/E3）：`#/engine` 面板展示运行状态、丢包计数、告警吞吐（来自 eve.json 的 `stats` 事件）
  与规则加载耗时（`make engine-cost` 冷启动 `suricata -T` 实测，stats 里没有该字段）
- [ ] 事件串联 / 登录鉴权（M11–M12）——未做

## 自研规则与场景样本（M6 规则 / M7 样本）

| sid | 场景 | 关键机制 | 验证样本（包数 / 命中） |
|---|---|---|---|
| 1000001 | SYN 快扫（1–1024） | `threshold: both, by_src, 50/10s` | `scan_syn.pcap`（1500 / 1 条） |
| 1000002 | 外部慢速/高端口扫描 | `threshold: both, by_src, 10/300s`，源限 `$EXTERNAL_NET` | **本轮无样本**（技术原因见 `data/README.md`；M6 记录仅作历史证据） |
| 1000003 | HTTP SQLi | `http.uri` + `pcre`（大小写、`+`/`%20`、`%27`、`/**/`） | `sqli_http.pcap`（1260 / 150 条） |
| 1000004 | SSH 爆破 | `threshold: both, by_src, 5/300s`（25s 间隔场景） | `bruteforce_ssh.pcap`（1120 / 12 条） |
| 1000005 | DNS 超长首标签 | `dns.query` + `pcre:"/^[a-z0-9]{40,}\./"` | `dns_abnormal.pcap`（1400 / 600 条） |
| 1000006 | C2 心跳 | 固定端口 4444 + `dsize:1<>64` + `both, 4/300s` | `c2_heartbeat.pcap`（1200 / 18 条） |
| — | 正常基线 | 不应命中任何规则 | `benign_mixed.pcap`（1660 / **0 条**） |

```bash
# 规则语法：必须 6 rules successfully loaded，且无 Error/Warning
docker compose run --rm suricata -T -c /etc/suricata/suricata.yaml

# 生成 6 个样本（会先删 data/*.pcap；固定时间戳，重跑字节一致）
python data/gen_pcap.py

# 单文件回放后看命中（先停掉在线抓包，避免争用 eve.json）
docker compose stop collector suricata
docker compose run --rm --entrypoint sh suricata -c "rm -f /var/log/suricata/eve.json /var/log/suricata/fast.log"
docker compose run --rm suricata -r /data/sqli_http.pcap -l /var/log/suricata -c /etc/suricata/suricata.yaml
```

每条规则的实测 sid/条数、SQLi 变体矩阵、阈值边界与变异失效预判，见
`rules/README.md`、`validation/predictions.md`；样本清单与已知缺口见 `data/README.md`；
M7 的包数 / SHA256 双跑一致 / 逐文件回放记录见 `docs/自验报告.md` 的 M7 小节。

## 评测（M9）

```bash
make validate                                    # Windows 若无 make：python validation/run_validation.py
make validate PYTHON=.venv/Scripts/python.exe     # 指定解释器
```

一条命令做四件事：逐个 pcap 离线回放 → 采集器入库 → 与 `validation/ground_truth/*.json` 比对 →
同时写出 `validation/report.json` 与 `validation/report.md`（md 只渲染 json，不重算数字）。

判定口径（细节见 `report.md` 的"口径与假设"）：

- **命中**：sid 相符 + 源/目的 IP 相符 + `dest_port` 落在 `dst_port_range` + 时间落在 `window`（闭区间）+ 协议一致；
- **漏报（FN）**：某条期望的命中条数 < `min_count`，按期望条计；
- **误报（FP）**：不匹配任何期望的告警、负样本的任何告警、以及重复告警超出 `max_count` 的部分
  （后者默认计 FP，可用 `--no-repeats-as-fp` 关闭，报告会记录口径）；
- **时延**：给两个口径——"包时间→入库"（含 pcap 自身历史偏移，离线回放必然很大）与
  "回放墙钟→入库"（真实处理时延）；起点优先用 eve 的 `flow.start`；
- **去重率**：原始 alert 行数 vs SQLite 新增行数，采集器按整行 sha1 去重。
  这是"入库去重"，与 M10 的"业务聚合"（`GET /api/aggregation` 的 groups/raw_alerts）是两个口径，不要混用。

已知口径限制（如实写，不粉饰）：1000002 无样本故不参与指标；评测报告不含业务聚合口径（聚合只在线上
查询时计算，见 `/api/aggregation`）；采集器在宿主机以同一份 `backend/app` 代码运行、写独立库
`validation/.tmp/td_eval.db`，不碰线上 `td.db`。

变异测试（M10 起步）：

```bash
.venv/Scripts/python.exe validation/run_mutation.py    # 生成 4 个变种 → 回放 → 对比预判
```

结果：4 个变种中 3 个与预判一致；SQLi 全编码的预判错了（实测 100/150 命中），
根因是 `http.uri` 会做一次百分号解码——"编码"不是绕过手段，"关键字拆词"才是。
详见 `validation/predictions.md` 与 `docs/自验报告.md` 的 M10 小节。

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
| GET | `/api/alerts` | 分页列表（默认按聚合组），支持 `start/end/src_ip/signature_id/signature/severity/status/group/sort/order/page/page_size` |
| GET | `/api/alerts/{id}` | 详情（含 `rule` / `eve` / `related_flow` / `group` / `audit`） |
| POST | `/api/alerts/{id}/status` | 处置流转（body `{"status": "...", "note": "..."}`，请求头 `X-Operator`），改整组并写审计 |
| GET | `/api/aggregation` | 聚合口径去重率：`raw_alerts` / `groups` / `merged_count` / `reduction_rate` |
| GET | `/api/engine/status` | 引擎状态：`engine`（运行状态/快照年龄）、`capture`（丢包）、`alerts`（吞吐）、`rules.load`（加载耗时） |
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
- `DEDUP_WINDOW_SEC`：告警聚合窗口（秒，默认 60，上限 86400）；相邻两条间隔 ≤ N 才并入同一组
- `ENGINE_META_PATH`：规则加载耗时实测文件（默认容器内 `/var/log/suricata/rules_load.json`，
  即仓库 `out/rules_load.json`；由 `make engine-cost` 生成，缺失时面板显示"未测量"）

## 已知限制

1. **规则启停不热重载**：只改 `rules/local.rules`，在线引擎要等下次回放/重启才生效；
   接口返回 `applied_via=next_replay` 如实说明。语法校验用 `docker compose exec suricata suricata -T -c /etc/suricata/suricata.yaml`。
2. **无鉴权**：任何能访问 8000 端口的人都能启停规则（M11 补）。
3. **处置无身份认证**：`X-Operator` 是自报工号，任何人都能填任意名字；审计记录的是"谁声称操作"，
   不是"谁有权操作"，鉴权随 M11 补。
4. **聚合是查询时计算**：同一份数据换窗口 N 就换分组，不做物化；大库（百万行级）的聚合查询性能未压测，
   当前规模（10 万行内）实测可用。组状态取"组内最近一次处置"，组内混排状态会标 `status_mixed`。
5. **规则加载耗时是"实测"不是"引擎自报"**：eve.json 的 `stats` 只有 `rules_loaded/last_reload`，
   没有耗时字段；面板上的数值来自 `suricata -T` 冷启动计时（含容器 exec 开销，偏大），
   不含热重载；未跑 `make engine-cost` 时显示"—"。pcap 回放模式下 `stats.capture` 可能缺失，
   丢包显示"—"而不是 0；多次引擎运行混在一份 eve.json 里时，差分类速率会判为不可比（显示"—"）。
6. **前后端同容器**：少一个端口与一次 CORS 配置，代价是改后端镜像会连前端一起重启；
   静态资源是只读挂载，改前端刷新即可。
7. **评测口径有限**：M9 只跑 6 个自造样本、9 条期望；没有真实流量、没有告警聚合，
   Precision 按告警条数算会被"逐请求告警"自然压低，不代表线上误报率。指标只从 `validation/report.json` 读；
   聚合口径的去重率（`/api/aggregation`）是另一套统计，不参与评测指标。
8. **1000002 本轮无样本**：样本约束（目的 IP 固定、源只用内网段）与该规则"源必须在外网"冲突，
   拿内网源打它只能得到结构性漏报，故不伪造命中，补样本放 M10，评测里也不计该规则指标。
9. **阈值触发点不可精确复现**：`threshold` 在 pcap 多线程回放下的首次告警包序号会浮动
   （同一 `scan_syn.pcap` 曾分别在第 28/47/50/81 个 SYN 触发，M7 复核仍如此）；稳定的是"不足阈值 0 条、达标窗口内 1 条"。
   文档只承诺条数与命中的 sid，不承诺逐字节一致的时间戳。
10. **同源高密度流量可能"计数打亮"**：M7 实测单源 180 条 HTTP 会话会让 1000001 偶发误报
   （按包时间算远低于阈值），属 `threshold` 离线回放的计数压缩问题。样本侧已用"多源分散"规避，
   规则侧未改；真实线上高密度同源流量仍需按此风险看待。
11. **SSH 样本不含真实认证**：`bruteforce_ssh.pcap` 只有三次握手 + banner 交换，规则也只看 SYN；
   不能代表完整 SSH 爆破行为（解析器也未启用 ssh app-layer）。

## 目录

```
rules/            自研规则 + 规则说明
backend/app/      db（schema）/ collector / parser / repository / rules / api / main / settings
frontend/src/     index.html + styles.css + app.js + lib/ + views/
frontend/vendor/  vendored ECharts（含许可证与校验和）
frontend/tests/   node --test 用例 + 真实浏览器验收脚本
data/             gen_pcap.py 与样本 pcap（pcap 不入库）
validation/       ground_truth/*.json + run_validation.py + report.json / report.md
docs/             自验报告
agent-log/        prompts / decisions / bugs / review 台账
```
