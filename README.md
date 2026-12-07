# network-security · 流量威胁检测系统

基于 Suricata 的流量威胁检测系统（B/S）：pcap 回放 → 引擎出 `eve.json` → 采集器归一入库 → FastAPI → Web 界面研判。

当前进度：**M0–M10 已交付**（骨架 / 引擎 / 采集 / 解析 / 查询接口 / Web 界面 / 自研规则与场景样本 /
ground truth / 自动化评测 / 变异测试与告警聚合、处置流转、引擎可观测），M11 安全检查与 M12 文档已收尾。
未实现项列在「已知缺陷」，不隐藏。

指标口径说明：本文档出现的数字**均摘自 `validation/report.json`**（并注明生成时间），
`report.md` 由同一个 json 渲染。数字以 json 为准，口径解释以 `report.md` 为准——两者不一致说明是文档过期，重跑 `make validate` 即可校正。

文档索引：`docs/自验报告.md`（逐模块自验 + 总览 + 自查清单）、`docs/worklog.md`（工时与卡点）、
`agent-log/`（prompts / decisions / bugs / review 四件套）。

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

**耗时实测**（本机，镜像与构建产物已缓存）：
`docker compose down -v && docker compose up -d` **1.0 秒**完成，30 秒内 `td-backend` / `td-suricata` 转 `healthy`；
单个 pcap 回放 `wall_seconds` 约 1.0–1.2 秒，采集器追平 eve.json 约 1–2 秒。
即"从 pcap 到界面出告警"在**缓存环境下 < 1 分钟**，满足 5 分钟的工程目标。
首次启动需拉 `jasonish/suricata:7.0` 与构建后端镜像，耗时取决于网络，**未计时**（不写没测过的数字）。

**常见问题**

- **端口被占用**：改 `.env` 里的 `BACKEND_PORT`（默认 8000）。只有后端映射到宿主，引擎不映射端口。
- **`td-suricata` 一直 `Restarting`**：先看 `docker compose logs suricata`。
  本镜像自带 entrypoint 会对只读挂载做 `chown` 并 `exit 1`，仓库已用 `entrypoint: ["/usr/bin/suricata"]` 绕过；
  若自定义镜像 tag，需要重新确认这一条仍然成立（见 `agent-log/bugs.md` B1）。
- **在线抓包报 `AF_PACKET: Operation not permitted`**：`cap_add: NET_RAW` 对非 root 无效，
  容器必须以 uid 0 运行（仓库已配置，理由写在 `docker-compose.yml` 注释里，见 B2）。
- **界面没数据但 `out/eve.json` 有内容**：看 `docker compose logs collector` 的 `offset`。
  偏移量存在 SQLite 里，**删掉 volume 就会归零，采集器会把 `out/eve.json` 里现存的告警重新灌一遍**（本次验收实测，
  清库后 150 条历史告警被重灌）。要彻底清空，先停服务再同时清 `out/eve.json` 与卷。
- **控制台中文乱码**：`eve.json` 与前端资源都是 UTF-8；Windows PowerShell 默认按 GBK 输出，
  `Get-Content` 显示的乱码不代表文件坏了（用 `read_file` 或显式 `-Encoding UTF8` 复核）。

## 架构

```
┌──────────────────────────────────────────────────────────────────────────┐
│ 数据源：data/*.pcap（回放）或网卡（在线，可选）                            │
└───────────────┬──────────────────────────────────────────────────────────┘
                ▼
      ┌───────────────────┐   rules/local.rules（6 条自研，sid 1000001–1000006）
      │ Suricata 7（IDS） │◀── suricata.yaml（只读挂载）
      └─────────┬─────────┘
                │ out/eve.json（append-only，五类事件：alert/flow/dns/http/tls + stats）
                ▼
      ┌───────────────────┐        ┌──────────────────────────────┐
      │ collector（独立进程）│──────▶│ SQLite（命名卷 db-data/td.db）│
      │ 按行 tail + offset  │        │ events 表 + alert_audit 审计  │
      └───────────────────┘        └───────────┬──────────────────┘
                                               ▼
                                   ┌─────────────────────────┐
                                   │ FastAPI（查询/统计/启停）│
                                   └───────────┬─────────────┘
                                               ▼
                                   ┌─────────────────────────┐
                                   │ Web 界面（原生 ES Mod.） │
                                   └─────────────────────────┘
```

| 组件 | 技术 | 为什么选它（而不是替代方案） |
|---|---|---|
| 检测引擎 | Suricata 7.0，IDS 模式 | 有成熟的规则语法与流重组、协议解析，`eve.json` 是结构化输出可直接消费。替代方案是自己写 Sniffer + 规则引擎，等于重写一遍协议栈，48 小时内不可能可靠 |
| 采集 | Python 标准库按行 tail | 只需消费一个文件，引 filebeat/Kafka 的运维成本 > 收益。代价是文件轮转与 offset 要自己管，已用"offset 落库 + 整行 sha1 去重"补上 |
| 存储 | SQLite（命名卷） | 零配置、单文件可备份、评测能"一场景一库"隔离。替代 MySQL 会多一个容器与初始化脚本，收益只在百万行以上才出现 |
| 后端 | FastAPI | 与采集器同语言，直接复用 `db.py` 的 SCHEMA/COLUMNS/connect；参数校验与错误码写起来比裸 `http.server` 短 |
| 前端 | 原生 HTML + ES Module | 零构建：没有 `package.json`、`node_modules`、打包链，浏览器直接加载，验收不依赖 npm。代价是没有组件生态，ECharts 单独 vendored 解决 |
| 编排 | Docker Compose | 三容器拓扑 + 引擎的 `NET_RAW`/`NET_ADMIN` 权限声明式表达；`make up` 一条命令起全栈 |
| 评测 | 自写 `run_validation.py` | 指标口径（命中/漏报/误报、两套时延、两套 Recall）必须能自己解释；套通用框架反而要写适配层 |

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

结果：4 个变种拆成 **7 组实测，4 组与预判一致、3 组被推翻**（V2 慢扫、V3a/V3b 编码）。
SQLi 全编码的预判错了（实测 100/150 命中），根因是 `http.uri` 会做一次百分号解码——
"编码"不是绕过手段，"关键字拆词"（`UN/**/ION`，实测 0/50）才是。
详见 `validation/predictions.md` 与 `docs/自验报告.md` 的 M10 小节。

## 数据自验结果

数据来源：`validation/report.json`，生成时间 `2026-12-07T14:17:13Z`（重跑 `make validate` 会刷新）。
下表数字与 json 一一对应，口径解释见 `validation/report.md`。

| 场景 | pcap | 期望条数 | 命中期望 | 实际告警 | 判定 |
|---|---|---|---|---|---|
| 正常基线 | `benign_mixed.pcap` | 0（负样本） | — | 0 | PASS |
| SSH 爆破 | `bruteforce_ssh.pcap` | 1 | 1 | 10 | PASS |
| C2 心跳 | `c2_heartbeat.pcap` | 1 | 1 | 18 | PASS |
| DNS 超长标签 | `dns_abnormal.pcap` | 1 | 1 | 600 | PASS |
| SYN 扫描 | `scan_syn.pcap` | 1 | 1 | 1 | PASS |
| HTTP SQLi | `sqli_http.pcap` | 5 | 5 | 150 | PASS |

| 总体指标 | 数值 | 口径 |
|---|---|---|
| 场景 / 期望 | 6 / 9，全 PASS | 5 攻击 + 1 正常 |
| TP / FP / FN | 779 / 0 / 0 | TP、FP 按告警条数，FN 按期望条数 |
| Recall（按期望）/ Recall（按条数） | 100.0% / 100.0% | 两套口径都列出，避免"挑好看的那个" |
| Precision / F1 | 100.0% / 1.000 | 由上面两项计算 |
| 原始告警 / 入库 | 779 / 779 | 采集器整行 sha1 去重，本轮无重读行，去重率 0.0% |
| 时延（回放墙钟→入库） | 均值 1,525.9 ms，最大 1,614.5 ms | 真实处理时延 |
| 时延（包时间→入库） | 均值 29,386,515,141.9 ms | 样本时间固定在 2026-01-01，含约一年历史偏移，只作绝对量记录 |

**FP=0、FN=0 不等于无缺陷**：本次期望只覆盖 9 条已写进 `ground_truth` 的形态，
没写进期望的绕过方式不会计入召回。已知漏报面（DoH/DoT、分布式爆破、POST body 注入、
关键字拆词、非标准端口等）逐条登记在 `validation/report.md` §6 与本文「已知缺陷」。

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
- **趋势图横轴是时间轴（`type: "time"` + `useUTC: true`）**，不是类目轴：回放样本时间固定在 2026-01-01，
  与当前时间差近一年，类目轴会把唯一的桶画成一根没有上下文的刻度（曾按此报障，见 `agent-log/bugs.md` B27）。
  轴范围由数据两端各留一个桶宽决定，刻度文案按 UTC 手写，同日只显示 `HH:mm`。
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

## 已知缺陷

每条都写"影响 + 修法"。写"无"说明没检查过——这里是 12 条，逐条可复现。
修法与优先级见 `agent-log/review.md` 的遗留风险段。

1. **规则启停不热重载**
   - 影响：界面关掉某条规则后，正在运行的在线引擎不会立刻停用，要等下次回放或重启容器。
     这段时间的告警仍按旧规则产生，容易被误认为"启停没生效"。接口返回 `applied_via=next_replay` 如实说明，但用户不一定看返回值。
   - 修法：给 Suricata 发 `SIGUSR2` 触发规则重载，或用 `suricatasc` 走 unix socket 的 `reload-rules`；
     需要把 socket 挂进后端容器并做权限控制，属于 M11 的活。当前用 `make rules-check` 兜住"文件改对了但语法错"的风险。
2. **无鉴权：任何能访问 8000 端口的人都能启停规则**
   - 影响：能改 `rules/local.rules` 就等于能关掉检测。演示环境可接受，暴露到内网就是真实风险。
   - 修法：反向代理加 basic auth 或后端加 token 中间件（FastAPI `Depends`），只读角色只放行 GET。
     工作量约半天，未做是因为会连带改前端所有请求头。
3. **处置流转无身份认证**
   - 影响：`X-Operator` 是自报工号，任何人可填任意名字。审计记录的是"谁声称操作"，不是"谁有权操作"，出问题时不能作为追责依据。
   - 修法：与第 2 条共用同一套鉴权，`operator` 从 token 解出而不是从请求头取；审计表加 `source_ip` 便于溯源。
4. **聚合是查询时计算，不做物化**
   - 影响：同一份数据换 `DEDUP_WINDOW_SEC` 就换分组，历史结论不可复现；百万行级聚合查询未压测，
     当前库（1.4 万行 events / 1559 条 alert）实测可用。组状态取"组内最近一次处置"，组内混排会标 `status_mixed`。
   - 修法：物化 `alert_group` 表 + 入库时增量归组；代价是窗口参数变更需要重算，得不偿失之前不做。
5. **规则加载耗时是"实测"不是"引擎自报"**
   - 影响：`stats` 事件只有 `rules_loaded/last_reload`，没有耗时字段，面板数值来自 `suricata -T` 冷启动计时
     （含容器 exec 开销，偏大）。未跑 `make engine-cost` 时显示"—"；pcap 回放模式下 `stats.capture` 可能缺失，
     丢包显示"—"而不是 0；多次引擎运行混在一份 eve.json 里时差分类速率判为不可比（显示"—"）。
   - 修法：`suricatasc -c ruleset-stats` 能拿到部分计数，但耗时仍需外部计时；更彻底是加 prometheus 输出。
     已用"显示 — 而不是 0"避免把缺失当真实值。
6. **前后端同容器**
   - 影响：少一个端口与一次 CORS 配置，代价是改后端镜像会连前端一起重启；静态资源只读挂载，改前端刷新即可。
   - 修法：拆成独立 nginx 容器，用 `FRONTEND_DIR` 已有抽象即可切；不做的理由是当前只有一个前端使用者。
7. **评测覆盖有限：6 个自造样本、9 条期望，无真实流量**
   - 影响：Precision 按告警条数算，会被"逐请求告警"自然压低，不代表线上误报率；没有真实流量基线，
     FP=0 只说明"这套自造正常流量不触发规则"。
   - 修法：接一份真实出口流量（脱敏）做负样本基线；把 `ground_truth` 扩到 20+ 条期望。
     指标口径本身不用改，脚本已支持任意份 `ground_truth/*.json`。
8. **规则 1000002（外部慢扫）本轮无样本，不参与指标**
   - 影响：6 条规则里有 1 条只有 M6 的历史命中记录，评测报告不计它。读者可能误以为 6 条规则都被自动验证过——实际是 5 条。
   - 修法：样本约束要求目的 IP 固定、源只用内网段，与该规则"源必须在 `$EXTERNAL_NET`"冲突。
     补一个源为外网段的样本即可（`gen_pcap.py` 里改 `src_ip` 后重写一份 ground truth），1 小时内可完成。
9. **阈值触发点不可精确复现**
   - 影响：`threshold` 在 pcap 多线程回放下的首次告警包序号会浮动（同一 `scan_syn.pcap` 曾分别在第 28/47/50/81 个 SYN 触发）。
     稳定的是"不足阈值 0 条、达标窗口内 1 条"。任何"第 N 个包必然告警"的断言都会间歇性失败。
   - 修法：单线程回放（`--runmode=single`）可固定触发点，代价是回放变慢；当前选择改文档口径而不是改引擎。
10. **同源高密度流量会"计数打亮"阈值规则**
    - 影响：单源 180 条 HTTP 会话（按包时间算远低于 10 秒阈值）会让 1000001 偶发误报，
      根因是离线回放的计数压缩。样本侧已用"多源分散"（5 源 × 36 条）规避，规则侧未改。
    - 修法：`threshold` 换 `detection_filter` 并按流统计，或加 `flow:to_server` 之外的目的端口白名单；
      需要先在真实流量上确认不会引入新的漏报。
11. **SSH 样本不含真实认证过程**
    - 影响：`bruteforce_ssh.pcap` 只有三次握手 + banner 交换，规则也只看 SYN，不区分认证成功/失败。
      真实爆破的"失败重试"语义没有被覆盖，无法证明对成功爆破后的横向移动无感。
    - 修法：造带 `SSH-2.0` 版本串与失败响应（`Authentication failed`）的完整会话，并在 `suricata.yaml` 启用 ssh app-layer；
      解析器同步加 ssh 事件类型。
12. **删库后历史告警会被重灌（验收时实测发现）**
    - 影响：采集器 offset 存在 SQLite 里。`docker compose down -v` 或删 `td.db` 后 offset 归零，
      采集器会把 `out/eve.json` 里**现存的全部告警**重新入库。本次验收实测：清卷后 150 条历史告警被重灌；
      若 `out/eve.json` 从未清理，可能重灌多轮回放的累计告警，界面上的"总告警数"会虚高。
    - 修法：清库时同时清 `out/eve.json`（`make replay` 就是这种成对清理）；或把 offset 移出 db
      （独立文件 / 与 eve.json 同目录），让"清库"与"重置读取位置"解耦。README「常见问题」已提示这一行为。

## 设计取舍

每条都写"选了什么 / 放弃什么 / 代价是什么"，对应 `agent-log/decisions.md` 的 D 编号。

- **引擎用 Suricata 而不是自研检测器**（D 见 `rules/README.md` 背景）：自研等于重写协议解析与流重组，
  48 小时内不可能可靠。代价是规则语法受限于 Suricata，且必须吃透 `eve.json` 字段（见 `agent-log/bugs.md` 里 6 条字段类错误）。
- **采集自写 tail，不用 filebeat/Kafka**（D24 邻居）：只读一个文件，引入消息队列的运维成本大于收益。
  代价是文件轮转、半行、offset 全要自己处理，多花了约 1 小时。
- **存储用 SQLite 而不是 MySQL**：零配置、单文件可备份、评测能一场景一库隔离（`validation/.tmp/td_eval.db`）。
  代价是并发写只有单写者，百万行以上要换；当前 1.4 万行 events 无压力。
- **前端零构建 + vendored ECharts，不用 CDN 也不上打包器**（D8/D10）：浏览器直接加载 ES Module，
  没有 `node_modules`，断网可用，验收不依赖 npm。代价是没有组件生态，ECharts 需自行校验完整性
  （SHA256 与 `package-lock.json` 的 `integrity` 比对，见 `frontend/vendor/README.md`）。
- **前端同源托管，不另起 nginx**（D9）：少一个端口、一份 CORS 配置、一个镜像。代价是改后端镜像会连前端一起重启。
- **路由用 hash 而不是 History API**（D11）：静态托管无需服务端 rewrite，刷新与直达都不会 404。代价是 URL 里带 `#/`。
- **聚合在查询时算，不落 group 表**（D30）：换窗口不用重算历史，实现只有几十行。代价是百万行级性能未验证，
  且历史结论随窗口参数变化（已写进已知缺陷 4）。
- **处置改整组，不改单行**（D31）：用户看到的是聚合后的一行，只改代表行会造成"组内状态不一致"。
  代价是原始行状态被组状态覆盖，审计表必须记录影响条数。
- **评测自写脚本，不套通用框架**：命中/漏报/误报、两套时延、两套 Recall 的口径必须自己能解释；
  通用框架要写适配层，反而更慢。代价是没有现成的可视化，报告靠 `report.md` 渲染。
- **评测采集在宿主机跑独立库**（D24）：与线上 `td.db` 物理隔离，评测可以随便清库、重复回放。
  代价是"评测时延"比容器内真实链路偏小（已在 `report.md` 声明）。
- **主动砍掉的功能**：事件串联（需求 E3）、登录与角色（E5）、实时推送（O1）、MITRE 映射（O3）、
  LLM 研判（O4）、多 pcap 并发（O5）。理由：48 小时窗口里 P0 全绿 + P1 三项（聚合、流转、可观测）比
  铺满功能更重要；E3 与 E5 的验收成本（阶段顺序可解释、权限真的生效）高于剩余时间，
  与其做半成品，不如在文档里说清没做。

## 工时

累计 **约 21 小时**（D1 8.5 h / D2 12.5 h），25 次提交跨两天。
工时与卡点明细见 `docs/worklog.md`；卡点分布：引擎字段认知 23%、容器权限 19%、工具链编码 19%、
阈值可复现性 15%、数据库迁移 15%、前端验收口径 9%。

## 目录

```
rules/            自研规则 + 规则说明
backend/app/      db（schema）/ collector / parser / repository / rules / api / main / settings
frontend/src/     index.html + styles.css + app.js + lib/ + views/
frontend/vendor/  vendored ECharts（含许可证与校验和）
frontend/tests/   node --test 用例 + 真实浏览器验收脚本
data/             gen_pcap.py 与样本 pcap（pcap 不入库）
validation/       ground_truth/*.json + run_validation.py + report.json / report.md + predictions.md
docs/             自验报告.md（逐模块 + 总览 + 自查清单）、worklog.md（工时与卡点）
agent-log/        prompts / decisions / bugs / review 台账
```
