# AI 生成代码审查清单（M4）

审查对象：`backend/app/{api,repository,rules,settings,db,main}.py`、`backend/tests/*`、
`docker-compose.yml`、`.gitignore`、`Makefile`、`.env.example`。

| # | 检查项 | 结论 | 证据 / 说明 |
|---|---|---|---|
| 1 | SQL 是否参数化 | ✅ | 所有 SELECT 集中在 `repository.py`；值一律 `?`；`api.py` 内无 SQL 字符串。`grep "execute(f\""` 只命中 `COUNT(*)` 里的固定片段拼接，值仍走参数 |
| 2 | 排序/列名是否可注入 | ✅ | `SORT_COLUMNS` 白名单映射，用户输入只用于查表，不进 SQL；`sort=payload`、`order=asc;drop` 单测返回 400 |
| 3 | LIKE 元字符 | ✅ | `_escape_like()` 转义 `\ % _` + `ESCAPE '\'` |
| 4 | `shell=True` | ✅ 0 处 | `Select-String -Path backend -Include *.py -Pattern 'shell=True'` → 0 |
| 5 | `os.system` | ✅ 0 处 | 同上 → 0 |
| 6 | `eval` / `exec` | ✅ 0 处 | 同上 → 0 |
| 7 | 路径穿越 | ✅ | 规则文件路径只来自环境变量（`settings.py`），不接受任何请求参数拼路径；`sid` 是 `int` |
| 8 | 密钥是否硬编码 | ✅ | 新增代码无任何密码/token；`.env.example` 只有占位符；`.env` 在 `.gitignore` |
| 9 | 前端转义 / `v-html` | ✅ 0 处 | 本阶段不涉及前端（M5），`grep v-html|innerHTML` 在 backend 为 0 |
| 10 | 操作人输入是否可信 | ✅ | `X-Operator` 剔除控制字符/符号、截断 64、空值回落 `anonymous`；不参与 SQL，只进日志与审计 JSON |
| 11 | 写文件是否原子 | ✅ | 同目录临时文件 + `os.replace`；改写后重新解析复核，失败回滚原内容 |
| 12 | 写操作是否串行 | ✅ | 模块级 `threading.Lock` 包住"读-改-写"，避免并发 toggle 互相覆盖 |
| 13 | 是否误报"已热重载" | ✅ | 响应固定 `applied_via=next_replay`、`rule_check=parser_only`，并提示 `make rules-check` |
| 14 | 是否挂了 docker socket | ✅ 未挂 | `docker-compose.yml` 仅新增 `./rules:/etc/suricata/rules`（rw） |
| 15 | 只读连接 | ✅ | 查询走 `db.connect(..., writable=False)`（URI `mode=ro`）；API 不写 events 表 |
| 16 | 异常是否泄漏堆栈 | ✅ | sqlite 异常统一转 503 + 中文 detail；400/404 带可读原因 |
| 17 | 依赖是否新增 | ✅ 无 | 未引入 ORM/新库；因离线装不上 httpx，测试改用 uvicorn + urllib |
| 18 | 提交是否夹带生成物 | ✅ | `git status --short` 无 `.env`/`*.db`/`*.pcap`/`__pycache__`；`rules/.rule_state.json` 已加入 `.gitignore` |

## 遗留风险（转入后续模块）

1. **未鉴权**：任何能访问 8000 端口的人都能关规则。M11 必须补 token/反向代理。
2. **规则文件 rw 挂载**：backend 被攻破即可改引擎规则。缓解：容器不对外、rules 目录仅本服务可写；
   M11 需评估是否改为"受限写入 + 审计"。
3. **`status` 无写路径**：前端若展示"处置"按钮会失败，M10 补接口时同步补并发与审计。
4. **统计无缓存**：数据量到百万级时 `/api/stats` 会明显变慢，M10 再评估预聚合表。

---

# M5（Web 界面）审查

审查对象：`frontend/src/**`、`frontend/vendor/**`、`frontend/tests/**`、
`backend/app/main.py`、`backend/app/settings.py`、`docker-compose.yml`、`README.md`。

## 安全

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 1 | 接口字段插入 DOM 是否转义 | ✅ | 全项目只用 `lib/dom.js` 的 `el/text`，`text()` 走 `createTextNode`，`clear()` 走 `replaceChildren` |
| 2 | 禁用 API 静态扫描 | ✅ 0 | `grep -rn "v-html\|innerHTML\|document.write\|insertAdjacentHTML" frontend/src` → 0；`security.test.mjs` 自动断言（含 `eval(` / `new Function`） |
| 3 | XSS 真浏览器验证 | ✅ | payload `<img src=x onerror=alert(1)>` 在列表/详情页均显示为字面文本，DOM 中 `<img` 数为 0 |
| 4 | 原始 JSON / 规则原文渲染 | ✅ | `stringifyJson()` 后写入 `<pre>` 的 `textContent`，不是拼接 HTML |
| 5 | ECharts 是否引入 HTML 通道 | ✅ | 只用官方配置项，未写返回 HTML 字符串的 formatter；库内部实现隔离在 `src/` 之外 |
| 6 | 外网依赖 | ✅ | `index.html` 无 CDN 引用（仅有 SVG 命名空间），离线可渲染 |
| 7 | 第三方库可审计 | ✅ | `vendor/README.md` 记录版本 5.5.1、来源、Apache-2.0、sha256，附复核命令 |
| 8 | 静态目录穿越 | ✅ | `StaticFiles` 只暴露指定目录；`/static`、`/vendor` 挂载；页面路由走 hash，无服务端路径拼接 |
| 9 | 操作人输入 | ✅ | 前端只 trim 后放 `X-Operator`，后端再做字符过滤与长度截断（M4 已测） |
| 10 | 接口错误不泄露堆栈 | ✅ | 前端只展示后端 `detail` 或固定文案；500/503 不把原始堆栈写进页面 |

## 行为与数据

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 11 | 列表默认时间倒序 | ✅ | `state.sort=ts_epoch, order=desc` 默认值，URL 不写默认值保持短链 |
| 12 | 过滤真实生效 | ✅ | 浏览器验收：`severity=2` 行数 = 接口总数，且无高级别标签 |
| 13 | 排序真实生效 | ✅ | 页面目的端顺序与 `/api/alerts?sort=dest_port&order=asc` 逐条相同 |
| 14 | 分页真实生效 | ✅ | 第 1 页 / 第 2 页内容不同；`page=99999` 显示空态 |
| 15 | 未处理高亮 | ✅ | `row-new` + "未处理"徽标（不只靠颜色，同时有文字） |
| 16 | 详情可读 | ✅ | 规则原文（含 sid/rev/启停状态）、原始 eve JSON、关联 flow、payload 摘录 |
| 17 | 规则启停回显 | ✅ | 接口切换后页面状态点由 on→off，脚本结束自动恢复，不污染仓库文件 |
| 18 | 请求竞态 | ✅ | `AbortController` 取消上一笔；过滤输入 350ms 防抖 |
| 19 | 图表资源释放 | ✅ | 离开总览页调用 `disposeStatsChart()`；重复渲染先销毁旧实例 |
| 20 | 空态/错误态可区分 | ✅ | 空态"没有告警"与错误卡片"查询失败 + 重试"文案不同 |
| 21 | 页面直达/刷新 | ✅ | hash 路由，刷新 `/`、`/#/alerts/12` 均正常 |
| 22 | 列表 payload 摘录 | ✅ | 签名列下单行省略展示 `payload_excerpt`（后端截 120 字符），仍走 `text()`；XSS 实测在列表页成立 |

## 遗留风险

1. **未鉴权**：任何人都能通过界面启停规则（M11 补 token/角色）。
2. **前后端同容器**：后端镜像重建会连带重启静态资源服务；静态目录只读挂载，改前端刷新即可。
3. **前端无状态写**：处置状态恒为 `new`，界面只能看不能改（M10）。
4. **浏览器验收依赖本机浏览器**：CI 无浏览器时脚本以退出码 2 跳过，需要人工确认，不等价于通过。

---

# M6（自研规则与场景样本）审查

审查对象：`rules/local.rules`、`rules/README.md`、`data/gen_pcap.py`、`data/README.md`、
`validation/predictions.md`、`docs/自验报告.md`。

## 规则

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 1 | 规则数 ≥5、sid ≥1000000 且唯一 | ✅ | 6 条：1000001–1000006，`-T` 显示 6 rules successfully loaded |
| 2 | `-T` 0 错误 0 警告 | ✅ | 原始输出无 Error/Warning 行，退出码 0 |
| 3 | 目的地址用 `$HOME_NET` 的规则显式 `flow:to_server` | ✅ | 1000001/1000002/1000004 均显式声明，未出现反向规则警告 |
| 4 | 扫描规则端口段互斥，避免一次扫描双报 | ✅ | 1–1024 与 1025–65535 分离；快扫/慢扫 pcap 各自只命中对应 sid |
| 5 | 慢扫窗口覆盖 20s 间隔 | ✅ | 1000002 `10/300s`，`scan_slow.pcap`（20s 间隔）命中 |
| 6 | SSH 窗口与 25s 间隔匹配 | ✅ | `5/300s`；对照实验 60s 版本 3 次均 0 条 |
| 7 | SQLi 覆盖大小写/编码/注释变体 | ✅ | 6 个变体全中（见 README 矩阵），`/i` + `%27`/`/**/` 分支 |
| 8 | SQLi 不误报正常搜索词 | ✅ | `union+station` 0 条 |
| 9 | DNS 用首标签长度，不误报正常域名 | ✅ | `^[a-z0-9]{40,}\.` + 48 字符样本命中、`example.com` 0 条 |
| 10 | C2 不依赖自造 payload 字符串 | ✅ | 只看端口 + `dsize` + 计数；UDP/换端口列为已知绕过 |
| 11 | pcre 锚定、无灾难性回溯 | ✅ | 正则限定 `^`、分支字符集窄；无嵌套量词；只在 `http.uri`/`dns.query` 上执行 |
| 12 | 正则/关键字没有拼接到 shell/SQL | ✅ | 规则是静态文件，无运行时求值 |
| 13 | 启停只改目标规则块 | ✅ | 修复 `_block_complete` 后实测禁用 1000003，1000004–1000006 仍启用；`/api/rules` 始终 6 条 |
| 14 | pcre 括号不干扰规则解析 | ✅ | 新增回归用例 `test_parse_rules_pcre_parens_do_not_swallow_next_rule`；pytest 48 passed |

## 数据与可复现

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 13 | 生成脚本确定性 | ✅ | 时间戳/端口/seq 写死；重跑后老 pcap 的 SHA256 与改动前一致 |
| 14 | pcap 不入库 | ✅ | `.gitignore` 的 `data/*.pcap`；提交前 `git status` 无 pcap |
| 15 | 场景时间窗互不重叠 | ✅ | 7 个文件分别落在 10:00/10:20/10:30/10:40/10:50/11:00 之后，单文件回放可隔离 |
| 16 | 负样本 0 告警 | ✅ | `web_dns_tls.pcap` 回放 0 条 |
| 17 | 临时实验文件已清理 | ✅ | `_variant_ssh_60s.rules` 与 `_m6_*.pcap` 实验后删除，未进入工作区 |
| 18 | 文档不写死未验证的数字 | ✅ | 触发点不可复现已如实记录；变异测试仅预判的标注"未实测（M10）" |

## 遗留风险

1. **样本规模不足**：10–200 包/文件，未达 M7 的 1k–50k 口径；M7/M8/M9 未完成。
2. **阈值触发点不稳定**：只保证条数，时间戳按某次实测记录（B15）。
3. **内外网方向取舍**：慢扫只覆盖外部源，内网慢扫漏报；C2 只覆盖 TCP 4444。
4. **规则误报面未压缩**：SQLi 逐请求告警、SSH 成功登录也计数，噪声控制留给 M10 聚合/流转。
5. **未做 ground truth**：`validation/ground_truth/` 仍为空，无法计算 Recall/FP；本次只证明"命中"，不证明"指标"。

---

# M7（可复现流量样本）审查

审查对象：`data/gen_pcap.py`、`data/README.md`、M7 回放结果、同步的文档。

## 数据与确定性

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 1 | 每个样本 1000–50000 包 | ✅ | `rdpcap` 实测 1500/1120/1260/1400/1200/1660；断言在 `wrpcap` 之前 |
| 2 | 两次运行字节一致 | ✅ | 6 个 SHA256 逐文件比对 IDENTICAL |
| 3 | 无 `RandShort()`/`fuzz()` 等不可控随机 | ✅ | 随机选择统一走 `random.Random(SEED)`；源端口/seq 写死递增 |
| 4 | 目的 IP 固定、源只用 `10.0.0.0/24` | ✅ | 6 个文件全部满足（SQLi 用 `.66–.70`，正常基线用 `.10–.29`） |
| 5 | 时间窗互不重叠 | ✅ | 10:00 / 10:05 / 11:15 / 11:20 / 11:30 / 13:30 |
| 6 | 清理范围可控 | ✅ | 只匹配 `data/*.pcap`，打印清单；`data/samples/*.jsonl` 未被删除 |
| 7 | pcap 不入库 | ✅ | `.gitignore` 的 `data/*.pcap`；`git status --short` 只有脚本与 md |
| 8 | 正常基线含 HTTP/DNS/TLS 三类 | ✅ | 端口 80=480、443=240、53(UDP)=200 包；TLS 用真实录制的 hello 字节 |

## 行为层（回放）

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 9 | 每个样本回放退出码 0、无 Error 行 | ✅ | 6 次回放均 `exit=0 errorLines=0` |
| 10 | 攻击样本命中预期 sid | ✅ | 1000001:1 / 1000004:12 / 1000003:150 / 1000005:600 / 1000006:18 |
| 11 | 正常基线 0 告警 | ✅ | `benign_mixed.pcap` 回放无 alert 行 |
| 12 | 逐请求类规则条数 = 恶意请求数 | ✅ | 1000003=150（恶意 150 条）、1000005=600（长标签 600 条） |
| 13 | 阈值类规则条数可解释 | ✅ | 1000004≈160/300s 窗口、1000006≈200/300s 窗口 |
| 14 | SQLi 结果稳定（无跨场景误报） | ✅ | 修源分散后连跑 3 次 `1000001` 恒 0、`1000003` 恒 150 |
| 15 | 规则语法未受影响 | ✅ | `-T`：6 rules successfully loaded, 0 failed，无 Error/Warning |
| 16 | 后端回归未受影响 | ✅ | `pytest backend/tests -q` → 48 passed |

## 安全与工程

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 17 | 无 `shell=True` / `os.system` / `eval` / `exec` | ✅ | 脚本只有 scapy 构包 + `glob`/`os.remove`/`hashlib`；删文件路径由 `glob("data/*.pcap")` 得出，不含外部输入 |
| 18 | 无外部网络依赖 | ✅ | 不下载 pcap、不访问互联网；TLS 字节内嵌在源码里 |
| 19 | 无密钥/密码 | ✅ | 脚本无任何连接串、token |
| 20 | 失败即失败，不产出半成品 | ✅ | 包数越界直接 `SystemExit`，写在 `wrpcap` 之前 |
| 21 | 注释解释"为什么" | ✅ | 每个生成函数与清理/断言处都写了构造理由（阈值关系、误报边界、踩坑） |
| 22 | 文档与实测数字一致 | ✅ | README 里的包数/命中条数/哈希与本次实测一致；1000002 无样本如实标注 |

## 遗留风险

1. **1000002 本轮无样本**：源必须外网，与本次样本约束冲突；补样本放 M10，不伪造命中。
2. **`threshold` 计数在离线回放会被压缩**（B17）：样本侧已用多源规避，规则侧未改；
   真实线上同源高密度流量仍可能误报，文档已登记。
3. **负样本覆盖面有限**：只覆盖 80/443/53 的正常模式，未覆盖 22 端口正常运维、4444 正常服务（M10）。
4. **样本间不重叠**：能隔离单场景，测不到并发关联（M10）。
5. **仍无 ground truth**：M8 才写 `validation/ground_truth/*.json`，本次不声称任何 Recall/FP。

---

# M9（自动化评测）审查

审查对象：`validation/run_validation.py`、`validation/report.json`、`validation/report.md`、
`validation/ground_truth/*.json`（`max_count` 与区间下界）、`backend/app/db.py`（`received_at`）。

## 正确性

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 1 | 命中口径 = sid + 五元组 + 目的端口区间 + 时间窗 + 协议 | ✅ | `alert_matches()` 逐项比较；时间窗闭区间 |
| 2 | 每条告警最多归属一条期望 | ✅ | 先到先得分配，避免重复计数 |
| 3 | 期望写错只表现为漏报，不崩脚本 | ✅ | sid 9999999 实验：FAIL、FN=1、真实告警进 FP、退出码 0 |
| 4 | 负样本任何告警都计 FP | ✅ | `benign=true` 时期望为空，所有告警落入 unmatched |
| 5 | 每场景 P/R/F1 都在 | ✅ | `report.md` 场景表与 `report.json` `scenarios[].{precision,recall_*,f1}` |
| 6 | md 数字与 json 一致 | ✅ | md 由 `render_markdown(report)` 渲染同一 dict |
| 7 | 指标不写死 | ✅ | 无任何硬编码 TP/Recall；`report.json` 每次重算 |
| 8 | 重复告警口径有开关、有记录 | ✅ | `--repeats-as-fp` / `totals.repeats_as_fp`；上界来自 GT `max_count` |
| 9 | FN=0 时仍列出已知缺陷 | ✅ | 第 6 节按场景渲染 `known_limitations`，空列表时明确判为缺陷 |
| 10 | 字段缺失/端口区间颠倒时给出文件名与下标 | ✅ | `load_ground_truth()` 前置校验，报错可定位 |

## 数据与可复现

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 11 | 从零可跑（评测库每次重建） | ✅ | `reset_eval_db()` 删 db/-wal/-shm；`make validate` 直接跑通 |
| 12 | 样本缺失时给出可照做的提示 | ✅ | 缺 pcap → 提示 `python data/gen_pcap.py`；缺 GT → 提示先写期望 |
| 13 | 采集链路真实（同一份 collector 代码） | ✅ | `python -m app.collector --once` + `app.parser`/`app.db`，独立库 |
| 14 | 不污染线上数据 | ✅ | 写 `validation/.tmp/td_eval.db`，不碰 `db-data` 卷里的 `td.db` |
| 15 | 评测后恢复环境 | ✅ | 评测前记录 running 服务，结束后 `docker compose start`；本次实测三容器均恢复 running |
| 16 | 重复跑结果稳定 | ✅ | 连续 3 次全量：6/6 PASS；阈值类条数在 GT 区间内浮动并已登记 |
| 17 | 临时库不入库 | ✅ | `.gitignore` 加 `validation/.tmp/`；`report.json`/`report.md` 入库作为证据 |
| 18 | 仅标准库依赖 | ✅ | 无 scapy/pytest/requests；外部只有 docker compose CLI |

## 安全与工程

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 19 | 无 `shell=True`/`os.system`/`eval`/`exec` | ✅ | 全部走 `subprocess.run(list)`；无字符串拼命令 |
| 20 | SQL 只读且参数化 | ✅ | 唯一查询 `SELECT ... WHERE event_type='alert' AND id > ?`，参数绑定 |
| 21 | 无密钥/凭据 | ✅ | 脚本只调本机 docker compose，不连外部服务 |
| 22 | 删除操作范围受控 | ✅ | 只删 `validation/.tmp/td_eval.db*` 与容器内 `eve.json/fast.log` |
| 23 | 时延有字段支撑 | ✅ | `events.received_at` 批次打点；老库迁移补列不回填假时间 |
| 24 | 后端回归未破坏 | ✅ | 加列后 `pytest backend/tests -q` → 48 passed |

## 遗留风险

1. **采样偏差**：6 个自造场景 / 9 条期望，F1=1.0 不代表线上效果；真实流量分布未覆盖。
2. **无聚合**：precision 按告警条数，逐请求告警会天然压低它；M10 聚合后需重新定义口径。
3. **1000002 不参与指标**：报告只登记缺陷，不给该规则任何召回数字。
4. **时延含容器启动**："回放墙钟→入库"里混着 `docker compose run` 的开销，不是引擎处理时延。
5. **阈值条数只能区间表达**：单次回放的条数不可作为精确答案（B19）。

---

# M10（变异测试）审查

审查对象：`validation/run_mutation.py`、`validation/variants/results.json`、
`validation/predictions.md`（预判 + 实测 + 更正）、`docs/自验报告.md` M10 小节。

## 预判与结果

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 1 | 预判先于实测落盘 | ✅ | `predictions.md` 的"预判"表写在"实测结果"之前，且预判原文未改 |
| 2 | ≥4 个变种，每个都有四列结论 | ✅ | V1–V4：变种 / 检出与否 / 与预期是否一致 / 原因 |
| 3 | 预判错误有定位分析 | ✅ | V3 → V3a/V3b/V3c 各 50 条单独回放，条数可解释总和（50+50+0=100）；V2 不稳定 → `--repeat 6` 给 7 次分布（4/0/1/3/0/0），告警时刻落在扫描段内 |
| 4 | 原因写具体（不是"规则失效"） | ✅ | 写明 1000001 端口限 1:1024 + 1000002 源限外网；1000003 依赖 libhtp 归一化 |
| 5 | 结论反写进规则文档 | ✅ | `rules/README.md` 的 1000001/1000003 已知绕过已按实测更正 |
| 6 | 结果写进自验报告 | ✅ | `docs/自验报告.md` 的「M10：变异测试自验」六节 |

## 工程与可复现

| # | 检查项 | 结论 | 证据 |
|---|---|---|---|
| 7 | 变种可重跑（固定时间戳/端口，无 `RandShort`） | ✅ | 生成函数写死 sport/dport/时间，`wrpcap` 前排序 |
| 8 | 变种不污染 `data/` | ✅ | 落在 `validation/variants/`；回放走 `data/_mut_*.pcap` + `finally` 删除 |
| 9 | pcap 不入库、结果入库 | ✅ | `*.pcap` 忽略；`results.json` 提交 |
| 10 | 回放健康 | ✅ | 4 个变种 + 3 个定位样本均 `exit=0 errorLines=0` |
| 11 | 不引入新依赖 | ✅ | 复用 `run_validation` 的 docker 工具；生成侧用项目 venv 的 scapy |
| 12 | 无注入面 | ✅ | 只读本地 pcap、只调本机 docker；无外部输入拼接命令 |

## 遗留风险

1. **变种覆盖有限**：POST body、UTF-8 全角、更深层编码、分布式扫描都未实测。
2. **V2 的漏报无法稳定复现**：`--repeat 6` 实测 7 次回放 3 次出 1–4 条（B17 计数压缩），离线回放不能当"慢扫绕过有效"的证据；线上实时行为未实测。
3. **检出率口径不统一**：SQLi 用比例，扫描用二值（`threshold both` 语义决定）。
4. **只针对自研规则**：引擎未加载 ET/open，结论不能外推到第三方规则集。

## M10/E3 引擎可观测 · 安全与口径自查

| 检查项 | 结果 | 说明 |
|---|---|---|
| SQL 注入 | ✅ | 新查询全部具名/问号占位；`ENGINE_STATS_COLUMNS` 是代码内常量，不来自请求 |
| XSS | ✅ | 面板全部走 `el()/text()`；`node --test security.test.mjs` 16 项通过，无 `innerHTML` |
| 密钥/配置 | ✅ | 无新增密钥；`ENGINE_META_PATH` 只读文件路径，走 .env 默认值 |
| 文件读取安全 | ✅ | 只读固定路径 JSON；解析失败/缺失一律返回 null，不抛栈到前端 |
| 数据真实性 | ✅ | 三个数字各有来源；缺失显示"—"；计数器回退不给负数（B26） |
| 写操作 | — | 本模块只读，不写库、不改规则文件 |

## M12 交付阶段 · 安全与文档一致性自查

审查对象：`README.md`、`docs/自验报告.md`、`docs/worklog.md`、`agent-log/*`，以及交付前的整体回归。

| # | 检查项 | 结果 | 证据（本轮实测命令与输出） |
|---|---|---|---|
| 1 | 命令注入面：`shell=True` / `os.system` / `eval(` / `exec(` | ✅ 0 处 | 对 `backend/app/**`、`validation/*.py`、`data/*.py` 全查，四类合计 0 |
| 2 | 前端 XSS：`v-html` / `innerHTML` / `document.write` | ✅ 0 处 | `frontend/src` 全查 0 处；payload 恶意串只显示为文本（浏览器用例通过） |
| 3 | 真实密钥未入库 | ✅ | `git log --all -- .env` 输出为空；仓库只有 `.env.example` 占位符 |
| 4 | 第三方前端库完整性 | ✅ | `frontend/vendor/echarts.min.js` 的 SHA256 与 `package-lock.json` 中 `node_modules/echarts` 的 `integrity` 一致，`version` 匹配 |
| 5 | 验收残留数据未污染交付库 | ✅ | F7 实测注入的 XSS 测试行已删除；容器内 `/tmp/seed_xss.py`、`/tmp/cleanup_xss.py` 已 `rm -f` |
| 6 | 清卷重建可用 | ✅ | `down -v` + `up -d` 1.0 s，30 s 内 healthy，`/health` 200、`/api/alerts` 200；**顺带发现"删库重灌"**（offset 存库），已登记为 README 已知缺陷 12 |
| 7 | 文档无占位符残留 | ✅ | `README.md` + `docs/*.md` 全文 `grep "__"` → 0 命中 |
| 8 | 文档数字与 `report.json` 一致 | ✅ | 逐项核对 779/0/0、9/9、100%/100%/1.000、1525.9/1614.5 ms、6 场景各条数与时延 |
| 9 | 已知缺陷不写"无" | ✅ | README 12 条，每条含影响 + 修法；自验报告 §4 列 8 条并给根因 |
| 10 | 台账达标 | ✅ | prompts 36 条（逐条标注有效/废话）、decisions 32 条、bugs 26 条（四要素齐全）、review 分模块清单 |
| 11 | 回归未退化 | ✅ | `pytest backend/tests -q` 97 passed；`node --test` 16 passed / 0 failed；`make validate` 6/6 PASS |

## 遗留风险（交付时仍需对方知晓）

1. **无鉴权**：8000 端口可达者即可启停规则、改写处置状态。演示可接受，内网暴露前必须补（见 README 已知缺陷 2/3）。
2. **1000002 规则无自动验证**：6 条规则里只有 5 条被 `make validate` 覆盖，报告不计该规则指标。
3. **录屏未录制**：提交前自查清单第 11 项标记"待本人录制"，文档不能替代。
4. **评测样本为自造**：Precision/Recall 只对 6 个自造样本成立，不代表真实流量；负样本未覆盖 22/4444 端口与合法长标签域名。
