# 决策台账（M4）

格式：选项 / AI 建议 / 我的判断 / 结果 / 如果重来。

---

## D1 · 规则启停怎么"真生效"

- 选项 A：源码 `rules/` 保持只读，后端生成"启用副本"到可写目录，再用 Suricata unix socket 热重载。
- 选项 B：`rules/` 给 backend rw 挂载，toggle 直接注释/取消注释 `local.rules`，下次回放生效。
- 选项 C：backend 挂 `/var/run/docker.sock`，执行 `docker compose exec suricata suricata -T` 并重启容器。

- AI 建议：倾向 A（最"干净"），但明确列出 A 需要改 `suricata.yaml`（unix-command）与额外共享卷。
- 我的判断：选 B。理由：本阶段验收只要求"关闭后重新回放不再告警"，A 引入的 socket/卷是新故障点；
  C 直接把宿主 docker 控制面暴露给 Web 后端，不可接受。
- 结果：B 跑通双向验证（关闭 → `Alerts: 0`；启用 → `Alerts: 1`）。代价是接口必须诚实返回
  `applied_via=next_replay`，并额外提供 `make rules-check` 做权威语法校验。
- 如果重来：仍选 B，但第一天就把"下次回放生效"写进接口契约，避免前端以为点了按钮立刻生效。

---

## D2 · 处置状态要不要在本阶段提供写接口

- 选项 A：加 `PATCH /api/alerts/{id}/status`（+ 批量）。
- 选项 B：只读过滤，`status` 恒为 `new`，写入留 M10。

- AI 建议：原文"写操作记录操作人和时间"暗示有写操作，建议至少加单条 PATCH。
- 我的判断：选 B。本阶段验收清单里没有状态流转，加了就要连带做并发、审计、权限，
  范围会从"查询接口"膨胀成"处置流程"。
- 结果：`status/updated_at/operator` 三列建好并支持过滤，但没有任何接口能改它；
  单测里直接改库模拟"已处置"数据来验证过滤下推。
- 如果重来：选 B，但应在 README/接口文档里显式标注"status 目前恒为 new"，否则前端会以为是 bug。

---

## D3 · 操作人来源与鉴权

- 选项 A：`X-Operator` 请求头，缺省 `anonymous`，不做鉴权。
- 选项 B：本阶段引入 `.env` 的 `TD_API_TOKEN` 做 Bearer 校验，operator 由 token 映射。

- AI 建议：A，并给出"过滤控制字符 + 截断 64"的落地方式。
- 我的判断：A。鉴权是 M11 的活，本阶段先上会让 M4 的验收命令全部要带 token，成本大于收益。
- 结果：`_sanitize_operator` 允许中文/字母/数字/`._@-`，其余字符剔除；单测验证 `"  al ice!  " → "alice"`。
- 如果重来：还是 A，但会在 `security.md` 的审查清单里记一笔"未鉴权"作为 M11 的输入。

---

## D4 · status 的默认值兜底放在哪一层

- 选项 A：在 `parser.parse_line` 的产出里加 `status="new"`。
- 选项 B：在 `db.write_batch` 取值时对新增列回落默认值（`_COLUMN_DEFAULTS`）。

- AI 建议：A（改一处，逻辑直观）。
- 我的判断：B。parser 的职责是"从 eve.json 解出引擎给的字段"，处置状态不是引擎概念；
  放 parser 会让"解析契约"混入业务状态，也会让 parser 单测断言变味。
- 结果：`_row_values()` 对缺键或显式 None 的 status 回落 `'new'`，`updated_at/operator` 保持 NULL。
  实测证据：显式传 NULL 时 SQLite 报 `NOT NULL constraint failed: events.status`，说明兜底是必需的。
- 如果重来：还是 B，并且会在 `db.py` 的 COLUMNS 注释里更早写明"新增 NOT NULL 列必须同步确认写入路径"。

---

## D5 · 规则启停的"真相源"放文件还是放 JSON

- 选项 A：enabled 状态存 `rule_state.json`，文件只做渲染。
- 选项 B：enabled 由规则文件内容（`#TD_DISABLED` 前缀）推导，JSON 只存 operator/updated_at 审计。

- AI 建议：A，理由是"读 JSON 比解析规则快"。
- 我的判断：B。两处状态一定会漂移：有人手工改规则文件、或 JSON 写失败但文件写成功，
  就会出现"接口说开着、引擎实际关着"。文件是引擎唯一读取的东西，就该是唯一真相。
- 结果：JSON 里 `enabled` 只作为"上次操作快照"，`/api/rules` 的 `enabled` 全部从文件重新解析。
- 如果重来：还是 B。代价是每次列规则都要解析文件，但规则规模是几十条，可忽略。

---

## D6 · 接口测试用 TestClient 还是真起 uvicorn

- 选项 A：`fastapi.testclient.TestClient`（需 httpx）。
- 选项 B：pytest 内起 uvicorn 线程 + 标准库 urllib。

- AI 建议：A（最省事）。
- 我的判断：被迫选 B——本机离线，`pip install httpx` 报 proxy 连接失败，装不上；
  且 A 走 ASGI 直调，绕开真实 HTTP 层（状态码/JSON 编码都不经过 uvicorn）。
- 结果：B 跑通 20 条用例，随机端口 + `/health` 轮询就绪，链路与 `curl`/前端一致。
- 如果重来：仍是 B，并把这个"环境不允许引入新依赖时怎么测"的经验保留下来。

---

## D7 · LIKE 模糊查询要不要转义元字符

- 选项 A：直接 `LIKE '%'||?||'%'`，简单。
- 选项 B：转义 `% _ \` 并显式 `ESCAPE '\'`。

- AI 建议：A，认为"签名里不会有 `_`"。
- 我的判断：B。本项目签名是 `LOCAL SYN port scan detected` 这类，M6 很可能出现 `LOCAL_SSH_...`，
  `_` 不转义会变成通配符，搜索结果不可解释。
- 结果：`_escape_like()` + `ESCAPE '\'`，单测覆盖 `signature=HTTP suspicious` 正常命中。
- 如果重来：还是 B，属于"现在多写 3 行、以后少一次灵异 bug"。

---

# M5（Web 界面）追加

## D8 · 前端技术栈：零构建原生 ES Module

- 选项 A：Vite + Vue 3（有构建步骤、包管理、热更新）。
- 选项 B：原生 HTML + ES Module，零构建零 npm。
- 选项 C：Vue CDN（单文件引外链）。

- AI 建议：A，理由是可维护性与生态。
- 我的判断：选 B。评分环境可能离线，C 直接排除；A 要 npm install，构建产物还得额外托管，
  "一键起"的链路更长。B 的代价是手写路由与渲染，但换来"改完刷新就生效、无依赖无构建"。
- 结果：10 个源文件约 1600 行，4 个页面全部可用；`node --check` + `node --test` 替代 `npm run build`。
- 如果重来：还是 B，但会更早把"零构建"写进 README 的功能清单，避免验收时被当成漏做。

## D9 · 前端托管：FastAPI 同源 vs 新增 nginx

- 选项 A：新增 nginx 容器（端口 3000，`/api` 反代到 backend）。
- 选项 B：FastAPI `StaticFiles` 托管，单端口 8000。

- AI 建议：A（前后端分离更"标准"）。
- 我的判断：选 B。本机没有 nginx 镜像，拉取依赖外网；同源还能省掉 CORS 与一个端口。
  代价是改后端镜像会连前端一起重启，且静态目录缺失时后端要能优雅 404。
- 结果：`GET /` + `/static` + `/vendor` 三个入口，`check_dir=False` 保证目录缺失不炸导入；
  新增 3 条 pytest 用例覆盖"页面返回 HTML / 静态 200 / 缺失 404"。
- 如果重来：还是 B，但会在 `docker-compose.yml` 注释里就写清"前后端同容器"的取舍（已补）。

## D10 · 图表：vendored ECharts vs CDN vs 手写 SVG

- 选项 A：手写 SVG（零依赖）。
- 选项 B：ECharts 本地 vendored。
- 选项 C：ECharts CDN。

- AI 建议：A（最省事、离线安全）。
- 我的判断：用户明确要 ECharts，选 B。C 在离线环境会白屏，直接排除。
  vendored 的代价是仓库多 1MB 文件，但换来版本锁定与断网可用。
- 结果：`frontend/vendor/echarts.min.js`（5.5.1，sha256 记录在 vendor/README.md），
  `/vendor` 单独挂载；放在 `src/` 之外，避免第三方库内部的字符串转标记 API 污染 grep 验收。
- 如果重来：还是 B，并会从第一天就把 vendor 与 src 分成两个静态挂载点。

## D11 · 路由：hash vs History API

- 选项 A：`location.hash`（`#/alerts?page=2`）。
- 选项 B：History API + 服务端 SPA fallback。

- AI 建议：A，理由是服务端无需 fallback 规则。
- 我的判断：A。后端只托管静态文件，B 要在 FastAPI 里再加一条 catch-all 路由，
  并且 `/api` 与页面路由的优先级容易踩坑；hash 还能让"从详情返回列表保留筛选"天然成立。
- 结果：`lib/router.js` 解析 hash 查询串；列表过滤直接 `history.replaceState` 同步 URL（不触发重绘、不丢焦点）。
- 如果重来：还是 A。

## D12 · 错误态与空态的口径

- 选项 A：每个视图自己写提示。
- 选项 B：`lib/ui.js` 统一 `errorCard / emptyState / skeletonRows`。

- AI 建议：A（少一层抽象）。
- 我的判断：B。空白页面会让人分不清"没有告警"还是"后端挂了"，
  必须用文案区分；统一组件也保证 400/404/503 的展示方式一致。
- 结果：列表页对 `page` 越界给"本页没有数据 + 回到第 1 页"，接口 503 给"数据库暂不可用"，
  请求失败给重试按钮；总览无数据给空态而不是空白画布。
- 如果重来：还是 B。

## D13 · 列表签名列是否带 payload 摘录

- 选项 A：列表只放签名，payload 只在详情看（表格更紧凑）。
- 选项 B：签名下加一行 payload 摘录（单行省略，完整内容在详情）。

- AI 建议：A，理由是表格列已经够多、payload 属于详情信息。
- 我的判断：B。研判时"命中签名 + 命中内容"要一起看，否则每条都要点进详情；
  而且验收要求"列表页塞 `<img src=x onerror=alert(1)>` 只显示文本"，
  列表不显示这段内容，这条断言就无法成立（见 bugs B14）。
- 结果：`payload_excerpt`（后端截 120 字符）经 `text()` 写入 `.sig .payload`，CSS 单行省略 + title。
- 如果重来：还是 B，但会提前把"行内线索"写进需求，避免验收脚本与界面互相打架。
