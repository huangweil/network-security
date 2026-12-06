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
