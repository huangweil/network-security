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
