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
