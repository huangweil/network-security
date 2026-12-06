# 问题台账（AI 产出 / 环境决策中的真实坑）

格式：怎么发现 / 怎么验证 / 怎么修 / 没发现会怎样。

## B1. 镜像 entrypoint 对只读挂载做 chown，容器直接 exit 1

- **怎么发现**：`docker compose run --rm suricata -T -c /etc/suricata/suricata.yaml` 退出码 1，
  日志只有 4 行 `chown: changing ownership of '/etc/suricata/...': Read-only file system`。
- **怎么验证**：`docker run --rm --entrypoint sh jasonish/suricata:7.0 -c "sed -n '1,60p' /docker-entrypoint.sh"`
  看到 `set -e` + `fix_perms()` 里无条件 `chown -R suricata:suricata /etc/suricata`；
  只要挂载是 `:ro`，chown 必然失败，脚本立即退出。
- **怎么修**：compose 里 `entrypoint: ["/usr/bin/suricata"]` 跳过该脚本，并写明原因。
- **没发现会怎样**：`make up` 起来后 suricata 一直 `Restarting`，
  而 `docker compose config -q` 和 `-T` 都是绿的 —— 只看配置校验完全发现不了。

## B2. 非 root 用户拿不到 NET_RAW，在线抓包被拒

- **怎么发现**：把容器改成 `user: "998:998"`（镜像内 suricata 用户）后，
  在线模式日志报 `af-packet: eth0: failed to create AF_PACKET socket: Operation not permitted`，
  容器状态 `Restarting (1)`。
- **怎么验证**：`docker compose ps` + `docker compose logs suricata`；
  对比 `user: "0:0"` 同一命令立即变为 `Up (healthy)`、`Engine started`。
- **怎么修**：`user: "0:0"`，并在 compose 注释里列出允许 root 跑抓包的三条前提
  （不映射端口、rules/data 只读、镜像 tag 锁版本）。
- **没发现会怎样**：离线回放（`-r`）一切正常，一上线抓包就崩，
  且报错是"权限"而非"配置"，容易误判成 cap_add 写错而反复改 `cap_add`。

## B3. `-T` 报 SYN-only 方向警告，规则被静默禁用一半

- **怎么发现**：规则写 `alert tcp any any -> $HOME_NET 1:1024` 后 `-T` 虽然退出码 0，
  但有一行 `Warning: detect: rule 1000001: SYN-only to port(s) 1:1024 w/o direction specified,
  disabling for toclient direction`，不满足"0 警告"。
- **怎么验证**：`docker compose run --rm suricata -T -c /etc/suricata/suricata.yaml | grep -i warn`。
- **怎么修**：规则里显式加 `flow:to_server;`，Suricata 不再生成反向规则，警告消失。
- **没发现会怎样**：退出码是 0，肉眼扫一眼日志容易放过；
  但规则实际只在 toserver 方向生效，反向流量永远检不出来，事后极难定位。

## B4. eve.json 是追加写，多次回放会让告警数虚高

- **怎么发现**：连续跑两次 `make replay` 后 `out/eve.json` 里有 2 条 alert，
  差点据此认为 `threshold ... count 50` 计数不准。
- **怎么验证**：`wc -l out/eve.json` 得到 408 行（两次 200 包 + stats 累积），
  而单次回放的引擎计数稳定输出 `Alerts: 1`。
- **怎么修**：`make replay` 在回放前用一次性容器清空 `eve.json` / `fast.log`
  （`--entrypoint sh suricata -c "rm -f ..."`），命令可跨 Windows/Linux 复用。
- **没发现会怎样**：M9 的 TP/FP 指标会随回放次数线性膨胀，报告数字不可复算。

## B5. 计划里"重复回放行数不变"写错了：Suricata 两次回放产出的字节并不相同

- **怎么发现**：M2 数据层验证按计划连跑两次 `make replay FILE=scan_syn.pcap`，
  期望库里仍是 201 行，实际变成 `total 402 / alert 2 / dup 0`，且采集器日志显示
  第二次 `inserted=201`（不是被指纹吞掉）。
- **怎么验证**：把库里两条 alert 的 `raw_json` 反序列化对比，差异字段是
  `timestamp / flow_id / pcap_cnt / src_port / dest_port / flow`——
  ① `flow_id` 每次 Suricata 进程启动都不同（随机种子），所以同一行事件字节必然不同；
  ② 回放默认 22 个 worker 线程并行检测，`threshold count 50` 命中"第 50 个包"是哪个包
     由线程调度决定（一次 dport=50，另一次 dport=32），告警行也跟着变。
- **怎么修**：判定这不是采集器缺陷——`sha1(原始行)` 的语义本来就只是"同一批字节重读不重复"，
  由 offset 精确续传负责不重读；重复回放属于"又跑了一次检测"，应当产生新记录。
  保留实现，改为在文档/汇报里写清口径：**一次回放 = 一次检测运行**，
  M9 评测必须按运行批次/时间窗取数，不能对整表 `COUNT(*)`。
  未改成语义指纹（event_type+五元组+timestamp）的原因：会把两次运行的不同告警合并，
  丢掉"这次到底是哪一包触发"的可追溯性。
- **没发现会怎样**：会误以为去重失效而去改指纹、改 SQL，越改越乱；
  或者 M9 直接对整表算 TP/FP，把两次运行混在一起，指标无法复算。

## B6. 手写的 TLS ClientHello 结构合法，但 Suricata 根本不建事务

- **怎么发现**：M3 为拿真实 dns/http/tls 字段，先用 scapy 手拼 TLS 1.2 ClientHello
  （record 0x16 + handshake 0x01 + server_name 扩展），回放后 `dns`、`http` 都有，
  唯独 `tls` 事件缺失；`flow` 事件里 `app_proto` 已经是 `tls`。
- **怎么验证**：看 `stats.app_layer`：`flow.tls=1` 但 `tx.tls=0`、`error.tls` 全 0 ——
  说明解析器没建立事务，而不是解析报错。用 scapy 自带 TLS 层反解析我拼的字节是成功的，
  所以"结构看着对"完全不足以判断 Suricata 认不认。
- **怎么修**：不再手拼。用本机 openssl 起 `s_server`、用 TCP 中继把真实
  `s_client` 握手字节录下来，只取 ClientHello(214B) 与 ServerHello(70B) 两条 record，
  以 hex 常量内嵌进 `data/gen_pcap.py`（附来源注释）。这样脚本仍可离线重跑、字节一致，
  而 Suricata 能立刻产出 `{"sni": "example.com", "version": "TLS 1.2"}`。
- **没发现会怎样**：会误判成"TLS 解析器没开"，去反复改 `app-layer` 配置；
  或者更糟——直接照文档猜 `tls.sni` 之类字段名写进解析器，等 M4 前端才发现对不上。

## B7. eve-log 的 `tls` 类型没有 `enabled` 子键，写了只出空对象

- **怎么发现**：B6 换成真实握手字节后，仍有 `app_layer.tx.tls=0`、`tls` 对象为 `{}`；
  但用镜像自带的默认配置 `-c /etc/suricata.dist/suricata.yaml` 回放同一 pcap，
  `tls` 对象就有 `sni/version`。
- **怎么验证**：`suricata --dump-config | grep -Ei 'tls'` 对比两份配置：
  默认配置是 `outputs.*.eve-log.types.*.tls.extended = yes`，
  我们写的是 `- tls: enabled: yes`（`enabled` 不是 tls 类型的合法子键，静默被忽略）；
  同时 `app-layer.protocols.tls` 补上 `detection-ports.dp: 443`。
  改完再 dump：`extended = yes` 生效，事件立刻带上 sni/version。
- **怎么修**：`suricata.yaml` 的 `eve-log.types` 改成
  `- tls: { extended: yes }`，并给 `app-layer.protocols.tls` 加 `detection-ports`。
  `suricata -T` 复测仍是 0 error 0 warning。
- **没发现会怎样**：`tls` 事件会一直存在但全是空对象，前端/M4 无法展示 SNI 与版本；
  更隐蔽的是"事件数量对得上"，指标层面看不出异常，只能靠人翻 raw_json 才发现。
- **补充**：这条与计划里"不改 suricata.yaml"冲突，属于实测后必须改的偏差，
  改动只在 tls 段（app-layer + eve-log 各一处），已在上面的文件里注明原因。

## B8. 给 events 加 NOT NULL 新列后，采集器会一条也写不进去

- **怎么发现**：实现前置变更前先读 `db.py`：`INSERT_EVENT_SQL` 是把整个 `COLUMNS`
  展开成显式列名的（不是 `INSERT INTO events VALUES (...)`），而 `write_batch` 用
  `row.get(col)` 取值。parser 的产出里没有 `status` 键 → 传进去的就是 NULL。
- **怎么验证**：直接构造一次插入，把 `status` 显式写 NULL，
  SQLite 报 `sqlite3.IntegrityError: NOT NULL constraint failed: events.status`。
  再用 `test_db.py::test_write_batch_defaults_status_without_parser_change` 断言：
  真实 parser 产出的行（不含 status）经 `write_batch` 后库里是 `('new', None, None)`。
- **怎么修**：在 `db.py` 里加 `_COLUMN_DEFAULTS = {"status": "new"}` 与 `_row_values()`，
  缺键或显式 None 时回落默认值。**不改 parser**，因为处置状态不是引擎产出的概念，
  塞进解析契约会让后面 M10 的状态流转逻辑和解析逻辑缠在一起。
- **没发现会怎样**：`init_schema`、`suricata -T`、`/health` 全是绿的，但采集器日志刷
  `IntegrityError`，`/api/alerts` 永远返回空——排查方向会被"接口是不是写错了"带偏，
  而问题其实在写库那一层。

## B9. 状态索引写进 SCHEMA 会让老库升级直接失败

- **怎么发现**：第一版把 `CREATE INDEX ... ON events (status, ts_epoch)` 和其它索引一起写在
  `SCHEMA` 里，然后注意到 `init_schema` 的执行顺序是 `executescript(SCHEMA)` → `migrate()`。
  老库此时还没有 `status` 列，建索引必然报 `no such column: status`。
- **怎么验证**：`test_db.py::test_migrate_legacy_db_adds_state_columns` 用 17 列的 M3 结构建库，
  再跑 `init_schema`；索引断言 `idx_events_status_ts` 存在。若索引留在 SCHEMA 里，这条用例会先炸在
  `executescript` 阶段。
- **怎么修**：索引从 `SCHEMA` 移到 `migrate()` 的 ALTER 之后，并在两处都写明原因。
- **没发现会怎样**：空库（新装）一切正常，只有挂载了历史 `db-data` 卷的机器启动即崩，
  报错是"no such column"而不是"迁移失败"，很容易被误判成 SQLite 版本问题。

## B10. 文本模式读规则文件，把 CRLF 悄悄改成 LF

- **怎么发现**：通过接口关闭 sid 1000001 后 `git diff --stat` 显示 9 行变更（符合预期），
  但同时出现 `warning: in the working copy of 'rules/local.rules', LF will be replaced by CRLF`。
  用字节统计一看：工作区文件已经是 `CRLF 0 / LF 34`，而 `git show HEAD:rules/local.rules` 是 `CRLF 34`。
- **怎么验证**：`python -c "d=open('rules/local.rules','rb').read();print(d.count(b'\r\n'), d.count(b'\n'))"`；
  再对比 `git show HEAD:rules/local.rules` 的字节。根因是 `open(..., encoding="utf-8")` 的通用换行转换，
  内存里 CRLF 已变 LF，`_newline_of()` 永远只会探测到 `"\n"`。
- **怎么修**：`_read_text` 改为 `open(path, encoding="utf-8", newline="")`；补
  `test_toggle_preserves_crlf_newlines`：把临时规则文件改成 CRLF，toggle 两次后断言
  字节里 `CRLF` 数 == `LF` 数（无裸 LF）且内容与原始一致。
- **没发现会怎样**：Windows 工作区里每启停一次规则，整份 `local.rules` 在 git 眼里都是"全文件重写"，
  code review 看不出真实改动；更糟的是若有人按 CRLF 写了多行规则再被转成 LF，
  `\` 续行的解析在某些工具链下会出现意外行为。

