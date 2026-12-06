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
