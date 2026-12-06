# 自研规则清单

`local.rules` 是本项目唯一参与指标统计的规则集（镜像自带的 ET/open 不加载，
否则误报口径会被第三方规则拖乱）。

## 规则台账

| sid | 检测什么 | 为什么这么写（依据） | 已知绕过 / 漏报 |
|---|---|---|---|
| 1000001 | 同一源 IP 在 10 秒内向 `$HOME_NET` 的 1–1024 端口发出 ≥50 个 SYN，判定为 SYN 端口扫描 | ① 扫描的机器特征就是"一台机器短时间探一堆端口"，所以按源 IP 计数（`track by_src`）而不是按目的端口；② 用 `threshold: type both, count 50, seconds 10` 把 200 个 SYN 压成 1 条告警，否则一次扫描刷 200 条噪声、下游聚合和人工判读都崩；③ 必须显式写 `flow:to_server`，因为目的地址用了 `$HOME_NET` 变量，Suricata 会自动生成反向（toclient）规则，而 SYN-only 反向不成立，会抛 `-T` 警告（实测过，见 agent-log/bugs.md）；④ 只扫 1–1024，well-known 端口是侦察首选 | ① **慢扫漏报**：分散到每端口间隔 >10s，累计 50 次落在窗口外不触发；② **分布式扫描漏报**：N 台主机各扫 10 个端口，单源计数到不了 50；③ **高端口漏报**：1025 以上不覆盖（M6 补）；④ **只发 SYN 不建连也算命中**：正常主机的重连风暴、负载均衡高频健康检查可能误报，靠负样本 pcap 回归；⑤ 阈值固定写死 50/10s，未做成可配项 |

## 校验记录（`suricata -T`）

```text
docker compose run --rm suricata -T -c /etc/suricata/suricata.yaml
Info: detect: 1 rule files processed. 1 rules successfully loaded, 0 rules failed, 0
Notice: suricata: Configuration provided was successfully loaded. Exiting.
退出码 0，0 error 0 warning
```

## 行为验证（离线回放）

```text
make replay FILE=scan_syn.pcap
Notice: pcap: read 1 file, 200 packets, 8000 bytes
Info: counters: Alerts: 1
```

`out/eve.json` 共 202 行：`flow` 200 条、`alert` 1 条、`stats` 1 条。
告警本身：`2026-01-01T10:00:00.098000+0000`（第 50 个包），
`10.0.0.66:40049 -> 10.0.0.5:50 TCP`，`sid=1000001`，`severity=2`。
`jq -r 'select(.event_type=="alert") | .alert.signature_id' out/eve.json` → `1000001`。

阈值边界实测（用同一脚本生成不同包数的扫描，逐个回放）：

| 扫描包数 | 45 | 50 | 60 | 100 | 200 |
|---|---|---|---|---|---|
| 告警条数 | 0 | 1 | 1 | 1 | 1 |

结论：`count 50` 确实是第 50 个 SYN 才触发，且 `type both` 保证一次扫描只报 1 条。

## 编写要求

新增规则必须同时满足：`suricata -T` 0 警告；在本表格补齐三列；跑一次回放确认告警数符合预期。
