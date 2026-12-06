# 样本目录

本目录存放自造流量样本，**pcap 不入库**（见 `.gitignore` 的 `data/*.pcap`），
只提交生成脚本和说明，保证"克隆下来能自己重新生成"。

## 约定

- 生成脚本：`gen_pcap.py`（M7 落地），固定随机种子，同一提交重跑结果一致
- 每类样本一个文件，命名 `场景.pcap`，例如 `scan_syn.pcap` / `bruteforce_ssh.pcap`
- 单文件建议 1k–50k 包；超过 50MB 一律不入库
- 需要 ≥4 类攻击 + ≥1 类正常流量（负样本基线）
- 每个 pcap 必须配一份 `validation/ground_truth/<同名>.json` 写明期望

## 当前状态（M3）

| 文件 | 内容 | 产生方式 |
|---|---|---|
| `scan_syn.pcap` | 10.0.0.66 扫描 10.0.0.5 的 1–200 端口（200 包） | `python data/gen_pcap.py` |
| `web_dns_tls.pcap` | 正常 DNS 查询/响应 + HTTP 请求/响应 + TLS 1.2 握手（16 包） | 同上 |
| `samples/web_dns_tls.eve.jsonl` | 上面 pcap 回放后**真实**产出的 dns/http/tls 行（4 行） | `make replay FILE=web_dns_tls.pcap` 后摘录 |

`samples/` 是字段名依据：解析器映射与测试样例行都以这些真实行为准，
避免凭印象编字段（例如 `http` 对象真的没有 `http_method` 键）。

TLS 段用的是真实抓取的 ClientHello/ServerHello 字节（内嵌在 `gen_pcap.py`，
来源见文件注释）——手拼的 hello 结构合法但 Suricata 不建事务，
详见 `agent-log/bugs.md` B6/B7。
