# 样本目录

本目录存放自造流量样本，**pcap 不入库**（见 `.gitignore` 的 `data/*.pcap`），
只提交生成脚本和说明，保证"克隆下来能自己重新生成"。

## 约定

- 生成脚本：`gen_pcap.py`（M7 落地），固定随机种子，同一提交重跑结果一致
- 每类样本一个文件，命名 `场景.pcap`，例如 `scan_syn.pcap` / `bruteforce_ssh.pcap`
- 单文件建议 1k–50k 包；超过 50MB 一律不入库
- 需要 ≥4 类攻击 + ≥1 类正常流量（负样本基线）
- 每个 pcap 必须配一份 `validation/ground_truth/<同名>.json` 写明期望

## 当前状态

M0 骨架阶段：目录为空，`make replay FILE=xxx.pcap` 需要等 M7 造出样本后才能跑通。
