"""生成自验用的 pcap 样本（固定随机种子，重跑结果一致）。

M1 阶段只生成 scan_syn.pcap：10.0.0.66 对 10.0.0.5 的 1-200 端口做 SYN 扫描。
M7 会在此基础上补暴力破解 / Web 攻击 / DNS 异常 / 正常流量等场景。

为什么自己造样本而不是下载公开 pcap：
  1) 公开 pcap 的包数、时间窗、源 IP 不可控，ground_truth 没法写死，指标不可复算；
  2) 自造样本可以精确控制"哪一包该告警"，漏报/误报才有意义。

用法：python data/gen_pcap.py
"""

import os

from scapy.all import IP, TCP, wrpcap

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

# 时间基线与间隔固定：Suricata 用 pcap 里的时间戳，固定后 ground_truth 的
# 时间窗（window.start / window.end）才能写成常量，报告数字可复算。
BASE_TS = 1767261600.0  # 2026-01-01T10:00:00Z
PKT_INTERVAL = 0.002    # 每包间隔 2ms，200 包 ≈ 400ms，明显快于人类操作

SRC_IP = "10.0.0.66"
DST_IP = "10.0.0.5"


def gen_scan_syn(path: str, port_start: int = 1, port_end: int = 200) -> int:
    """生成 SYN 扫描 pcap，返回包数。

    源端口从 40000 递增：Scapy 的 RandShort() 会让每次生成结果不同，
    这里换成确定值，保证同一提交在任何人机器上产出一致字节流。
    """
    pkts = []
    for idx, dport in enumerate(range(port_start, port_end + 1)):
        pkt = IP(src=SRC_IP, dst=DST_IP) / TCP(
            sport=40000 + idx, dport=dport, flags="S"
        )
        pkt.time = BASE_TS + idx * PKT_INTERVAL
        pkts.append(pkt)
    wrpcap(path, pkts)
    return len(pkts)


def main() -> None:
    out = os.path.join(OUT_DIR, "scan_syn.pcap")
    count = gen_scan_syn(out)
    print(f"[gen_pcap] {out}: {count} packets")


if __name__ == "__main__":
    main()
