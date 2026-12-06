"""生成自验用的 pcap 样本（固定时间戳与端口，重跑结果一致）。

当前产出两个文件：
  - scan_syn.pcap   ：10.0.0.66 对 10.0.0.5 的 1-200 端口做 SYN 扫描（M1 的告警闭环）
  - web_dns_tls.pcap：正常 DNS 查询、HTTP 请求/响应、TLS 握手（M3 解析器需要真实
                      dns/http/tls 事件，字段必须来自真实回放，不能凭印象编）
M7 会在此基础上补暴力破解 / Web 攻击 / DNS 异常等评测场景。

为什么自己造样本而不是下载公开 pcap：
  1) 公开 pcap 的包数、时间窗、源 IP 不可控，ground_truth 没法写死，指标不可复算；
  2) 自造样本可以精确控制"哪一包该告警"，漏报/误报才有意义。

用法：python data/gen_pcap.py
"""

import os

from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, wrpcap

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

# 时间基线与间隔固定：Suricata 用 pcap 里的时间戳，固定后 ground_truth 的
# 时间窗（window.start / window.end）才能写成常量，报告数字可复算。
BASE_TS = 1767261600.0  # 2026-01-01T10:00:00Z
PKT_INTERVAL = 0.002    # 每包间隔 2ms，200 包 ≈ 400ms，明显快于人类操作

SRC_IP = "10.0.0.66"
DST_IP = "10.0.0.5"

# web 样本整体挪到 +10s，与扫描样本的时间窗分开，便于按时间过滤排查
WEB_BASE_TS = BASE_TS + 10.0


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


# --------------------------------------------------------------- 报文构造小工具
def _tcp(ts, src, dst, sport, dport, seq, ack, flags, payload: bytes = b""):
    """构造单个 TCP 包。seq/ack 必须严格对齐，否则 Suricata 组流失败、不会出 http/tls 事件。"""
    pkt = IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, seq=seq, ack=ack, flags=flags
    )
    if payload:
        pkt = pkt / Raw(payload)
    pkt.time = ts
    return pkt


def _tcp_session(ts, sport, dport, to_server: bytes, to_client: bytes,
                 cseq: int = 1000, sseq: int = 5000):
    """三次握手 + 双向数据 + 双向 FIN，返回包列表。

    http/tls 事件是"事务级"的：只有握手完整、请求与响应都见到，Suricata 才会
    在 eve.json 里写 event_type=http / tls，只发 SYN 或只发请求是拿不到事件的。
    """
    pkts = [
        _tcp(ts, SRC_IP, DST_IP, sport, dport, cseq, 0, "S"),
        _tcp(ts + 0.001, DST_IP, SRC_IP, dport, sport, sseq, cseq + 1, "SA"),
        _tcp(ts + 0.002, SRC_IP, DST_IP, sport, dport, cseq + 1, sseq + 1, "A"),
    ]
    t = ts + 0.003
    if to_server:
        pkts.append(_tcp(t, SRC_IP, DST_IP, sport, dport, cseq + 1, sseq + 1, "PA", to_server))
        t += 0.001
    c_next = cseq + 1 + len(to_server)
    s_next = sseq + 1
    if to_client:
        pkts.append(_tcp(t, DST_IP, SRC_IP, dport, sport, sseq + 1, c_next, "PA", to_client))
        t += 0.001
        s_next = sseq + 1 + len(to_client)
    pkts.append(_tcp(t, SRC_IP, DST_IP, sport, dport, c_next, s_next, "FA"))
    pkts.append(_tcp(t + 0.001, DST_IP, SRC_IP, dport, sport, s_next, c_next + 1, "FA"))
    return pkts


# 真实抓取的 TLS 1.2 握手字节（SNI=example.com）。
# 来源：本机用 openssl s_server 起服务端、TCP 中继录制 openssl s_client 的握手字节，
#      再把录到的每个 TLS record 原样内嵌。抓取脚本是一次性工具，未入库。
# 为什么内嵌真实字节而不是手拼：
#   手拼的 ClientHello 结构上看着对（scapy 也能解析），但 Suricata 的 TLS 解析器不认，
#   实测 app_layer.tx.tls=0、eve.json 里 tls 对象为空 {}；换真实字节后立刻产出
#   {"sni": "example.com", "version": "TLS 1.2"}。字段名必须来自真实输出，这是硬要求。
# 为什么内嵌而不是每次现抓：保证 python data/gen_pcap.py 可离线重跑，产出一致字节流。
_CLIENT_HELLO_HEX = (
    "16030100d1010000cd0303f1e6f5f35208a8f00b646589a6abd52926874845fe"
    "c6e439c69a4285d4104d71000038c02cc030009fcca9cca8ccaac02bc02f009e"
    "c024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c"
    "0035002f00ff0100006c00000010000e00000b6578616d706c652e636f6d000b"
    "000403000102000a000c000a001d0017001e0019001800230000001600000017"
    "0000000d0030002e04030503060308070808081a081b081c0809080a080b0804"
    "08050806040105010601030303010302040205020602"
)

_SERVER_HELLO_HEX = (
    "16030300410200003d0303efd71285fbd30674763d9bee10e5c8c1271d1b68c6"
    "5f5929444f574e4752440100c030000015ff01000100000b0004030001020023"
    "000000170000"
)


def _tls_client_hello() -> bytes:
    """真实 ClientHello 字节（含 server_name 扩展）。bytes.fromhex 会忽略换行。"""
    return bytes.fromhex(_CLIENT_HELLO_HEX)


def _tls_server_hello() -> bytes:
    """真实 ServerHello 字节：有它 Suricata 才能把版本判成 TLS 1.2 而不是 UNDETERMINED。"""
    return bytes.fromhex(_SERVER_HELLO_HEX)


def gen_web_dns_tls(path: str) -> int:
    """生成 DNS + HTTP + TLS 的正常流量，返回包数。

    三件事各占一个独立流，端口固定，便于在 eve.json 里按五元组定位：
      dns : 10.0.0.66:53000 -> 10.0.0.5:53  UDP 查询 + 响应
      http: 10.0.0.66:51000 -> 10.0.0.5:80  完整事务（GET + 200 OK）
      tls : 10.0.0.66:51001 -> 10.0.0.5:443 ClientHello(SNI=example.com) + ServerHello
    """
    pkts = []

    # --- DNS：查询 + 伪造响应（响应是为了让事务闭环，Suricata 仍会记录 query 事件）
    dns_q = (
        IP(src=SRC_IP, dst=DST_IP)
        / UDP(sport=53000, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com"))
    )
    dns_q.time = WEB_BASE_TS
    dns_r = (
        IP(src=DST_IP, dst=SRC_IP)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=0x1234, qr=1, aa=1,
            qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", ttl=60, rdata="93.184.216.34"),
        )
    )
    dns_r.time = WEB_BASE_TS + 0.001
    pkts += [dns_q, dns_r]

    # --- HTTP：请求 + 响应（Content-Length 与正文长度必须一致，否则 Suricata 认为事务未完成）
    body = b"hello"
    http_req = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: td-probe/1.0\r\n"
        b"Accept: */*\r\n"
        b"\r\n"
    )
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"\r\n" + body
    )
    pkts += _tcp_session(WEB_BASE_TS + 1.0, 51000, 80, http_req, http_resp)

    # --- TLS：真实 ClientHello + ServerHello（见文件上方内嵌字节的来源说明）
    pkts += _tcp_session(
        WEB_BASE_TS + 2.0, 51001, 443,
        _tls_client_hello(),
        _tls_server_hello(),
    )

    # 按时间排序：pcap 里乱序会让流重组把包判成"迟到的重传"，事件可能丢失
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


def main() -> None:
    scan = os.path.join(OUT_DIR, "scan_syn.pcap")
    web = os.path.join(OUT_DIR, "web_dns_tls.pcap")
    print(f"[gen_pcap] {scan}: {gen_scan_syn(scan)} packets")
    print(f"[gen_pcap] {web}: {gen_web_dns_tls(web)} packets")


if __name__ == "__main__":
    main()
