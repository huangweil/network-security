"""生成自验用的 pcap 样本（固定时间戳与端口，重跑结果一致）。

当前产出七个文件（M6 起）：
  - scan_syn.pcap   ：10.0.0.66 对 10.0.0.5 的 1-200 端口做 SYN 扫描（M1 的告警闭环）
  - web_dns_tls.pcap：正常 DNS 查询、HTTP 请求/响应、TLS 握手（M3 解析器需要真实
                      dns/http/tls 事件，字段必须来自真实回放，不能凭印象编）
  - sqli_http.pcap     ：6 种 SQLi 变体 + 1 条正常搜索（M6 的 SQLi 规则命中与误报对照）
  - bruteforce_ssh.pcap：10 次 SSH 连接尝试，严格 25s 间隔（M6 阈值边界的关键样本）
  - dns_tunnel.pcap    ：5 次首标签 48 字符的 DNS 查询（M6 超长域名规则）
  - c2_heartbeat.pcap  ：12 次 30s 间隔、16 字节心跳到 4444（M6 C2 规则）
  - scan_slow.pcap     ：外部主机 20s 间隔扫 20 个高端口（M6 慢扫规则）

样本规模刻意控制在"最小可验证"（20–90 包/文件），不硬凑 M7 的 1k–50k 量级；
该差距在 data/README.md 与 docs/自验报告.md 里如实标注，不假装达标。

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
                 cseq: int = 1000, sseq: int = 5000,
                 src: str = SRC_IP, dst: str = DST_IP):
    """三次握手 + 双向数据 + 双向 FIN，返回包列表。

    http/tls 事件是"事务级"的：只有握手完整、请求与响应都见到，Suricata 才会
    在 eve.json 里写 event_type=http / tls，只发 SYN 或只发请求是拿不到事件的。

    src/dst 可覆盖（C2 样本要发往 EXTERNAL_NET 的 203.0.113.10）；
    默认值保持 M3 的既有行为，生成的字节流与改动前一致。
    """
    pkts = [
        _tcp(ts, src, dst, sport, dport, cseq, 0, "S"),
        _tcp(ts + 0.001, dst, src, dport, sport, sseq, cseq + 1, "SA"),
        _tcp(ts + 0.002, src, dst, sport, dport, cseq + 1, sseq + 1, "A"),
    ]
    t = ts + 0.003
    if to_server:
        pkts.append(_tcp(t, src, dst, sport, dport, cseq + 1, sseq + 1, "PA", to_server))
        t += 0.001
    c_next = cseq + 1 + len(to_server)
    s_next = sseq + 1
    if to_client:
        pkts.append(_tcp(t, dst, src, dport, sport, sseq + 1, c_next, "PA", to_client))
        t += 0.001
        s_next = sseq + 1 + len(to_client)
    pkts.append(_tcp(t, src, dst, sport, dport, c_next, s_next, "FA"))
    pkts.append(_tcp(t + 0.001, dst, src, dport, sport, s_next, c_next + 1, "FA"))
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


# ============================ M6：规则命中验证用样本 ============================
# 每个场景占独立时间窗，回放单文件时报警时间窗不会和别的场景混在一起；
# 时间全部写死，README 里的"告警时间戳"才能按 BASE_TS 复算。
SQLI_BASE_TS = BASE_TS + 1200.0        # 10:20:00
SSH_BASE_TS = BASE_TS + 1800.0         # 10:30:00
DNS_TUNNEL_BASE_TS = BASE_TS + 2400.0  # 10:40:00
C2_BASE_TS = BASE_TS + 3000.0          # 10:50:00
SLOW_SCAN_BASE_TS = BASE_TS + 3600.0   # 11:00:00

# C2 服务端用 TEST-NET-3 段：它在 HOME_NET 之外，规则才能表达"内网主机外联"
C2_SERVER_IP = "203.0.113.10"
# 慢扫样本的源放外部：慢扫规则只盯"外部→内网高端口"，避免和正常内网高连接率流量混在一起
SLOW_SCAN_SRC_IP = "203.0.113.66"

# 6 个 SQLi 变体 + 1 个正常搜索。payload 全部百分号编码，
# 这样同一份 pcap 既覆盖"编码变体"，也不会因为空格截断 HTTP 请求行。
SQLI_PAYLOADS: tuple[tuple[str, bool], ...] = (
    ("1%27%20OR%20%271%27%3D%271", True),                                  # 布尔型，%27 引号
    ("1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users", True),     # union select
    ("1%27%20UnIoN/**/SeLeCt%20NULL--", True),                             # 大小写混写 + 注释绕空格
    ("x%27%20OR%20%271%27%3D%271", True),                                  # 带前缀的布尔型
    ("1%20AND%20SLEEP(5)", True),                                          # 时间盲注
    ("1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables", True),  # 元数据探测
    ("union+station", False),                                              # 正常搜索词，用来看误报
)


def gen_sqli(path: str) -> int:
    """生成 7 次 HTTP GET（6 恶意 + 1 正常），返回包数。

    每个请求一个独立 TCP 流并带完整响应：Suricata 的 http 事务只有见到请求+响应才闭环，
    只发请求不会产出 http 事件，http.uri 规则也就没有匹配对象。
    """
    pkts = []
    for idx, (payload, malicious) in enumerate(SQLI_PAYLOADS):
        ts = SQLI_BASE_TS + idx * 1.0
        req = (
            f"GET /product?id={payload} HTTP/1.1\r\n"
            "Host: shop.example.com\r\n"
            "User-Agent: td-sqli-probe/1.0\r\n"
            "Accept: */*\r\n"
            "\r\n"
        ).encode()
        status = "500 Internal Server Error" if malicious else "200 OK"
        body = b"error" if malicious else b"ok"
        resp = (
            f"HTTP/1.1 {status}\r\n"
            "Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n"
            "\r\n"
        ).encode() + body
        pkts += _tcp_session(ts, 52000 + idx, 80, req, resp)
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


def gen_ssh_bruteforce(path: str) -> int:
    """生成 10 次 SSH 连接尝试，间隔严格 25s，返回包数。

    为什么间隔是 25s：用户指定的坑点——60s 窗口内只能累计 2–3 次，
    照抄公开规则的 count 5/seconds 60 会必然漏报；本样本用来验证 300s 窗口。
    规则只看 SYN，但样本仍带 banner 交换，形态接近真实爆破（不是裸 SYN 洪水）。
    """
    pkts = []
    for idx in range(10):
        ts = SSH_BASE_TS + idx * 25.0
        cseq = 1000 + idx * 100
        pkts += _tcp_session(
            ts, 55000 + idx, 22,
            b"SSH-2.0-libssh_0.9.7\r\n",
            b"SSH-2.0-OpenSSH_8.0\r\n",
            cseq=cseq,
        )
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


# 首标签 48 字符：超过规则的 40 字符阈值，且形似 DNS 隧道里的 base32/hex 编码
_DNS_TUNNEL_LABEL = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4"


def gen_dns_tunnel(path: str) -> int:
    """生成 5 次超长域名查询 + 响应，返回包数。

    正常域名（web_dns_tls.pcap 的 example.com）首标签只有 7 字符，
    用来证明规则不是"DNS 就报"。
    """
    pkts = []
    qname = f"{_DNS_TUNNEL_LABEL}.exfil.example.com"
    for idx in range(5):
        ts = DNS_TUNNEL_BASE_TS + idx * 1.0
        sport = 53010 + idx
        dns_id = 0x4000 + idx
        query = (
            IP(src=SRC_IP, dst=DST_IP)
            / UDP(sport=sport, dport=53)
            / DNS(id=dns_id, rd=1, qd=DNSQR(qname=qname))
        )
        query.time = ts
        answer = (
            IP(src=DST_IP, dst=SRC_IP)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=dns_id, qr=1, aa=1,
                qd=DNSQR(qname=qname),
                an=DNSRR(rrname=qname, ttl=60, rdata="10.0.0.99"),
            )
        )
        answer.time = ts + 0.001
        pkts += [query, answer]
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


# 16 字节心跳载荷：C2 规则的 dsize 上限是 64，这个长度必须落在区间内
_C2_BEACON = b"BEACON-000000001"


def gen_c2_heartbeat(path: str) -> int:
    """生成 12 次固定 30s 间隔、16 字节 payload 的外联心跳，返回包数。

    为什么每跳都新建连接：规则用 flow:established + dsize 判定"已建连的小包"，
    新建连接足以产生 established 状态；比维护一条长连接更容易精确控制时间戳。
    """
    pkts = []
    for idx in range(12):
        ts = C2_BASE_TS + idx * 30.0
        pkts += _tcp_session(
            ts, 54000 + idx, 4444,
            _C2_BEACON,
            b"",
            cseq=2000 + idx * 100,
            src=SRC_IP,
            dst=C2_SERVER_IP,
        )
    pkts.sort(key=lambda p: p.time)
    wrpcap(path, pkts)
    return len(pkts)


def gen_slow_scan(path: str) -> int:
    """生成外部主机 20s 间隔扫 20 个高端口的慢扫样本，返回包数。

    20s 间隔意味着 10s 窗口里的快扫规则（1000001）永远数不到 50，
    只有 300s 窗口的慢扫规则能命中；源 IP 是外部地址，避免和正常内网高连接率流量混淆。
    """
    pkts = []
    for idx in range(20):
        pkt = IP(src=SLOW_SCAN_SRC_IP, dst=DST_IP) / TCP(
            sport=45000 + idx, dport=2000 + idx, flags="S"
        )
        pkt.time = SLOW_SCAN_BASE_TS + idx * 20.0
        pkts.append(pkt)
    wrpcap(path, pkts)
    return len(pkts)


def main() -> None:
    jobs = (
        ("scan_syn.pcap", gen_scan_syn),
        ("web_dns_tls.pcap", gen_web_dns_tls),
        ("sqli_http.pcap", gen_sqli),
        ("bruteforce_ssh.pcap", gen_ssh_bruteforce),
        ("dns_tunnel.pcap", gen_dns_tunnel),
        ("c2_heartbeat.pcap", gen_c2_heartbeat),
        ("scan_slow.pcap", gen_slow_scan),
    )
    for name, builder in jobs:
        path = os.path.join(OUT_DIR, name)
        print(f"[gen_pcap] {path}: {builder(path)} packets")


if __name__ == "__main__":
    main()
