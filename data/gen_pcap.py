"""生成自验用的 pcap 样本（固定时间戳/端口/序列号，重跑字节一致）。

M7 起产出六个文件（5 类攻击 + 1 类正常基线）：
  - scan_syn.pcap       ：10.0.0.66 对 10.0.0.5 的 1–1500 端口做 SYN 扫描（1500 包）
  - bruteforce_ssh.pcap ：160 次 SSH 连接尝试，严格 25s 间隔（1120 包）
  - sqli_http.pcap      ：150 条 SQLi URI 变体 + 30 条正常搜索（1260 包）
  - dns_abnormal.pcap   ：600 条首标签 48 字符查询 + 100 条正常域名（1400 包）
  - c2_heartbeat.pcap   ：200 跳、30s 间隔、16 字节 payload 到 4444（1200 包）
  - benign_mixed.pcap   ：HTTP 120 + DNS 200 + TLS 60 的正常混合流量（1660 包）

为什么自造样本而不是下载公开 pcap：
  1) 公开 pcap 的包数、时间窗、源 IP 不可控，ground_truth 没法写死，指标不可复算；
  2) 自造样本可以精确控制"哪一包该告警"，漏报/误报才有意义。

设计口径（与 M7 验收一致）：
  - 每个文件 1000–50000 包，生成后立即断言，不达标直接失败（不输出"看起来能跑"的废样本）；
  - 固定随机种子（SEED）选择源 IP/端口；时间戳、seq/ack 全部写死，重跑 SHA256 一致；
  - 源 IP 只用 10.0.0.x 私有段，目的 IP 固定 10.0.0.5，便于写 ground_truth 的五元组与时间窗；
  - 运行前清空 data/*.pcap（含历史调试残留），避免"目录里 6 个和 11 个混在一起"；
    data/samples/*.jsonl 不是 pcap，必须保留（M3 解析器的字段依据）。

用法（Windows 用项目 venv：.venv\\Scripts\\python.exe data\\gen_pcap.py）：
    python data/gen_pcap.py
"""

from __future__ import annotations

import glob
import hashlib
import os
import random

from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, wrpcap

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

# 时间基线与规模口径。时间固定后，ground_truth 的 window.start/end 才能写成常量。
BASE_TS = 1767261600.0  # 2026-01-01T10:00:00Z
MIN_PACKETS = 1000
MAX_PACKETS = 50000

# 固定种子：源 IP 轮转、SSH banner 版本等"随机"选择都由它决定，重跑结果一致。
SEED = 20260101

# 攻击源固定一台主机；正常流量在 10.0.0.10–10.0.0.29 之间轮转，避免单源 SYN 过密触发扫描规则。
ATTACK_SRC = "10.0.0.66"
# SQLi 用 5 台源主机轮转（10.0.0.66–70）：单源 180 条依次建连会在离线回放时
# 偶发触发 1000001（SYN 扫描阈值），详见 gen_sqli 的注释。
SQLI_SRC_COUNT = 5
BENIGN_SRC_PREFIX = 10
BENIGN_SRC_COUNT = 20

# 所有目的地址固定：便于 ground truth 写死 dst_ip = 10.0.0.5。
DST_IP = "10.0.0.5"

# 每个场景独立时间窗，回放单文件时告警时间不会与别的场景混在一起。
SCAN_BASE_TS = BASE_TS                 # 10:00:00
SSH_BASE_TS = BASE_TS + 300.0          # 10:05:00，持续约 66 分钟
SQLI_BASE_TS = BASE_TS + 4500.0        # 11:15:00，持续 3 分钟
DNS_BASE_TS = BASE_TS + 4800.0         # 11:20:00，持续约 6 分钟
C2_BASE_TS = BASE_TS + 5400.0          # 11:30:00，持续约 100 分钟
BENIGN_BASE_TS = BASE_TS + 12600.0     # 13:30:00，持续约 2 分钟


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
                 src: str = ATTACK_SRC, dst: str = DST_IP):
    """三次握手 + 双向数据 + 双向 FIN，返回包列表。

    http/tls 事件是"事务级"的：只有握手完整、请求与响应都见到，Suricata 才会
    在 eve.json 里写 event_type=http / tls，只发 SYN 或只发请求是拿不到事件的。

    src/dst 可覆盖（C2 与正常流量要换源/目的）；默认值保持 M3 的既有行为。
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
    """真实 ServerHello 字节：有它 Suricata 才能把版本判成 TLS 1.2。"""
    return bytes.fromhex(_SERVER_HELLO_HEX)


def _http_pair(status: str, body: bytes) -> bytes:
    """拼一条 HTTP 响应。Content-Length 必须与正文一致，否则 Suricata 认为事务未完成。"""
    head = (
        f"HTTP/1.1 {status}\r\n"
        "Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
    ).encode()
    return head + body


def _benign_src(index: int) -> str:
    """正常流量的源 IP 轮转：10.0.0.10–10.0.0.29，单源连接率远低于扫描阈值。"""
    return f"10.0.0.{BENIGN_SRC_PREFIX + index % BENIGN_SRC_COUNT}"


def _write(path: str, pkts: list) -> int:
    """排序、校验包数、写盘。包数不在 1k–50k 直接抛错，避免产出"看着能用"的废样本。"""
    pkts.sort(key=lambda p: float(p.time))
    count = len(pkts)
    if not MIN_PACKETS <= count <= MAX_PACKETS:
        raise SystemExit(
            f"[gen_pcap] {os.path.basename(path)} 包数 {count} 不在 "
            f"{MIN_PACKETS}–{MAX_PACKETS} 范围内，拒绝写盘"
        )
    wrpcap(path, pkts)
    return count


# --------------------------------------------------------------- 1. SYN 扫描
def gen_scan_syn(path: str) -> int:
    """1500 个 SYN 打 10.0.0.5 的 1–1500 端口，2ms 一个。

    为什么 2ms：10 秒窗口内能累计 1500 个 SYN，1000001（count 50/10s）必然命中；
    慢到 1 秒一个就变成慢扫，属于 1000001 的已知漏报，不应拿来当命中样本。
    为什么源端口写死递增：Scapy 的 RandShort() 每次都不同，会破坏"重跑字节一致"。
    """
    pkts = []
    for idx in range(1500):
        pkt = IP(src=ATTACK_SRC, dst=DST_IP) / TCP(
            sport=40000 + idx, dport=1 + idx, flags="S"
        )
        pkt.time = SCAN_BASE_TS + idx * 0.002
        pkts.append(pkt)
    return _write(path, pkts)


# --------------------------------------------------------------- 2. SSH 爆破
def gen_ssh_bruteforce(path: str) -> int:
    """160 次 SSH 连接尝试，严格 25 秒一次，带 banner 交换。

    为什么是 25s：攻击脚本常见节奏。60 秒窗口只能累计 2–3 次，所以 1000004 用
    300 秒窗口（5 次即触发）；样本必须保持这个间隔，改成高频就测不到窗口语义。
    为什么仍带 banner：形态接近真实爆破；规则只看 SYN，但流量不能是裸 SYN 洪水。
    """
    rng = random.Random(SEED + 1)
    banners = (
        b"SSH-2.0-OpenSSH_8.0\r\n",
        b"SSH-2.0-OpenSSH_7.4\r\n",
        b"SSH-2.0-dropbear_2020.81\r\n",
    )
    pkts = []
    for idx in range(160):
        ts = SSH_BASE_TS + idx * 25.0
        pkts += _tcp_session(
            ts,
            50000 + idx,
            22,
            b"SSH-2.0-libssh_0.9.7\r\n",
            rng.choice(banners),
            cseq=1000 + idx * 50,
        )
    return _write(path, pkts)


# --------------------------------------------------------------- 3. HTTP SQLi
# 150 条恶意 URI 在 6 个变体间循环；30 条正常搜索用于看误报。
_SQLI_PAYLOADS: tuple[str, ...] = (
    "1%27%20OR%20%271%27%3D%271",                                   # 布尔型，%27 引号
    "1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users",      # union select
    "1%27%20UnIoN/**/SeLeCt%20NULL--",                              # 大小写 + 注释绕空格
    "x%27%20OR%20%271%27%3D%271",                                   # 带前缀的布尔型
    "1%20AND%20SLEEP(5)",                                           # 时间盲注
    "1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables",  # 元数据探测
)
_BENIGN_SEARCHES: tuple[str, ...] = (
    "union+station",
    "laptop+stand",
    "stationery+set",
)


def gen_sqli(path: str) -> int:
    """150 条 SQLi 请求 + 30 条正常请求，每条都走完整 HTTP 事务。

    为什么每条恶意请求独立建连：Suricata 的 http 事务按流解析，独立流最稳；
    每条 7 个包，180 条正好 1260 包，达标且不靠重复填充凑数。

    为什么把注入源分散到 5 台主机（10.0.0.66–70）而不是单源：
      实测踩坑——180 条会话全从 10.0.0.66 打到 80 端口时，1000001（SYN 扫描，
      50 次/10 秒）会**偶发**告警（同一份 pcap 跑三次，有时 0 条、有时 1–2 条）。
      即便按包时间算是 10 次/10 秒、远低于阈值，Suricata 的 threshold 计数在
      离线回放时会被处理线程压缩，把跨秒的 SYN 挤进同一个窗口。
      结果是 SQLi 样本带上了与自身场景无关的扫描告警，评测时变成 1000001 的误报，
      且误报条数不可复现。按源分散后，单源最多 36 个 SYN < 50，结构上不可能达标；
      重复回放 3 次均为 0 条 1000001，同时 1000003 稳定命中 180 条。
      分布式注入源本身也符合真实场景（多主机同时打一个站点）。
    """
    pkts = []
    for idx in range(180):
        malicious = idx % 6 != 5
        if malicious:
            payload = _SQLI_PAYLOADS[idx % len(_SQLI_PAYLOADS)]
        else:
            payload = _BENIGN_SEARCHES[(idx // 6) % len(_BENIGN_SEARCHES)]
        req = (
            f"GET /search?q={payload} HTTP/1.1\r\n"
            "Host: shop.example.com\r\n"
            "User-Agent: td-sqli-probe/1.0\r\n"
            "Accept: */*\r\n"
            "\r\n"
        ).encode()
        resp = (
            _http_pair("500 Internal Server Error", b"error")
            if malicious
            else _http_pair("200 OK", b"ok")
        )
        pkts += _tcp_session(
            SQLI_BASE_TS + idx * 1.0,
            52000 + idx,
            80,
            req,
            resp,
            cseq=1000 + idx * 50,
            src=f"10.0.0.{66 + idx % SQLI_SRC_COUNT}",
        )
    return _write(path, pkts)


# --------------------------------------------------------------- 4. DNS 异常
# 首标签 48 字符：超过 1000005 的 40 字符阈值，形似 base32/hex 编码的隧道数据。
_DNS_TUNNEL_LABEL = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4"
_BENIGN_DOMAINS: tuple[str, ...] = (
    "example.com",
    "www.example.com",
    "mail.example.com",
    "api.example.com",
    "cdn.example.com",
    "static.example.com",
)


def gen_dns_abnormal(path: str) -> int:
    """600 条超长域名查询 + 100 条正常查询，每条配一个响应（1400 包）。

    为什么 0.5s 一条：DNS 规则没有阈值，单条超长查询就应告警；
    600 条只是为了让文件规模达到 1k 以上，不依赖"刷量"触发。
    """
    pkts = []
    for idx in range(700):
        long_query = idx < 600
        qname = (
            f"{_DNS_TUNNEL_LABEL}.exfil.example.com"
            if long_query
            else _BENIGN_DOMAINS[idx % len(_BENIGN_DOMAINS)]
        )
        sport = 53000 + idx
        dns_id = 0x4000 + idx
        ts = DNS_BASE_TS + idx * 0.5
        query = (
            IP(src=ATTACK_SRC, dst=DST_IP)
            / UDP(sport=sport, dport=53)
            / DNS(id=dns_id, rd=1, qd=DNSQR(qname=qname))
        )
        query.time = ts
        answer = (
            IP(src=DST_IP, dst=ATTACK_SRC)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=dns_id,
                qr=1,
                aa=1,
                qd=DNSQR(qname=qname),
                an=DNSRR(rrname=qname, ttl=60, rdata="10.0.0.99"),
            )
        )
        answer.time = ts + 0.001
        pkts += [query, answer]
    return _write(path, pkts)


# --------------------------------------------------------------- 5. C2 心跳
# 16 字节心跳：落在 1000006 的 dsize 1–64 区间内。
_C2_BEACON = b"BEACON-000000001"


def gen_c2_heartbeat(path: str) -> int:
    """200 跳、固定 30 秒间隔、16 字节 payload 到 10.0.0.5:4444（1200 包）。

    为什么每跳新建连接：规则用 flow:established + dsize 判定"已建连的小包"；
    新建连接足以产生 established 状态，且比维护长连接更容易精确控制时间戳。
    为什么目的仍是 10.0.0.5：用户要求目的 IP 固定；1000006 的目的端口只认 4444，
    不依赖"外网地址"这一特征。
    """
    pkts = []
    for idx in range(200):
        ts = C2_BASE_TS + idx * 30.0
        pkts += _tcp_session(
            ts,
            54000 + idx,
            4444,
            _C2_BEACON,
            b"",
            cseq=2000 + idx * 50,
        )
    return _write(path, pkts)


# --------------------------------------------------------------- 6. 正常基线
def gen_benign_mixed(path: str) -> int:
    """HTTP 120 会话 + DNS 200 次 + TLS 60 握手（1660 包），不含任何攻击特征。

    误报控制：
      - 源 IP 在 20 个 10.0.0.x 间轮转，任意单源 10 秒内 SYN 远低于 50；
      - 不出现 22 / 4444 端口；
      - URI 是正常搜索词（含 union+station 这种"像注入但不是"的词）；
      - DNS 首标签最长 6 字符，不会命中超长标签规则。
    """
    pkts: list = []
    http_count = 0
    dns_count = 0
    tls_count = 0

    http_paths = ("/index.html", "/about", "/search?q=laptop", "/search?q=union+station")
    for idx in range(120):
        req = (
            f"GET {http_paths[idx % len(http_paths)]} HTTP/1.1\r\n"
            "Host: intranet.example.com\r\n"
            "User-Agent: td-benign/1.0\r\n"
            "Accept: */*\r\n"
            "\r\n"
        ).encode()
        pkts += _tcp_session(
            BENIGN_BASE_TS + idx * 1.0,
            56000 + idx,
            80,
            req,
            _http_pair("200 OK", b"ok"),
            cseq=1000 + idx * 40,
            src=_benign_src(idx),
        )
        http_count += 1

    for idx in range(200):
        qname = _BENIGN_DOMAINS[idx % len(_BENIGN_DOMAINS)]
        sport = 57000 + idx
        dns_id = 0x5000 + idx
        src = _benign_src(idx)
        ts = BENIGN_BASE_TS + idx * 0.6
        query = (
            IP(src=src, dst=DST_IP)
            / UDP(sport=sport, dport=53)
            / DNS(id=dns_id, rd=1, qd=DNSQR(qname=qname))
        )
        query.time = ts
        answer = (
            IP(src=DST_IP, dst=src)
            / UDP(sport=53, dport=sport)
            / DNS(
                id=dns_id,
                qr=1,
                aa=1,
                qd=DNSQR(qname=qname),
                an=DNSRR(rrname=qname, ttl=60, rdata="10.0.0.99"),
            )
        )
        answer.time = ts + 0.001
        pkts += [query, answer]
        dns_count += 1

    for idx in range(60):
        pkts += _tcp_session(
            BENIGN_BASE_TS + idx * 2.0,
            58000 + idx,
            443,
            _tls_client_hello(),
            _tls_server_hello(),
            cseq=1000 + idx * 300,
            sseq=5000 + idx * 300,
            src=_benign_src(idx),
        )
        tls_count += 1

    # 三类协议必须都出现，否则"混合正常流量"名不副实；计数由上面的构造保证，这里只做断言。
    if not (http_count and dns_count and tls_count):
        raise SystemExit("[gen_pcap] benign_mixed 缺少 HTTP/DNS/TLS 之一，拒绝写盘")
    return _write(path, pkts)


# --------------------------------------------------------------- 入口
def _clean_old_pcaps() -> None:
    """删除 data/*.pcap，保证目录只包含本次生成的样本。

    为什么不在写文件时逐个覆盖：M6 留下了 scan_slow / web_dns_tls / _tls_probe 等
    不同批次的文件，混在一起会让"data 下有几个 pcap、哪个对应哪条规则"说不清。
    只删 *.pcap；data/samples/*.jsonl（M3 解析器字段依据）必须保留。
    """
    removed = []
    for old in sorted(glob.glob(os.path.join(OUT_DIR, "*.pcap"))):
        os.remove(old)
        removed.append(os.path.basename(old))
    if removed:
        print(f"[gen_pcap] 清理旧 pcap {len(removed)} 个: {', '.join(removed)}")


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    _clean_old_pcaps()
    jobs = (
        ("scan_syn.pcap", gen_scan_syn),
        ("bruteforce_ssh.pcap", gen_ssh_bruteforce),
        ("sqli_http.pcap", gen_sqli),
        ("dns_abnormal.pcap", gen_dns_abnormal),
        ("c2_heartbeat.pcap", gen_c2_heartbeat),
        ("benign_mixed.pcap", gen_benign_mixed),
    )
    for name, builder in jobs:
        path = os.path.join(OUT_DIR, name)
        count = builder(path)
        print(f"[gen_pcap] {name}: {count} packets sha256={_sha256(path)[:16]}…")


if __name__ == "__main__":
    main()
