"""eve.json 采集器：按行 tail 增量读取 → 归一化 → 幂等写入 SQLite。

为什么做成独立进程/独立容器：
  1) 采集是长跑循环，和 API 的生命周期不同（API 重启不该中断采集）；
  2) 采集器被 kill -9 时要能从 offset 精确续传，独立进程重启语义最干净；
  3) 后续 M10 的"引擎状态/吞吐"也由这类后台进程产出，形态统一。

三种必须处理的边界（规范见 .codebuddy/rules/collector-and-api.md）：
  ① 最后一行可能是半截 JSON —— 只消费以 \\n 结尾的完整行，尾部字节留在内存缓存；
  ② 文件轮转/重写 —— inode 变化，或 size 小于已读 offset（被截断），都复位到 0 重读；
  ③ kill -9 后重启 —— offset 与事件同一事务落库，重启从最后一个换行边界继续。

运行：python -m app.collector [--once]
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
import time

from app import db, parser

logger = logging.getLogger("td.collector")

DEFAULT_EVE_PATH = "/var/log/suricata/eve.json"
DEFAULT_DB_PATH = "/data/td.db"
DEFAULT_POLL_INTERVAL = 1.0
DEFAULT_BATCH_BYTES = 4 * 1024 * 1024  # 单批最多 4 MiB，约 1.3 万行，内存峰值可控
SHARD = "eve.json"

# 跳过原因限频日志：正常运行时 stats 事件每几秒一条，逐条打会刷屏
_SKIP_LOG_EVERY = 1000


class Collector:
    """单进程单连接的行式 tail 采集器。"""

    def __init__(
        self,
        eve_path: str = DEFAULT_EVE_PATH,
        db_path: str = DEFAULT_DB_PATH,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        batch_bytes: int = DEFAULT_BATCH_BYTES,
        shard: str = SHARD,
    ) -> None:
        self.eve_path = eve_path
        self.db_path = db_path
        self.poll_interval = max(0.0, poll_interval)
        self.batch_bytes = max(1024, batch_bytes)
        self.shard = shard

        self._conn = None
        # 半行缓存：体积只有一行，绝不缓存整个文件（禁止 readlines 的等价写法）
        self._buf = b""
        self._skip_counts: dict[str, int] = {}

    # ---------------------------------------------------------------- 基础设施
    @property
    def conn(self):
        """惰性打开连接：构造 Collector 不会产生副作用，测试里可以先构造再喂数据。"""
        if self._conn is None:
            self._conn = db.connect(self.db_path)
            db.init_schema(self._conn)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ---------------------------------------------------------------- 核心循环
    def collect_once(self) -> int:
        """读一批（最多 batch_bytes）并入库，返回本次新增行数。

        读不到可消费的完整行时返回 0（调用方据此决定是否 sleep）。
        """
        try:
            st = os.stat(self.eve_path)
        except FileNotFoundError:
            # 引擎还没写出第一行：不算错误，等下一轮
            return 0

        inode, offset = db.read_state(self.conn, self.shard)
        if inode != 0 and (st.st_ino != inode or st.st_size < offset):
            # 轮转（新 inode）或被截断重写（size 回退）都要从头读；
            # 旧内容已入库，指纹唯一索引保证不会重复插入。
            logger.info(
                "[reset] 检测到文件变化 inode %s->%s size=%d offset=%d，从头读取",
                inode,
                st.st_ino,
                st.st_size,
                offset,
            )
            offset = 0
            self._buf = b""

        start = offset + len(self._buf)
        if st.st_size <= start:
            return 0

        with open(self.eve_path, "rb") as fh:
            fh.seek(start)
            data = fh.read(self.batch_bytes)

        if not data:
            return 0

        # 关键：只处理到最后一个换行符为止。剩下的尾部（半行）留在缓存里，
        # offset 不前移，保证下次从"半行起点"继续拼，而不是从半行中间切开。
        last_nl = data.rfind(b"\n")
        if last_nl < 0:
            self._buf += data
            return 0

        complete = data[: last_nl + 1]
        stream = self._buf + complete
        self._buf = data[last_nl + 1 :]
        new_offset = offset + len(stream)

        rows, stats, skipped = self._parse_lines(stream)
        inserted = db.write_batch(
            self.conn, self.shard, st.st_ino, new_offset, rows, stats
        )
        logger.info(
            "[batch] lines=%d inserted=%d dup=%d stats=%d skipped=%d offset=%d",
            len(rows) + len(stats) + skipped,
            inserted,
            len(rows) - inserted,
            len(stats),
            skipped,
            new_offset,
        )
        return inserted

    def drain(self) -> int:
        """一直读到文件当前末尾（用于 --once、make collect、测试），返回总新增行数。

        停止条件用 _has_more() 而不是"inserted == 0"：一批里可能全是跳过行
        （例如一批 stats 事件），inserted 为 0 但读取位置确实前进了，不能提前收工。
        """
        total = 0
        while True:
            total += self.collect_once()
            if not self._has_more():
                return total

    def _has_more(self) -> bool:
        """判断是否还有后续批次可读（文件比当前消费位置更长）。"""
        try:
            st = os.stat(self.eve_path)
        except FileNotFoundError:
            return False
        _, offset = db.read_state(self.conn, self.shard)
        return st.st_size > offset + len(self._buf)

    def _parse_lines(self, stream: bytes) -> tuple[list[dict], list[dict], int]:
        """把一段完整行数据切成行并解析；坏行只记账不中断。

        返回 (事件行, stats 快照行, 跳过数)。stats 单独一路：它进 engine_stats 表，
        与 events 表结构无关，但必须与 events 同事务提交（见 db.write_batch）。
        """
        rows: list[dict] = []
        stats: list[dict] = []
        skipped = 0
        for line in stream.split(b"\n"):
            if not line.strip():
                continue
            try:
                row = parser.parse_line(line)
                if row is None:
                    # parse_line 只认五类事件；stats 走自己的解析器，
                    # 其它类型（如 eve 的流内 anomaly）仍按 unsupported 跳过。
                    stat = parser.parse_stats(line)
                    if stat is not None:
                        stats.append(stat)
                        continue
            except (ValueError, UnicodeDecodeError) as exc:
                # 完整但坏掉的行（如引擎写到一半又补了换行）：跳过，但 offset 必须前进，
                # 否则采集器会永远卡在这行上。
                skipped += 1
                self._count_skip(f"invalid_json: {type(exc).__name__}")
                continue
            if row is None:
                skipped += 1
                self._count_skip("unsupported_event_type")
                continue
            rows.append(row)
        return rows, stats, skipped

    def _count_skip(self, reason: str) -> None:
        """跳过原因累计到 1000 条打一次汇总，避免日志被 stats 事件打爆。"""
        n = self._skip_counts.get(reason, 0) + 1
        self._skip_counts[reason] = n
        if n % _SKIP_LOG_EVERY == 0:
            logger.info("[skip] %s 累计 %d 条（属于正常现象，例如 stats 事件）", reason, n)

    # ---------------------------------------------------------------- 常驻模式
    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        """常驻循环。异常不退出进程：记录堆栈后等待重试，避免一次读盘抖动就整条链路断掉。"""
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                inserted = self.collect_once()
            except Exception:
                logger.exception("[loop] 本轮采集异常，5s 后重试")
                stop.wait(5.0)
                continue
            # 有新数据就立刻继续追，追平当前末尾后再按间隔轮询
            if inserted == 0:
                stop.wait(self.poll_interval)
        logger.info("[loop] 收到停止信号，退出")


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        logger.warning("环境变量 %s 不是合法数字，回退默认值 %s", name, default)
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        logger.warning("环境变量 %s 不是合法整数，回退默认值 %s", name, default)
        return default


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="eve.json → SQLite 采集器")
    ap.add_argument(
        "--once",
        action="store_true",
        help="读到文件当前末尾就退出（用于测试与 make collect）",
    )
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    collector = Collector(
        eve_path=os.getenv("EVE_PATH", DEFAULT_EVE_PATH),
        db_path=os.getenv("DB_PATH", DEFAULT_DB_PATH),
        poll_interval=_env_float("POLL_INTERVAL_SEC", DEFAULT_POLL_INTERVAL),
        batch_bytes=_env_int("COLLECTOR_BATCH_BYTES", DEFAULT_BATCH_BYTES),
    )

    stop_event = threading.Event()

    def _handle(signum, _frame):
        logger.info("收到信号 %s，准备退出", signum)
        stop_event.set()

    for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
        if sig is not None:
            try:
                signal.signal(sig, _handle)
            except (ValueError, OSError):
                # 非主线程或无该信号（Windows 部分场景）时忽略，不影响功能
                pass

    try:
        if args.once:
            total = collector.drain()
            logger.info("[once] 追平文件末尾，新增 %d 行", total)
            return 0
        collector.run_forever(stop_event)
        return 0
    except Exception:
        logger.exception("[main] 采集器异常退出")
        return 1
    finally:
        collector.close()


if __name__ == "__main__":
    raise SystemExit(main())
