"""规则文件解析与启停（F4 规则管理）。

为什么不用 Suricata 的 unix socket 热重载：
  后端容器里没有 suricata 二进制、也没有 docker socket（不挂 socket 是安全底线），
  所以接口无法真正热重载在线引擎。选择"改文件 + 下次回放生效"这条路径后，
  接口必须如实返回 applied_via=next_replay，而不是假装已经生效。

为什么用 `#TD_DISABLED ` 作为禁用标记而不是普通 `#`：
  local.rules 里本来就有大量 `#` 开头的说明注释，普通 `#` 无法区分
  "作者写的文档"和"被我们禁用的规则"。带标记后可以精确还原，且 Suricata
  仍然把该行当注释（`#` 后内容全部忽略）。

真相源只有一个：文件内容。
  启停状态由"规则块首行有没有 TD_DISABLED 前缀"推导，状态 JSON 只记录
  最近一次操作的 operator / updated_at 用于审计，不参与 enabled 判断，
  避免两处状态漂移后谁也说不清规则到底是开还是关。
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone

logger = logging.getLogger("td.rules")

DISABLED_PREFIX = "#TD_DISABLED "

# 规则起始行：动作 + 协议，例如 `alert tcp any any -> ...`
_RULE_START_RE = re.compile(r"^\s*(alert|drop|pass|reject)\s+([A-Za-z0-9]+)\s+")
_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)")
_MSG_RE = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"')
_REV_RE = re.compile(r"\brev\s*:\s*(\d+)")

# 启停是"读-改-写"三步，并发两个请求会把文件写乱，因此串行化
_WRITE_LOCK = threading.Lock()


class RuleNotFound(LookupError):
    """请求的 sid 不在规则文件里。"""


class RuleFileError(RuntimeError):
    """规则文件不可读/不可写，或改写后自检不通过。"""


@dataclass(frozen=True)
class Rule:
    sid: int
    action: str
    proto: str
    msg: str
    rev: int | None
    enabled: bool
    raw_text: str  # 规则原文（多行，含 \ 续行，不含禁用前缀）
    start_line: int  # 0-based 物理行起点（用于定位改写位置）
    end_line: int  # 0-based 物理行终点（含）

    def as_dict(self) -> dict:
        return {
            "sid": self.sid,
            "action": self.action,
            "proto": self.proto,
            "msg": self.msg,
            "rev": self.rev,
            "enabled": self.enabled,
            "raw_text": self.raw_text,
        }


def _read_text(path: str) -> str:
    # newline="" 关闭通用换行转换：不这么做的话 CRLF 在内存里已经被换成 LF，
    # `_newline_of` 永远探测到 "\n"，改写后整份规则文件的换行风格会被悄悄改掉，
    # 在 Windows 工作区表现为"只改了一行，git diff 却显示全文件变更"。
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            return fh.read()
    except FileNotFoundError as exc:
        raise RuleFileError(f"规则文件不存在: {path}") from exc
    except OSError as exc:
        raise RuleFileError(f"规则文件读取失败: {path} ({exc})") from exc


def _newline_of(text: str) -> str:
    """探测换行风格：Windows 下原文是 CRLF 时改写后必须原样写回，否则整文件 diff。"""
    return "\r\n" if "\r\n" in text else "\n"


def _strip_disabled(line: str) -> tuple[str, bool]:
    """返回 (去掉前缀后的行, 是否被禁用)。"""
    if line.startswith(DISABLED_PREFIX):
        return line[len(DISABLED_PREFIX) :], True
    return line, False


def _block_complete(block_text: str) -> bool:
    """规则块是否结束：括号配平且右括号已出现。

    为什么不用"行尾是否是 )"判断：单行规则整行以 `)` 结尾，多行规则的
    续行以 `\\` 结尾，最后一行才是 `)`；括号配平能同时覆盖两种写法。

    为什么不能直接对全文 count("(")==count(")")（踩过的坑）：
    `msg` / `pcre` / `content` 的双引号里允许出现括号，例如 SQLi 规则里的
    `pcre:"/(?:union|select)/i"`。把引号内的括号也计入会让 1000003 的块
    "永远配不平"，解析结果把后面的 1000004–1000006 整段吞进 raw_text，
    规则总数变少、启停时还会误伤后面几条规则。这里做最小词法扫描：
    双引号内（含 `\\"` 转义）的括号不计入配平。
    """
    depth = 0
    in_quote = False
    escaped = False
    seen_close = False
    for char in block_text:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            seen_close = True
    return depth == 0 and seen_close


def _parse_rules_text(text: str) -> list[Rule]:
    """把整份规则文本解析成 Rule 列表；文档注释与空行直接跳过。"""
    lines = text.splitlines()
    rules: list[Rule] = []
    i = 0
    while i < len(lines):
        body, disabled = _strip_disabled(lines[i])
        if not _RULE_START_RE.match(body):
            i += 1
            continue

        start = i
        block: list[str] = [body]
        # 多行规则以 `\` 续行；即使有人在续行上错手加了前缀也能正确拼接
        while not _block_complete(" ".join(block)) and i + 1 < len(lines):
            i += 1
            nxt, _ = _strip_disabled(lines[i])
            block.append(nxt)

        raw_text = "\n".join(line.rstrip() for line in block)
        joined = " ".join(block)
        sid_match = _SID_RE.search(joined)
        if sid_match is None:
            # 没有 sid 的行不是合法规则（可能是被折行的注释），跳过但留痕
            logger.warning("规则块缺少 sid，已跳过：%s", raw_text[:80])
            i += 1
            continue

        msg_match = _MSG_RE.search(joined)
        rev_match = _REV_RE.search(joined)
        action, proto = _RULE_START_RE.match(body).groups()  # type: ignore[union-attr]
        rules.append(
            Rule(
                sid=int(sid_match.group(1)),
                action=action,
                proto=proto,
                msg=msg_match.group(1) if msg_match else "",
                rev=int(rev_match.group(1)) if rev_match else None,
                enabled=not disabled,
                raw_text=raw_text,
                start_line=start,
                end_line=i,
            )
        )
        i += 1
    return rules


def parse_rules(path: str) -> list[Rule]:
    """解析规则文件；文件不存在属于配置错误，抛 RuleFileError 由上层转 500。"""
    return _parse_rules_text(_read_text(path))


def find_rule(path: str, sid: int) -> Rule | None:
    for rule in parse_rules(path):
        if rule.sid == sid:
            return rule
    return None


def _write_atomic(path: str, text: str) -> None:
    """同目录临时文件 + os.replace：进程被 kill 也不会留下半截规则文件。

    为什么不能直接 open(path,'w')：写到一半崩溃会让 Suricata 加载到残缺规则，
    M1 的 0 警告验收会突然变红，且现场很难判断是"规则写错"还是"文件坏了"。
    """
    directory = os.path.dirname(os.path.abspath(path))
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".rules-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            os.replace(tmp_path, path)
        except Exception:
            # 失败清理临时文件，避免 rules/ 里堆垃圾
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise RuleFileError(f"规则文件写入失败: {path} ({exc})") from exc


def _load_state(path: str) -> dict:
    """读审计状态；文件缺失或损坏都当作空状态，不影响启停本身。"""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("规则审计状态文件不可用（%s），按空状态处理: %s", exc, path)
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(path: str, sid: int, enabled: bool, operator: str, updated_at: str) -> None:
    state = _load_state(path)
    state[str(sid)] = {
        "enabled": enabled,
        "operator": operator,
        "updated_at": updated_at,
    }
    try:
        _write_atomic(path, json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    except RuleFileError:
        # 审计信息写不进去不该让用户的启停操作失败：规则文件已经改好了，
        # 这里只降级为 warning（例如状态文件所在目录被只读挂载）。
        logger.warning("规则审计状态写入失败，仅执行了文件变更: %s", path)


def read_audit_state(path: str) -> dict:
    """给 GET /api/rules 用：返回 {sid: {operator, updated_at, enabled}}。"""
    return _load_state(path)


def set_rule_enabled(
    path: str, sid: int, enabled: bool, operator: str, *, state_path: str | None = None
) -> tuple[Rule, str]:
    """启用/禁用一条规则，返回 (更新后的规则, 变更时间 UTC ISO8601)。

    流程：定位规则块 → 只改该块的物理行 → 原子替换 → 重新解析复核。
    复核失败会用原文写回并抛错，保证任何异常都不会把规则文件留在半改状态。
    """
    with _WRITE_LOCK:
        original = _read_text(path)
        newline = _newline_of(original)
        had_trailing_newline = original.endswith(("\n", "\r"))

        rules = _parse_rules_text(original)
        target = next((r for r in rules if r.sid == sid), None)
        if target is None:
            raise RuleNotFound(f"规则 sid={sid} 不存在")

        lines = original.splitlines()
        if enabled:
            for idx in range(target.start_line, target.end_line + 1):
                body, was_disabled = _strip_disabled(lines[idx])
                if was_disabled:
                    lines[idx] = body
        else:
            for idx in range(target.start_line, target.end_line + 1):
                if not lines[idx].startswith(DISABLED_PREFIX):
                    lines[idx] = DISABLED_PREFIX + lines[idx]

        rewritten = newline.join(lines)
        if had_trailing_newline:
            rewritten += newline
        if rewritten == original:
            # 状态没变：仍然记审计（这是一次写请求），但不做无意义的文件重写
            updated_at = datetime.now(timezone.utc).isoformat()
            if state_path:
                _save_state(state_path, sid, enabled, operator, updated_at)
            return target, updated_at

        _write_atomic(path, rewritten)

        # 自检：改写后目标 sid 必须仍然唯一，且状态与请求一致
        verified = [r for r in _parse_rules_text(_read_text(path)) if r.sid == sid]
        if len(verified) != 1 or verified[0].enabled != enabled:
            _write_atomic(path, original)
            raise RuleFileError(f"规则改写自检失败，已回滚到原内容（sid={sid}）")

        updated_at = datetime.now(timezone.utc).isoformat()
        if state_path:
            _save_state(state_path, sid, enabled, operator, updated_at)
        logger.info(
            "规则启停 sid=%s enabled=%s operator=%s（下次回放生效）",
            sid,
            enabled,
            operator,
        )
        return verified[0], updated_at
