/**
 * 纯格式化函数（不碰 document、不发请求），因此可以直接被 `node --test` 单测。
 *
 * 为什么单独抽出来：字段展示规则（severity 高/中/低、状态中文、时间口径、数字千分位）
 * 散落在各视图里时，改一处忘一处就会让"同一个字段在两个页面显示不一样"。
 * 这里同时约束了空值口径：统一显示 "—"，不用空白让人猜"是没数据还是加载失败"。
 */

/** severity：eve.json 里 1=高、2=中、3=低；未知值不假装，明确显示未知 */
export const SEVERITY_META = {
  1: { label: "高", level: "high" },
  2: { label: "中", level: "medium" },
  3: { label: "低", level: "low" },
};

export const STATUS_META = {
  new: { label: "未处理", level: "new" },
  confirmed: { label: "已确认", level: "neutral" },
  false_positive: { label: "误报", level: "neutral" },
  ignored: { label: "已忽略", level: "neutral" },
};

export const STATUS_OPTIONS = [
  { value: "", label: "全部状态" },
  { value: "new", label: "未处理" },
  { value: "confirmed", label: "已确认" },
  { value: "false_positive", label: "误报" },
  { value: "ignored", label: "已忽略" },
];

export function severityMeta(value) {
  return SEVERITY_META[Number(value)] || { label: "未知", level: "neutral" };
}

export function statusMeta(value) {
  return STATUS_META[value] || { label: value ? String(value) : "未知", level: "neutral" };
}

/** 未处理 = 需要人看。列表用它决定是否高亮，详情用它决定是否提示 */
export function isUnhandled(status) {
  return status === "new";
}

/**
 * 时间展示：Suricata 的写法是 `2026-01-01T10:00:00.144000+0000`。
 * 只截到秒并换成空格，不做时区换算（数据本身是 UTC，页面上统一标注 UTC，
 * 静默转本地时区会让"回放时间"和"报告时间"对不上）。
 */
export function formatTime(value) {
  if (value === null || value === undefined || value === "") return "—";
  const text = String(value);
  const match = text.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/);
  return match ? `${match[1]} ${match[2]}` : text;
}

/** 千分位；非数字返回 "—"（不要显示 NaN） */
export function formatNumber(value) {
  if (value === null || value === undefined || value === "") return "—";
  const num = Number(value);
  if (!Number.isFinite(num)) return "—";
  const [intPart, fracPart] = String(num).split(".");
  const sign = intPart.startsWith("-") ? "-" : "";
  const digits = sign ? intPart.slice(1) : intPart;
  const grouped = digits.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return fracPart ? `${sign}${grouped}.${fracPart}` : `${sign}${grouped}`;
}

/** 统一空值口径：null/空串 → "—"，其余原样字符串化（不转义，转义由 dom.text 负责） */
export function displayValue(value, fallback = "—") {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

/** 截断长文本并加省略号；limit 以内原样返回 */
export function truncate(value, limit = 120) {
  if (value === null || value === undefined || value === "") return "—";
  const text = String(value);
  return text.length <= limit ? text : `${text.slice(0, limit)}…`;
}

/** 原始 JSON 展示：对象美化缩进；已经是字符串（后端解析失败回落）就原样显示 */
export function stringifyJson(value) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

/** 五元组拼法：`10.0.0.66:40072`，缺端口时不显示冒号 */
export function endpoint(ip, port) {
  const host = displayValue(ip, "?");
  if (port === null || port === undefined || port === "") return host;
  return `${host}:${port}`;
}

export const TIME_PRESETS = [
  { value: "all", label: "全部" },
  { value: "1h", label: "1 小时" },
  { value: "24h", label: "24 小时" },
  { value: "7d", label: "7 天" },
];

/**
 * 时间窗 → epoch 秒（后端接受 epoch 或 ISO8601）。
 * 为什么前端要算而不是交给后端默认：回放数据的时间戳可能是历史时间，
 * 后端默认"最近 24h"会直接空白；"全部"用 start=0/end=now+1d 才能看到已入库的数据。
 */
export function timeRange(preset, nowMs = Date.now()) {
  const nowSec = Math.floor(nowMs / 1000);
  switch (preset) {
    case "1h":
      return { start: nowSec - 3600, end: nowSec + 86400 };
    case "24h":
      return { start: nowSec - 86400, end: nowSec + 86400 };
    case "7d":
      return { start: nowSec - 7 * 86400, end: nowSec + 86400 };
    case "all":
    default:
      return { start: 0, end: nowSec + 86400 };
  }
}

/** 把 "datetime-local" 的本地时间转成 epoch 秒；空值返回 null */
export function localInputToEpoch(value) {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

/** epoch 秒 → "YYYY-MM-DD HH:MM"（用于时间窗回显，UTC 口径） */
export function epochToDisplay(seconds) {
  if (seconds === null || seconds === undefined || Number(seconds) <= 0) return "不限";
  const date = new Date(Number(seconds) * 1000);
  const iso = date.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}
