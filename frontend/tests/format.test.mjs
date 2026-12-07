/**
 * 纯函数单测（Node 24 内置 test runner，零依赖）。
 *
 * 为什么前端也要有单测：
 *  - 页面验收是"肉眼看"，而格式化口径（severity 高/中/低、时间截断、空值占位）
 *    一旦改了没同步，页面上会出现"同一个字段两个样子"，肉眼很难系统性地发现；
 *  - 路由的 query 编解码是"从详情返回列表还能恢复筛选"的基础，必须可回归。
 *
 * 运行：node --test frontend/tests
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  SEVERITY_META,
  bucketToMs,
  displayValue,
  endpoint,
  epochToDisplay,
  formatNumber,
  formatTime,
  isUnhandled,
  severityMeta,
  sameUtcDay,
  statusMeta,
  stringifyJson,
  timeRange,
  trendAxisLabel,
  trendAxisRange,
  trendPoints,
  trendTickInterval,
  truncate,
} from "../src/lib/format.js";
import {
  buildHash,
  encodeQuery,
  matchRoute,
  normalizePath,
  parseQuery,
} from "../src/lib/router.js";

test("severity：1/2/3 映射到高/中/低，未知值不冒充", () => {
  assert.deepEqual(SEVERITY_META[1], { label: "高", level: "high" });
  assert.equal(severityMeta(2).label, "中");
  assert.equal(severityMeta(3).level, "low");
  assert.deepEqual(severityMeta(99), { label: "未知", level: "neutral" });
  assert.equal(severityMeta(null).label, "未知");
});

test("处置状态：new 视为未处理，其余视为已处置", () => {
  assert.equal(statusMeta("new").label, "未处理");
  assert.equal(statusMeta("confirmed").label, "已确认");
  assert.equal(statusMeta("false_positive").label, "误报");
  assert.equal(isUnhandled("new"), true);
  assert.equal(isUnhandled("confirmed"), false);
  assert.equal(isUnhandled(null), false);
});

test("时间：截到秒且保留 UTC 口径，空值给占位符", () => {
  assert.equal(formatTime("2026-01-01T10:00:00.144000+0000"), "2026-01-01 10:00:00");
  assert.equal(formatTime("2026-01-01 10:00:00"), "2026-01-01 10:00:00");
  assert.equal(formatTime(null), "—");
  assert.equal(formatTime(""), "—");
  assert.equal(formatTime("不是时间"), "不是时间");
});

test("数字：千分位 + 非法值不显示 NaN", () => {
  assert.equal(formatNumber(1234567), "1,234,567");
  assert.equal(formatNumber(0), "0");
  assert.equal(formatNumber(-1234), "-1,234");
  assert.equal(formatNumber(null), "—");
  assert.equal(formatNumber("abc"), "—");
});

test("空值与截断统一口径", () => {
  assert.equal(displayValue(null), "—");
  assert.equal(displayValue(""), "—");
  assert.equal(displayValue(0), "0");
  assert.equal(truncate("abcdef", 3), "abc…");
  assert.equal(truncate("ab", 3), "ab");
  assert.equal(truncate(null), "—");
});

test("原始 JSON：对象美化，字符串原样（后端解析失败时回落为字符串）", () => {
  const pretty = stringifyJson({ a: 1 });
  assert.equal(pretty, '{\n  "a": 1\n}');
  assert.equal(stringifyJson('{"a":1'), '{"a":1');
  assert.equal(stringifyJson(null), "—");
});

test("五元组拼接：缺端口时不显示冒号", () => {
  assert.equal(endpoint("10.0.0.66", 40072), "10.0.0.66:40072");
  assert.equal(endpoint("10.0.0.66", null), "10.0.0.66");
  assert.equal(endpoint(null, null), "?");
});

test("时间窗：全部从 0 开始，快捷窗往前推且结束包含当前时刻", () => {
  const now = 1_800_000_000_000; // 固定时间，保证断言稳定
  const all = timeRange("all", now);
  assert.equal(all.start, 0);
  assert.ok(all.end > Math.floor(now / 1000));

  const hour = timeRange("1h", now);
  assert.equal(hour.start, Math.floor(now / 1000) - 3600);
  assert.equal(timeRange("7d", now).start, Math.floor(now / 1000) - 7 * 86400);
  // 未知 preset 回落"全部"，不能返回 undefined 让请求参数变 NaN
  assert.equal(timeRange("bogus", now).start, 0);
});

test("epoch 展示：0 表示不限，正常值输出 UTC", () => {
  assert.equal(epochToDisplay(0), "不限");
  assert.equal(epochToDisplay(null), "不限");
  assert.equal(epochToDisplay(1767261600), "2026-01-01 10:00 UTC");
});

test("query 编解码往返：中文与特殊字符不丢", () => {
  const query = { status: "new", signature: "LOCAL SYN scan", page: 2, empty: "" };
  const encoded = encodeQuery(query);
  assert.ok(encoded.startsWith("?"));
  assert.ok(!encoded.includes("empty="));
  const parsed = parseQuery(encoded);
  assert.deepEqual(parsed, { status: "new", signature: "LOCAL SYN scan", page: "2" });
});

test("query 解析容错：非法百分号编码不抛异常（该项直接忽略）", () => {
  assert.deepEqual(parseQuery("?a=%E4%B8&b=1"), { b: "1" });
  assert.deepEqual(parseQuery(""), {});
});

test("路径规范化与 hash 构造", () => {
  assert.equal(normalizePath("alerts"), "/alerts");
  assert.equal(normalizePath("/alerts/"), "/alerts");
  assert.equal(normalizePath(""), "/");
  assert.equal(buildHash("/alerts", { page: 2 }), "#/alerts?page=2");
  assert.equal(buildHash("/alerts", {}), "#/alerts");
});

test("路由匹配：静态段与 :param 段", () => {
  const routes = [{ pattern: "/alerts" }, { pattern: "/alerts/:id" }, { pattern: "/stats" }];
  assert.deepEqual(matchRoute(routes, "/alerts").route, routes[0]);
  const detail = matchRoute(routes, "/alerts/12");
  assert.equal(detail.route, routes[1]);
  assert.deepEqual(detail.params, { id: "12" });
  assert.equal(matchRoute(routes, "/stats").route, routes[2]);
  assert.equal(matchRoute(routes, "/nope"), null);
  assert.equal(matchRoute(routes, "/alerts/12/extra"), null);
});

test("趋势桶解析：day 按 UTC 零点、hour 带 Z，非法值返回 null", () => {
  // day 桶没有时间部分，必须按 UTC 零点解析（不能落到本地时区，否则差 8 小时）
  assert.equal(bucketToMs("2026-01-01"), Date.UTC(2026, 0, 1, 0, 0, 0));
  assert.equal(bucketToMs("2026-01-01T10:00:00Z"), Date.UTC(2026, 0, 1, 10, 0, 0));
  assert.equal(bucketToMs("not-a-date"), null);
  assert.equal(bucketToMs(""), null);
  assert.equal(bucketToMs(null), null);
});

test("趋势点：转成 [毫秒, 条数]，跳过解析失败的桶", () => {
  const points = trendPoints([
    { bucket: "2026-01-01", count: 150 },
    { bucket: "坏数据", count: 9 },
    { bucket: "2026-01-03", count: 0 },
  ]);
  assert.deepEqual(points, [
    [Date.UTC(2026, 0, 1), 150],
    [Date.UTC(2026, 0, 3), 0],
  ]);
  assert.deepEqual(trendPoints([]), []);
});

test("时间轴范围：单点时左右各一桶，多点时首桶到末桶+一桶", () => {
  const day = 86400000;
  const one = trendAxisRange([[Date.UTC(2026, 0, 1), 150]], "day");
  assert.equal(one.min, Date.UTC(2026, 0, 1) - day);
  assert.equal(one.max, Date.UTC(2026, 0, 1) + day);

  const many = trendAxisRange(
    [
      [Date.UTC(2026, 0, 1), 1],
      [Date.UTC(2026, 0, 5), 2],
    ],
    "day",
  );
  assert.equal(many.min, Date.UTC(2026, 0, 1));
  assert.equal(many.max, Date.UTC(2026, 0, 5) + day);

  // 空数据不编造范围
  assert.deepEqual(trendAxisRange([], "hour"), { min: null, max: null, stepMs: 3600000 });
});

test("刻度最小间隔：按天一个桶宽，按小时半个桶宽", () => {
  assert.equal(trendTickInterval("day"), 86400000);
  assert.equal(trendTickInterval("hour"), 1800000);
});

test("同日判断：按 UTC 日比较，跨日与空值都返回 false", () => {
  assert.equal(sameUtcDay(Date.UTC(2026, 0, 1, 0, 0), Date.UTC(2026, 0, 1, 23, 59)), true);
  assert.equal(sameUtcDay(Date.UTC(2026, 0, 1, 23, 59), Date.UTC(2026, 0, 2, 0, 1)), false);
  assert.equal(sameUtcDay(null, Date.UTC(2026, 0, 1)), false);
  assert.equal(sameUtcDay(Date.UTC(2026, 0, 1), undefined), false);
});

test("时间轴刻度文案：口径固定 UTC，不受运行机器时区影响", () => {
  const ms = Date.UTC(2026, 0, 1, 10, 30, 0);
  assert.equal(trendAxisLabel(ms, "day"), "01-01");
  assert.equal(trendAxisLabel(ms, "hour"), "01-01 10:30");
  assert.equal(trendAxisLabel(null, "day"), "");
});
