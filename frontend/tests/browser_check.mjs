/**
 * 真实浏览器验收脚本（无第三方依赖）。
 *
 * 为什么不用 Playwright/Puppeteer：前端约束是零 npm 依赖，而这些库要装浏览器与包；
 * 本机 Edge/Chrome 已存在，用 `--headless=new --dump-dom` 就能拿到"脚本执行完之后"的 DOM，
 * 足够验证三件肉眼难自动化的事：
 *   1) payload 里的 `<img src=x onerror=alert(1)>` 只显示成文本，DOM 里没有 img 元素；
 *   2) 过滤/排序/分页确实改变数据（与 /api/alerts 返回逐条比对，而不是只看渲染没报错）；
 *   3) 详情页真的能看到规则原文与原始 JSON。
 *
 * 前置：`docker compose up -d`（或本机 uvicorn），且库里已有告警。
 * 用法：
 *   node frontend/tests/browser_check.mjs --base=http://127.0.0.1:8000 [--xss-id=1221]
 * 浏览器路径可用 TD_BROWSER 覆盖；找不到浏览器时脚本明确跳过并退出码 2（不假装通过）。
 */

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const args = new Map();
for (const arg of process.argv.slice(2)) {
  const [key, value = "true"] = arg.replace(/^--/, "").split("=");
  args.set(key, value);
}
const BASE = args.get("base") || "http://127.0.0.1:8000";
const XSS_ID = args.get("xss-id") || "";

const CANDIDATES = [
  process.env.TD_BROWSER,
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].filter(Boolean);

/** 既存在又能被当前用户启动的浏览器（Windows 上某些安装方式会 EACCES） */
function pickBrowser() {
  for (const path of CANDIDATES) {
    if (!existsSync(path)) continue;
    const probe = spawnSync(path, ["--version"], { encoding: "utf8", timeout: 15000 });
    if (!probe.error) return path;
  }
  return "";
}

const browser = pickBrowser();
if (!browser) {
  console.log("[skip] 没有可用的 Chrome/Edge，无法做真实 DOM 验收。请手工打开以下地址核对：");
  console.log("  - 列表页 XSS：<base>/#/alerts?signature=XSS-TEST");
  console.log("  - 详情页：<base>/#/alerts/<id>");
  process.exit(2);
}

let passed = 0;
const profile = join(tmpdir(), `td-browser-${Date.now()}`);

/** 打开一个 URL，等 JS 与 fetch 跑完，返回序列化后的 DOM（文本节点里的尖括号会是 &lt;） */
function dumpDom(url, budgetMs = 6000) {
  const result = spawnSync(
    browser,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      `--user-data-dir=${profile}`,
      `--virtual-time-budget=${budgetMs}`,
      "--dump-dom",
      url,
    ],
    { encoding: "utf8", timeout: 60000 },
  );
  if (result.error) throw new Error(`启动浏览器失败：${result.error.message}`);
  const html = result.stdout || "";
  if (!html.includes("<html")) {
    throw new Error(`浏览器没有返回 DOM（url=${url}），stderr=${(result.stderr || "").slice(0, 200)}`);
  }
  return html;
}

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ✓ ${name}`);
  } catch (error) {
    console.log(`  ✗ ${name}`);
    console.log(`    ${error.message}`);
    process.exitCode = 1;
    throw error;
  }
}

/** 统计表格数据行：`<tr class="row-new">` / `<tr class="row-muted">` */
function countRows(html) {
  return (html.match(/<tr class="/g) || []).length;
}

/**
 * 提取每行源地址（`<span class="cell-ip">10.0.0.66:40072</span>`）。
 *
 * 为什么不用目的地址做分页/排序断言：本项目的样本是"多源打同一个靶机"，
 * 目的地址几乎全是 `10.0.0.5:80`，拿它比较会出现两种假结果——
 * 分页时"两页看起来一模一样"（假失败），排序时"顺序永远相等"（假通过）。
 * 源端口每条不同，才有区分度。
 */
function srcEndpoints(html) {
  const result = [];
  const regex = /<span class="cell-ip">([^<]+)<\/span>/g;
  let match;
  while ((match = regex.exec(html)) !== null) result.push(match[1].trim());
  return result;
}

async function apiJson(path) {
  const response = await fetch(`${BASE}${path}`);
  assert.equal(response.status, 200, `${path} 返回 ${response.status}`);
  return response.json();
}

console.log(`== 浏览器验收 @ ${BASE}`);
console.log(`   浏览器：${browser}`);

const firstPage = await apiJson("/api/alerts?page=1&page_size=5");
assert.ok(firstPage.total > 0, "库里没有告警，先 docker compose up 并回放 pcap");
const firstId = firstPage.items[0].id;

// ---------------------------------------------------------------- 列表：分页
console.log("\n[1] 告警列表：分页控件的真实效果");
const domPage1Size1 = dumpDom(`${BASE}/#/alerts?page_size=100`);
check("每页 100 条时行数与接口返回一致", () => {
  assert.equal(countRows(domPage1Size1), firstPage.total >= 100 ? 100 : firstPage.total);
});

// 页面每页条数受控件白名单限制（5/10/20/50/100），验收也必须用合法值，否则测的是"控件纠正非法输入"
const PAGE_SIZE = 5;
const page1 = await apiJson(`/api/alerts?page=1&page_size=${PAGE_SIZE}`);
const page2 = await apiJson(`/api/alerts?page=2&page_size=${PAGE_SIZE}`);
const domPage1 = dumpDom(`${BASE}/#/alerts?page=1&page_size=${PAGE_SIZE}`);
const domPage2 = dumpDom(`${BASE}/#/alerts?page=2&page_size=${PAGE_SIZE}`);
check("第 2 页行数与接口一致，且内容与第 1 页不同", () => {
  assert.equal(countRows(domPage1), page1.items.length);
  assert.equal(countRows(domPage2), page2.items.length);
  assert.ok(page2.items.length > 0, "库里的告警不足一页，无法验证跨页；请先回放更多流量");
  // 比"集合"而不是"顺序"：真 bug 是两页出现同一批记录，顺序不同也算问题
  assert.notEqual(
    srcEndpoints(domPage2).sort().join("|"),
    srcEndpoints(domPage1).sort().join("|"),
    "第 1 页与第 2 页不应出现同一批记录",
  );
});

const domOverflow = dumpDom(`${BASE}/#/alerts?page=99999&page_size=20`);
check("page=99999 显示空态而不是白屏或 500", () => {
  assert.equal(countRows(domOverflow), 0);
  assert.ok(
    domOverflow.includes("本页没有数据") || domOverflow.includes("当前条件下没有告警"),
    "应展示可读的空态提示",
  );
});

// ---------------------------------------------------------------- 列表：过滤 + 排序
console.log("\n[2] 告警列表：过滤与排序真实改变数据");
const sev2 = await apiJson("/api/alerts?severity=2&page_size=100");
const domSev2 = dumpDom(`${BASE}/#/alerts?severity=2&page_size=100`);
check("severity=2 过滤后行数与接口一致，且只出现中级标签", () => {
  assert.equal(countRows(domSev2), sev2.items.length);
  assert.ok(!domSev2.includes("badge-high"), "severity=2 的结果里不应出现高级别标签");
});

const sortedAsc = await apiJson("/api/alerts?sort=dest_port&order=asc&page_size=20");
const domSorted = dumpDom(`${BASE}/#/alerts?sort=dest_port&order=asc&page_size=20`);
check("sort=dest_port 升序后页面顺序与接口一致", () => {
  // 用源端点做序列指纹：目的端点在这批样本里几乎全相同，用它比对等于没比对
  const expected = sortedAsc.items
    .filter((item) => item.src_ip)
    .map((item) => `${item.src_ip}:${item.src_port}`);
  const actual = srcEndpoints(domSorted);
  assert.deepEqual(actual.slice(0, expected.length), expected.slice(0, actual.length));
});

const statusNew = await apiJson("/api/alerts?status=new&page_size=100");
const domStatusNew = dumpDom(`${BASE}/#/alerts?status=new&page_size=100`);
check("status=new 过滤生效，未处理行带高亮样式", () => {
  assert.equal(countRows(domStatusNew), statusNew.items.length);
  if (statusNew.items.length > 0) assert.ok(domStatusNew.includes("row-new"), "未处理行应带 row-new 高亮");
});

// ---------------------------------------------------------------- 详情
console.log("\n[3] 告警详情：规则原文与原始 JSON");
const detail = await apiJson(`/api/alerts/${firstId}`);
const domDetail = dumpDom(`${BASE}/#/alerts/${firstId}`);
check(`详情页 #${firstId} 展示签名、规则原文与原始 JSON`, () => {
  assert.ok(domDetail.includes("命中规则原文"), "缺少规则原文区块");
  // 文本节点里只转义 & < >，引号原样保留，所以这里按 JSON 原样断言
  assert.ok(domDetail.includes('"event_type": "alert"'), "缺少原始 eve JSON");
  const signatureText = detail.signature.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  assert.ok(domDetail.includes(signatureText), "缺少签名全文");
  if (detail.rule) assert.ok(domDetail.includes(String(detail.rule.sid)), "缺少规则 sid");
});

// ---------------------------------------------------------------- 规则页 / 总览
console.log("\n[4] 规则管理与总览");
const rules = await apiJson("/api/rules");
const domRules = dumpDom(`${BASE}/#/rules`);
check("规则页展示规则文件路径与 sid", () => {
  assert.ok(domRules.includes("规则管理"));
  assert.ok(domRules.includes("next_replay"), "必须明确告知下次回放生效");
  if (rules.items.length > 0) assert.ok(domRules.includes(String(rules.items[0].sid)));
});

const stats = await apiJson("/api/stats?start=0&end=9999999999&bucket=hour&top_n=5");
const domStats = dumpDom(`${BASE}/#/stats`);
check("总览页渲染趋势图（有数据时 canvas 存在）", () => {
  assert.ok(domStats.includes("态势总览"));
  const hasData = (stats.trend || []).some((item) => Number(item.count) > 0);
  if (hasData) assert.ok(domStats.includes("<canvas"), "有数据时应渲染 ECharts canvas");
  else assert.ok(domStats.includes("该时间窗没有告警"), "无数据时应展示空态");
});

// ---------------------------------------------------------------- 规则启停回显
// 只验证"接口改了文件之后，页面读到的是新状态"；按钮点击路径与这里调的是同一个接口。
// 全程 try/finally 恢复到初始状态，避免把仓库里的 local.rules 留在禁用态。
if (rules.items.length === 1) {
  console.log("\n[5] 规则启停后页面回显（临时切换，结束自动恢复）");
  const rule = rules.items[0];
  const domRuleBefore = dumpDom(`${BASE}/#/rules`);
  try {
    const response = await fetch(`${BASE}/api/rules/${rule.sid}/toggle`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Operator": "browser-check" },
      body: JSON.stringify({ enabled: !rule.enabled }),
    });
    assert.equal(response.status, 200, "toggle 接口应返回 200");
    const domRuleAfter = dumpDom(`${BASE}/#/rules`);
    check("启停后规则页状态点翻转", () => {
      assert.ok(domRuleBefore.includes("state-dot on"), "初始应为启用");
      assert.ok(domRuleAfter.includes("state-dot off"), "切换后应为禁用");
    });
  } finally {
    await fetch(`${BASE}/api/rules/${rule.sid}/toggle`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Operator": "browser-check" },
      body: JSON.stringify({ enabled: rule.enabled }),
    });
  }
}

// ---------------------------------------------------------------- XSS
if (XSS_ID) {
  console.log(`\n[6] XSS 实测（告警 #${XSS_ID}）`);
  const xssPayload = "&lt;img src=x onerror=alert(1)&gt;";
  const domXssList = dumpDom(`${BASE}/#/alerts?signature=XSS-TEST`);
  check("列表页把 payload 显示为字面文本，不生成 img 元素", () => {
    assert.ok(domXssList.includes(xssPayload), "payload 应出现在页面文本中");
    assert.ok(!/<img\s/i.test(domXssList), "DOM 里不允许出现 img 元素");
  });

  const domXssDetail = dumpDom(`${BASE}/#/alerts/${XSS_ID}`);
  check("详情页同样只显示文本", () => {
    assert.ok(domXssDetail.includes(xssPayload), "详情页应显示 payload 字面文本");
    assert.ok(!/<img\s/i.test(domXssDetail), "详情页 DOM 里不允许出现 img 元素");
  });
} else {
  console.log("\n[6] XSS 实测：未传 --xss-id，跳过（插入测试行后请带上 id 重跑）");
}

console.log(`\n== 浏览器验收通过：${passed} 项 ==`);
