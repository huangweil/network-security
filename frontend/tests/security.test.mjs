/**
 * 静态安全扫描：把验收里的 grep 变成自动化断言。
 *
 * 为什么放在 node --test 里而不是只在文档写"请手动 grep"：
 *  - 手动检查在改代码时一定会忘；
 *  - 这类禁用项（字符串转标记、脚本拼接）一旦回归，表现是"某天突然弹窗"，
 *    属于最难排查的问题，必须由 CI/本地测试拦住。
 *
 * 扫描范围：frontend/src（自研代码）。frontend/vendor 是第三方库，
 * 内部实现不受本约束，隔离原因见 frontend/vendor/README.md。
 *
 * 运行：node --test frontend/tests
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const SRC_DIR = new URL("../src", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

/** 禁用 token：任何一处出现都视为不合格（与验收 grep 的 `v-html|innerHTML` 对齐并加强） */
const FORBIDDEN = [
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "document.write",
  "document.writeln",
  "v-html",
  "eval(",
  "new Function",
];

function walk(dir) {
  const result = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) result.push(...walk(full));
    else result.push(full);
  }
  return result;
}

test("frontend/src 不出现任何字符串转标记 / 动态求值 API", () => {
  const files = walk(SRC_DIR);
  assert.ok(files.length > 0, "扫描目录为空说明测试本身失效了");

  const hits = [];
  for (const file of files) {
    const content = readFileSync(file, "utf8");
    for (const token of FORBIDDEN) {
      if (content.includes(token)) hits.push(`${relative(SRC_DIR, file)}: ${token}`);
    }
  }
  assert.deepEqual(hits, [], `发现禁用 API：\n${hits.join("\n")}`);
});

test("DOM 写入只经 textContent / createTextNode", () => {
  const dom = readFileSync(join(SRC_DIR, "lib", "dom.js"), "utf8");
  assert.ok(dom.includes("textContent"), "dom.js 必须用 textContent 写文本");
  assert.ok(dom.includes("createTextNode"), "dom.js 必须用 createTextNode 建文本节点");
  assert.ok(dom.includes("replaceChildren"), "clear() 必须用 replaceChildren");
});

test("index.html 用本地资源：不引外网 CDN、脚本为 ES module", () => {
  const html = readFileSync(join(SRC_DIR, "index.html"), "utf8");
  assert.ok(html.includes('/static/app.js'), "app.js 必须从本地 /static 加载");
  assert.ok(html.includes('type="module"'), "app.js 必须以 ES module 方式加载");
  assert.ok(html.includes("/vendor/echarts.min.js"), "ECharts 必须是本地 vendored 文件");
  assert.ok(!/https?:\/\/(?!www\.w3\.org)/i.test(html), "index.html 不允许引用外网资源（除 SVG 命名空间）");
  assert.ok(!html.includes("<script>alert"), "不允许内联脚本");
});
