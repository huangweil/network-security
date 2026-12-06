/**
 * 通用反馈组件：错误卡片、空态、骨架屏、Toast。
 *
 * 为什么单独一层而不是每个视图各写一套：
 *  - 空态/错误态的口径要一致（"没有数据"和"请求失败"必须一眼可区分，
 *    否则页面空白时没人知道是没告警还是后端挂了）；
 *  - Toast 需要挂到 index.html 的固定容器，属于页面级 UI。
 */

import { el, text } from "./dom.js";

/** 轻量提示，自动消失；kind ∈ info | warn | error */
export function toast(message, kind = "info", ttl = 4200) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const node = el("div", { class: "toast", attrs: { role: "status" }, dataset: { kind } }, [
    text(message, ""),
  ]);
  root.appendChild(node);
  window.setTimeout(() => {
    node.remove();
  }, ttl);
}

/** 错误卡片：标题 + 后端 detail（原文展示，便于对着日志排查） + 可选重试按钮 */
export function errorCard(title, detail, onRetry = null) {
  const children = [el("h4", { text: title })];
  children.push(el("p", { text: detail || "未知错误" }));
  if (typeof onRetry === "function") {
    children.push(
      el("button", { class: "btn btn-sm", type: "button", on: { click: onRetry } }, ["重试"]),
    );
  }
  return el("div", { class: "error-card", attrs: { role: "alert" } }, children);
}

/** 空态：默认给"当前条件下没有告警"，允许调用方覆盖文案与附加操作 */
export function emptyState(title, message, action = null) {
  const children = [
    el("div", { class: "glyph", attrs: { "aria-hidden": "true" } }),
    el("h4", { text: title }),
    el("p", { text: message }),
  ];
  if (action) children.push(action);
  return el("div", { class: "empty" }, children);
}

/** 骨架屏：加载中占位，避免表格高度跳变 */
export function skeletonRows(count = 6) {
  const rows = [];
  for (let i = 0; i < count; i += 1) rows.push(el("div", { class: "skeleton-row" }));
  return el("div", { class: "skeleton", attrs: { "aria-hidden": "true" } }, rows);
}

/** 状态条右侧的"最近刷新时间" */
export function setStatusMeta(message) {
  const node = document.getElementById("status-meta");
  if (node) node.textContent = message;
}

export function setStatusTime(date = new Date()) {
  const node = document.getElementById("status-time");
  if (!node) return;
  const iso = date.toISOString();
  node.textContent = `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}
