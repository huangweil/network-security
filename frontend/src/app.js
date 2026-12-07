/**
 * 应用入口：导航、路由表、探活、全局错误兜底。
 *
 * 本文件不写业务渲染——每个页面在 views/ 下，返回一个 DOM 节点；
 * app.js 只负责"根据 hash 选择页面、挂载、更新状态条"。
 * 这样加页面只改路由表，不会让入口文件越来越长。
 */

import { el, clear, text } from "./lib/dom.js";
import { api } from "./lib/api.js";
import { matchRoute, navigate, onRouteChange, parseHash } from "./lib/router.js";
import { emptyState, errorCard, setStatusMeta, setStatusTime, toast } from "./lib/ui.js";
import { renderAlerts } from "./views/alerts.js";
import { renderDetail } from "./views/detail.js";
import { disposeStatsChart, renderStats } from "./views/stats.js";
import { renderRules } from "./views/rules.js";
import { disposeEngine, renderEngine } from "./views/engine.js";

const ROUTES = [
  { pattern: "/alerts", nav: "/alerts", view: renderAlerts },
  { pattern: "/alerts/:id", nav: "/alerts", view: renderDetail },
  // leave：离开总览页时销毁 ECharts 实例，否则每次进出都会叠加一个 canvas 与监听器
  { pattern: "/stats", nav: "/stats", view: renderStats, leave: disposeStatsChart },
  { pattern: "/rules", nav: "/rules", view: renderRules },
  // 引擎状态面板：leave 停掉 15s 轮询与在途请求，避免离开页面后还在后台打接口
  { pattern: "/engine", nav: "/engine", view: renderEngine, leave: disposeEngine },
];

const NAV_ITEMS = [
  { path: "/alerts", label: "告警列表" },
  { path: "/stats", label: "总览" },
  { path: "/engine", label: "引擎状态" },
  { path: "/rules", label: "规则管理" },
];

const main = document.getElementById("main");

/** 导航条：用 <a href="#..."> 让浏览器原生支持中键/新窗口打开 */
function renderNav(activePath) {
  const nav = document.getElementById("nav");
  if (!nav) return;
  clear(nav);
  for (const item of NAV_ITEMS) {
    nav.appendChild(
      el(
        "a",
        {
          class: "nav-link",
          href: `#${item.path}`,
          dataset: { active: item.path === activePath ? "true" : "false" },
          attrs: { "aria-current": item.path === activePath ? "page" : "false" },
        },
        [item.label],
      ),
    );
  }
}

function setStatusRoute(hashText) {
  const node = document.getElementById("status-route");
  if (node) node.textContent = hashText;
}

/** 探活：只影响顶栏胶囊，不阻塞页面渲染 */
async function refreshHealth() {
  const pill = document.getElementById("health-pill");
  const label = document.getElementById("health-text");
  if (!pill || !label) return;
  try {
    const ok = await api.health();
    pill.dataset.state = ok ? "ok" : "down";
    label.textContent = ok ? "数据正常" : "接口不可用";
  } catch {
    pill.dataset.state = "down";
    label.textContent = "接口不可用";
  }
}

let activeRoute = null;

/** 渲染一个页面；任何异常都收敛成错误卡片，不让整页白屏 */
async function renderRoute() {
  const { path, query } = parseHash();
  const matched = matchRoute(ROUTES, path);
  renderNav(matched ? matched.route.nav : path);
  setStatusRoute(`#${path}`);

  // 上一个页面若持有需要清理的资源（ECharts 实例），先释放再清空 DOM
  if (activeRoute && typeof activeRoute.leave === "function") {
    activeRoute.leave();
  }
  activeRoute = matched ? matched.route : null;

  clear(main);
  if (!matched) {
    main.appendChild(
      emptyState("页面不存在", `没有匹配的路由：${path}`, el("a", { class: "btn btn-primary", href: "#/alerts" }, ["回到告警列表"])),
    );
    return;
  }

  main.appendChild(el("div", { class: "view-loading", text: "正在加载…" }));
  try {
    const view = await matched.route.view({ params: matched.params, query, navigate });
    clear(main);
    main.appendChild(view);
    setStatusMeta("就绪");
  } catch (error) {
    clear(main);
    main.appendChild(
      errorCard("页面加载失败", error && error.message ? error.message : String(error), () => renderRoute()),
    );
    setStatusMeta("加载失败");
  }
  setStatusTime();
}

function installGlobalHandlers() {
  onRouteChange(() => {
    renderRoute();
  });

  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason;
    const message = reason && reason.message ? reason.message : String(reason);
    // 主动取消的请求不是错误（用户连续切换过滤条件时会出现）
    if (reason && reason.name === "AbortError") return;
    toast(`未处理的异常：${message}`, "error");
  });

  // 顶栏探活：首屏一次 + 每 30s 一次（不轮询业务接口，避免无谓负载）
  refreshHealth();
  window.setInterval(refreshHealth, 30000);
}

function bootstrap() {
  installGlobalHandlers();
  if (!window.location.hash) {
    // 首次打开补一个默认 hash，保证刷新后仍停在列表页
    window.history.replaceState(null, "", `${window.location.pathname}#/alerts`);
  }
  renderRoute();
}

bootstrap();
