/**
 * hash 路由。
 *
 * 为什么用 hash 而不是 history API：服务端只托管静态文件，没有 SPA fallback。
 * hash 之后的部分不会发给服务器，刷新 / 直接打开 / 浏览器后退都能正常工作，
 * 前端也不需要额外的路由重写规则。查询串放在 hash 里（#/alerts?page=2&severity=1），
 * 这样"详情返回列表"能原样恢复过滤条件。
 */

const DEFAULT_PATH = "/alerts";
const LIST_QUERY_KEY = "td.alerts.query";

/** 解析 "?a=1&b=2" 为对象；重复键取最后一个（与后端 Query 行为一致） */
export function parseQuery(queryString = "") {
  const query = {};
  const text = queryString.startsWith("?") ? queryString.slice(1) : queryString;
  if (!text) return query;
  for (const pair of text.split("&")) {
    if (!pair) continue;
    const index = pair.indexOf("=");
    const rawKey = index === -1 ? pair : pair.slice(0, index);
    const rawValue = index === -1 ? "" : pair.slice(index + 1);
    try {
      query[decodeURIComponent(rawKey)] = decodeURIComponent(rawValue);
    } catch {
      // 非法百分号编码（用户手改地址栏）时忽略这一项，而不是让整页崩掉
    }
  }
  return query;
}

/** 对象 → "?a=1&b=2"；跳过 null/undefined/空串，其余 encodeURIComponent */
export function encodeQuery(query = {}) {
  const pairs = [];
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined || value === "") continue;
    pairs.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
  }
  return pairs.length ? `?${pairs.join("&")}` : "";
}

/** 统一路径形状：始终以 "/" 开头、去掉尾部 "/"（根路径除外） */
export function normalizePath(path = "") {
  let result = String(path).trim();
  if (!result.startsWith("/")) result = `/${result}`;
  if (result.length > 1 && result.endsWith("/")) result = result.slice(0, -1);
  return result || "/";
}

export function buildHash(path, query = {}) {
  return `#${normalizePath(path)}${encodeQuery(query)}`;
}

/** 解析当前 hash；空 hash 视为默认页 */
export function parseHash(hash = window.location.hash) {
  const raw = String(hash || "").replace(/^#/, "");
  const questionIndex = raw.indexOf("?");
  const pathPart = questionIndex === -1 ? raw : raw.slice(0, questionIndex);
  const queryPart = questionIndex === -1 ? "" : raw.slice(questionIndex + 1);
  const path = normalizePath(pathPart || DEFAULT_PATH);
  return { path, query: parseQuery(queryPart) };
}

/** 当前路由的完整 hash（供状态条展示） */
export function currentHash() {
  return buildHash(parseHash().path, parseHash().query);
}

/**
 * 路由匹配：支持静态段与 ":param" 段。
 * 返回 { route, params } 或 null。
 */
export function matchRoute(routes, path) {
  const segments = normalizePath(path).split("/").filter(Boolean);
  for (const route of routes) {
    const pattern = route.pattern.split("/").filter(Boolean);
    if (pattern.length !== segments.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < pattern.length; i += 1) {
      const part = pattern[i];
      if (part.startsWith(":")) {
        params[part.slice(1)] = segments[i];
      } else if (part !== segments[i]) {
        ok = false;
        break;
      }
    }
    if (ok) return { route, params };
  }
  return null;
}

/** 跳转；replace=true 时替换历史记录（避免"翻页产生无数条历史"） */
export function navigate(path, query = {}, { replace = false } = {}) {
  const hash = buildHash(path, query);
  if (replace) {
    const url = `${window.location.pathname}${window.location.search}${hash}`;
    window.history.replaceState(null, "", url);
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    return;
  }
  if (window.location.hash === hash) {
    // 相同 hash 不会触发 hashchange，但调用方期望"按新参数重绘"
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    return;
  }
  window.location.hash = hash;
}

/** 记住列表页的查询条件，详情页返回时用（sessionStorage 只活在这个标签页里） */
export function rememberListQuery(query) {
  try {
    sessionStorage.setItem(LIST_QUERY_KEY, JSON.stringify(query || {}));
  } catch {
    // 隐私模式下 sessionStorage 可能不可用：不影响主流程，返回时退回默认条件
  }
}

export function recallListQuery() {
  try {
    const raw = sessionStorage.getItem(LIST_QUERY_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

export function onRouteChange(handler) {
  window.addEventListener("hashchange", () => handler(parseHash()));
}
