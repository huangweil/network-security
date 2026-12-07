/**
 * 后端接口封装。
 *
 * 为什么所有视图都走这一个函数：
 *  1) 错误语义统一：400 带后端 detail、404/503 走固定文案、网络错误单独区分，
 *     视图层不需要各自判断 res.ok；
 *  2) 取消控制统一：列表页连续切换过滤条件时，用 AbortController 丢弃旧请求，
 *     避免"慢的旧请求后到、把新结果覆盖掉"这种经典竞态；
 *  3) 便于审计：fetch 只出现在这里，没有第二处散落。
 */

const BASE = "/api";

export class ApiError extends Error {
  constructor(status, detail, path = "") {
    super(detail || `请求失败（HTTP ${status}）`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail || `请求失败（HTTP ${status}）`;
    this.path = path;
  }
}

/** 构造查询串：跳过 null/undefined/空串，其余 encodeURIComponent */
export function buildQuery(params = {}) {
  const pairs = [];
  for (const [key, value] of Object.entries(params)) {
    if (value === null || value === undefined || value === "") continue;
    pairs.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
  }
  return pairs.length ? `?${pairs.join("&")}` : "";
}

/** 把后端返回的 JSON 错误体尽量读成可展示的 detail（读不出来就退回状态码文案） */
async function readErrorDetail(response) {
  try {
    const body = await response.json();
    if (body && typeof body.detail === "string") return body.detail;
    if (body && body.detail) return JSON.stringify(body.detail);
  } catch {
    // 后端返回非 JSON（例如 502 网关页面）时忽略，用默认文案
  }
  return "";
}

/**
 * 发起请求。
 * @param {string} path 形如 "/alerts" 或 "/alerts/12"
 * @param {{method?: string, params?: object, body?: object, operator?: string, signal?: AbortSignal}} options
 */
export async function request(path, options = {}) {
  const { method = "GET", params = {}, body, operator, signal } = options;
  const url = `${BASE}${path}${buildQuery(params)}`;

  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (operator) headers["X-Operator"] = operator;

  let response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      credentials: "same-origin",
    });
  } catch (error) {
    if (error && error.name === "AbortError") throw error;
    throw new ApiError(0, "无法连接后端：请确认服务已启动（docker compose ps）", url);
  }

  if (!response.ok) {
    const detail = await readErrorDetail(response);
    const fallback =
      response.status === 404
        ? "资源不存在或已删除"
        : response.status === 503
          ? "数据库暂不可用，请稍后重试"
          : "";
    throw new ApiError(response.status, detail || fallback, url);
  }

  if (response.status === 204) return null;
  try {
    return await response.json();
  } catch {
    throw new ApiError(response.status, "后端返回的不是合法 JSON", url);
  }
}

/** 常用快捷方法（保持薄封装，参数含义与后端一致） */
export const api = {
  alerts: (params, signal) => request("/alerts", { params, signal }),
  alert: (id, signal) => request(`/alerts/${encodeURIComponent(id)}`, { signal }),
  // 处置流转：改的是"告警所在的聚合组"，note 走 body，操作人走 X-Operator 头
  updateAlertStatus: (id, status, operator, note, signal) =>
    request(`/alerts/${encodeURIComponent(id)}/status`, {
      method: "POST",
      body: note ? { status, note } : { status },
      operator,
      signal,
    }),
  aggregation: (params, signal) => request("/aggregation", { params, signal }),
  // 引擎可观测（M10/E3）：/api/engine/status 一次返回运行状态+丢包+吞吐+规则加载耗时
  engineStatus: (params, signal) => request("/engine/status", { params, signal }),
  stats: (params, signal) => request("/stats", { params, signal }),
  rules: (signal) => request("/rules", { signal }),
  toggleRule: (sid, enabled, operator, signal) =>
    request(`/rules/${encodeURIComponent(sid)}/toggle`, {
      method: "POST",
      body: enabled === undefined ? {} : { enabled },
      operator,
      signal,
    }),
  health: (signal) => fetch("/health", { signal, credentials: "same-origin" }).then((r) => r.ok),
};
