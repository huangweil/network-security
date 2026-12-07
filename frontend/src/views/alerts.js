/**
 * 告警列表页（#/alerts）。
 *
 * 交互策略：
 *  - 过滤条件与分页状态全部放在 hash 查询串里（history.replaceState 同步，不触发整页重绘），
 *    因此刷新/分享链接/从详情返回都能恢复现场；输入框也不会因为重绘而丢焦点。
 *  - 每次查询用 AbortController 取消上一笔，避免慢请求覆盖新结果。
 *  - 表格所有单元格都用 textContent 写入（见 lib/dom.js），payload/签名里就算有
 *    `<img src=x onerror=...>` 也只会显示成字符。
 */

import { el, clear, text, debounce } from "../lib/dom.js";
import { api, ApiError } from "../lib/api.js";
import { buildHash, rememberListQuery } from "../lib/router.js";
import {
  TIME_PRESETS,
  STATUS_OPTIONS,
  displayValue,
  endpoint,
  formatNumber,
  formatTime,
  isUnhandled,
  severityMeta,
  statusMeta,
} from "../lib/format.js";
import { emptyState, errorCard, setStatusMeta, skeletonRows, toast } from "../lib/ui.js";

// 5 条/页：评测环境告警量不大，小页也能演示跨页；上限 100 对应后端 page_size≤200 的约束
const PAGE_SIZES = [5, 10, 20, 50, 100];
const SORT_OPTIONS = [
  { value: "ts_epoch", label: "时间" },
  { value: "severity", label: "严重级别" },
  { value: "dest_port", label: "目的端口" },
  { value: "id", label: "记录 ID" },
];

const DEFAULT_STATE = {
  range: "all",
  start: "",
  end: "",
  src_ip: "",
  signature: "",
  signature_id: "",
  severity: "",
  status: "",
  // 默认按聚合组展示（同 sid + 同五元组、间隔 ≤ 窗口）；关掉后逐条看原始告警
  group: true,
  sort: "ts_epoch",
  order: "desc",
  page: 1,
  page_size: 20,
};

function stateFromQuery(query) {
  return {
    ...DEFAULT_STATE,
    range: query.range || DEFAULT_STATE.range,
    start: query.start || "",
    end: query.end || "",
    src_ip: query.src_ip || "",
    signature: query.signature || "",
    signature_id: query.signature_id || "",
    severity: query.severity || "",
    status: query.status || "",
    group: query.group === "0" ? false : true,
    sort: query.sort || DEFAULT_STATE.sort,
    order: query.order || DEFAULT_STATE.order,
    page: Number(query.page) > 0 ? Math.floor(Number(query.page)) : 1,
    page_size: PAGE_SIZES.includes(Number(query.page_size)) ? Number(query.page_size) : DEFAULT_STATE.page_size,
  };
}

/** 状态 → 实际请求参数（空值不传，让后端走默认） */
function buildParams(state) {
  const params = {
    sort: state.sort,
    order: state.order,
    page: state.page,
    page_size: state.page_size,
  };
  const range = TIME_PRESETS.find((item) => item.value === state.range)?.value || "all";
  if (range !== "all") {
    // 快捷时间窗以"当前时间"为基准；回放历史数据请选"全部"或自定义区间
    const nowSec = Math.floor(Date.now() / 1000);
    const spans = { "1h": 3600, "24h": 86400, "7d": 7 * 86400 };
    params.start = nowSec - spans[range];
    params.end = nowSec + 86400;
  }
  if (state.start) params.start = Number(state.start);
  if (state.end) params.end = Number(state.end);
  if (state.src_ip.trim()) params.src_ip = state.src_ip.trim();
  if (state.signature.trim()) params.signature = state.signature.trim();
  if (state.signature_id.trim()) params.signature_id = Number(state.signature_id.trim());
  if (state.severity) params.severity = Number(state.severity);
  if (state.status) params.status = state.status;
  // 只有"关掉聚合"才传参数：默认值不进地址栏，链接更短且与后端默认一致
  if (!state.group) params.group = "false";
  for (const key of Object.keys(params)) {
    if (params[key] === "" || Number.isNaN(params[key])) delete params[key];
  }
  return params;
}

function field(labelText, control) {
  return el("div", { class: "field" }, [el("label", { text: labelText }), control]);
}

function select(options, value, onChange) {
  const node = el(
    "select",
    { on: { change: (event) => onChange(event.target.value) } },
    options.map((option) =>
      el("option", { value: option.value, selected: String(value) === String(option.value) }, [option.label]),
    ),
  );
  node.value = String(value ?? "");
  return node;
}

export function renderAlerts({ query }) {
  const state = stateFromQuery(query);
  const page = el("div", { class: "alerts-page" });

  const head = el("div", { class: "page-head" }, [
    el("div", {}, [
      el("h2", { text: "告警列表" }),
      el("p", { text: "按时间倒序展示 Suricata alert 事件，点击任意一行进入研判详情" }),
    ]),
    el("div", { class: "hint", text: "时间口径：UTC" }),
  ]);

  // ---------------------------------------------------------------- 过滤卡
  const rangeButtons = el(
    "div",
    { class: "segmented", attrs: { role: "group", "aria-label": "时间范围" } },
    TIME_PRESETS.map((preset) =>
      el(
        "button",
        {
          type: "button",
          dataset: { active: state.range === preset.value ? "true" : "false" },
          on: {
            click: (event) => {
              state.range = preset.value;
              state.start = "";
              state.end = "";
              startInput.value = "";
              endInput.value = "";
              syncRangeButtons();
              apply(true);
            },
          },
        },
        [preset.label],
      ),
    ),
  );

  function syncRangeButtons() {
    for (const button of rangeButtons.querySelectorAll("button")) {
      button.dataset.active = button.textContent === TIME_PRESETS.find((p) => p.value === state.range)?.label ? "true" : "false";
    }
  }

  const startInput = el("input", {
    type: "datetime-local",
    attrs: { "aria-label": "自定义起始时间" },
    on: {
      change: (event) => {
        state.start = event.target.value ? String(Math.floor(new Date(event.target.value).getTime() / 1000)) : "";
        apply(true);
      },
    },
  });
  const endInput = el("input", {
    type: "datetime-local",
    attrs: { "aria-label": "自定义结束时间" },
    on: {
      change: (event) => {
        state.end = event.target.value ? String(Math.floor(new Date(event.target.value).getTime() / 1000)) : "";
        apply(true);
      },
    },
  });

  const srcInput = el("input", {
    type: "text",
    placeholder: "如 10.0.0.66",
    class: "mono",
    value: state.src_ip,
    on: { input: (event) => onChangeText("src_ip", event.target.value) },
  });
  const signatureInput = el("input", {
    type: "text",
    placeholder: "签名名称包含…",
    value: state.signature,
    on: { input: (event) => onChangeText("signature", event.target.value) },
  });
  const sidInput = el("input", {
    type: "text",
    inputMode: "numeric",
    placeholder: "如 1000001",
    class: "mono",
    value: state.signature_id,
    on: { input: (event) => onChangeText("signature_id", event.target.value) },
  });

  const severitySelect = select(
    [
      { value: "", label: "全部级别" },
      { value: "1", label: "高（1）" },
      { value: "2", label: "中（2）" },
      { value: "3", label: "低（3）" },
    ],
    state.severity,
    (value) => {
      state.severity = value;
      apply(true);
    },
  );

  const statusSelect = select(
    STATUS_OPTIONS,
    state.status,
    (value) => {
      state.status = value;
      apply(true);
    },
  );

  const filtersCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("h3", { text: "筛选条件" }),
      el("span", { class: "hint", text: "条件写入地址栏，可收藏/分享" }),
    ]),
    el("div", { class: "card-body" }, [
      el("div", { class: "filters" }, [
        field("时间范围", rangeButtons),
        field("源 IP", srcInput),
        field("签名（模糊）", signatureInput),
        field("签名 ID", sidInput),
        field("严重级别", severitySelect),
        field("处置状态", statusSelect),
        field("自定义起始（本地时间）", startInput),
        field("自定义结束（本地时间）", endInput),
        el("div", { class: "filter-actions" }, [
          el("button", { class: "btn btn-ghost", type: "button", on: { click: resetAll } }, ["重置"]),
          el("button", { class: "btn btn-primary", type: "button", on: { click: () => apply(true) } }, ["应用筛选"]),
        ]),
      ]),
    ]),
  ]);

  const debouncedApply = debounce(() => apply(true), 350);

  function onChangeText(key, value) {
    state[key] = value;
    debouncedApply();
  }

  function resetAll() {
    Object.assign(state, DEFAULT_STATE);
    // 清空受控输入框（重置按钮是唯一会整体重建控件的路径）
    srcInput.value = "";
    signatureInput.value = "";
    sidInput.value = "";
    severitySelect.value = "";
    statusSelect.value = "";
    groupToggle.checked = DEFAULT_STATE.group;
    startInput.value = "";
    endInput.value = "";
    state.range = "all";
    syncRangeButtons();
    apply(true);
  }

  // ---------------------------------------------------------------- 工具条
  const countLabel = el("span", { class: "count", text: "加载中…" });
  const sortSelect = select(SORT_OPTIONS, state.sort, (value) => {
    state.sort = value;
    apply(true);
  });
  const orderSelect = select(
    [
      { value: "desc", label: "降序" },
      { value: "asc", label: "升序" },
    ],
    state.order,
    (value) => {
      state.order = value;
      apply(true);
    },
  );
  const pageSizeSelect = select(
    PAGE_SIZES.map((size) => ({ value: String(size), label: `${size} 条/页` })),
    String(state.page_size),
    (value) => {
      state.page_size = Number(value);
      state.page = 1;
      apply();
    },
  );

  // 聚合开关：默认开。关掉是为了让运维核对"这一组到底是哪几条原始告警"
  // 以及验证去重率（原始条数 vs 聚合条数），不用另开接口调试工具。
  const groupToggle = el("input", {
    type: "checkbox",
    checked: state.group,
    attrs: { "aria-label": "按聚合组展示" },
    on: {
      change: (event) => {
        state.group = event.target.checked;
        apply(true);
      },
    },
  });

  const toolbar = el("div", { class: "toolbar" }, [
    countLabel,
    el("span", { class: "spacer" }),
    el("label", { class: "toggle" }, ["按聚合组", groupToggle]),
    el("label", {}, ["排序", sortSelect]),
    el("label", {}, ["方向", orderSelect]),
    el("label", {}, ["每页", pageSizeSelect]),
  ]);

  const tableSlot = el("div");
  const pagerSlot = el("div");
  const noticeSlot = el("div");

  page.append(head, filtersCard, el("section", { class: "card" }, [toolbar, noticeSlot, tableSlot, pagerSlot]));

  // ---------------------------------------------------------------- 数据加载
  let controller = null;

  async function load() {
    if (controller) controller.abort();
    controller = new AbortController();
    const signal = controller.signal;

    clear(tableSlot);
    clear(pagerSlot);
    tableSlot.appendChild(skeletonRows(6));
    countLabel.textContent = "加载中…";

    try {
      const data = await api.alerts(buildParams(state), signal);
      renderTable(data);
      renderPager(data);
      setStatusMeta(`最近刷新：共 ${formatNumber(data.total)} 条告警`);
    } catch (error) {
      if (error.name === "AbortError") return;
      clear(pagerSlot);
      countLabel.textContent = "加载失败";
      const retry = el("button", { class: "btn btn-sm", type: "button", on: { click: load } }, ["重试"]);
      tableSlot.replaceChildren(
        errorCard(error instanceof ApiError ? `查询失败（HTTP ${error.status}）` : "查询失败", error.message, () => load()),
      );
      if (error.status === 0) toast(error.message, "error");
      void retry;
      setStatusMeta("接口不可用");
    }
  }

  function renderTable(data) {
    clear(tableSlot);
    const items = Array.isArray(data.items) ? data.items : [];

    countLabel.textContent = "";
    countLabel.append(
      document.createTextNode("共 "),
      el("strong", { text: formatNumber(data.total) }),
      document.createTextNode(data.grouped ? " 组告警" : " 条告警"),
    );
    // 去重率就地展示：原始条数来自后端 raw_total（同一次查询、同一时间窗），
    // 不是前端自己数出来的，避免"两个数字口径不同"。
    if (data.grouped && Number(data.raw_total) > 0) {
      countLabel.append(
        document.createTextNode(
          `（原始 ${formatNumber(data.raw_total)} 条，合并 ${formatNumber(data.merged_count)} 条，去重率 ${
            (Number(data.reduction_rate) * 100).toFixed(1)
          }%）`,
        ),
      );
    }

    if (data.total > 0 && items.length === 0 && data.pages > 0) {
      // page 越界：后端按约定返回 200 + 空 items，这里给出可操作的提示而不是空白表格
      noticeSlot.replaceChildren(
        el("div", { class: "banner" }, [
          el("span", {}, [
            el("strong", { text: "本页没有数据：" }),
            text(`共 ${formatNumber(data.pages)} 页，当前第 ${formatNumber(data.page)} 页。`),
          ]),
          el("button", {
            class: "btn btn-sm",
            type: "button",
            on: {
              click: () => {
                state.page = 1;
                applyUrl();
                load();
              },
            },
          }, ["回到第 1 页"]),
        ]),
      );
    } else {
      noticeSlot.replaceChildren();
    }

    if (items.length === 0) {
      tableSlot.appendChild(
        emptyState(
          data.total === 0 ? "当前条件下没有告警" : "本页没有数据",
          data.total === 0
            ? "换一个时间范围或清空过滤条件；若刚启动环境，请先回放 pcap 让采集器入库。"
            : "页码可能超出范围，使用下方分页器回到首页。",
        ),
      );
      return;
    }

    const header = el("tr", {}, [
      el("th", { text: "时间（UTC）" }),
      el("th", { text: "源 → 目的" }),
      el("th", { text: "协议" }),
      el("th", { text: "签名" }),
      el("th", { text: "级别" }),
      el("th", { text: "状态" }),
    ]);

    const rows = items.map((item) => {
      const meta = severityMeta(item.severity);
      const status = statusMeta(item.status);
      const unhandled = isUnhandled(item.status);
      const row = el(
        "tr",
        {
          class: unhandled ? "row-new" : "row-muted",
          attrs: { tabindex: "0", role: "link", "aria-label": `查看告警 ${item.id} 详情` },
          on: {
            click: () => openDetail(item.id),
            keydown: (event) => {
              if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                openDetail(item.id);
              }
            },
          },
        },
        [
          // 聚合行显示"首条 → 末条"：只看其中一端会误判"一次性事件"
          el("td", { class: "mono", attrs: { title: displayValue(item.ts_utc || item.timestamp, "") } }, [
            text(formatTime(item.ts_utc || item.timestamp)),
            item.last_seen && item.last_seen !== item.first_seen
              ? el("div", { class: "cell-ip sub", text: `→ ${formatTime(item.last_seen)}` })
              : null,
          ]),
          el("td", {}, [
            el("div", { class: "flow-cell" }, [
              el("span", { class: "cell-ip", text: endpoint(item.src_ip, item.src_port) }),
              el("span", { class: "cell-ip sub", text: `→ ${endpoint(item.dest_ip, item.dest_port)}` }),
            ]),
          ]),
          el("td", {}, [
            el("span", { class: "tag", text: displayValue(item.proto, "-") }),
            item.app_proto ? text(" ") : null,
            item.app_proto ? el("span", { class: "tag", text: item.app_proto }) : null,
          ]),
          el("td", {}, [
            el("div", { class: "sig" }, [
              el("span", { class: "name", text: displayValue(item.signature) }),
              el("span", { class: "sid", text: `sid ${displayValue(item.signature_id, "-")}` }),
              // 命中次数只在 >1 时展示：单条告警加个 "×1" 只是噪音
              item.hit_count > 1
                ? el("span", {
                    class: "agg-count",
                    text: `×${formatNumber(item.hit_count)}`,
                    attrs: { title: `${item.hit_count} 条原始告警合并（原始 id：${(item.alert_ids || []).join(", ")}）` },
                  })
                : null,
              Array.isArray(item.alert_ids) && item.alert_ids.length > 1
                ? el("span", {
                    class: "tag",
                    text: `${item.alert_ids.length} 条`,
                    attrs: { title: `含原始告警 id：${item.alert_ids.join(", ")}` },
                  })
                : null,
              // payload 摘录只作行内线索：同样经 text() 进入 DOM，恶意标记只会显示成字符。
              // 上限由后端截断到 120 字符，这里再加 CSS 单行省略，避免撑破表格。
              item.payload_excerpt
                ? el("span", {
                    class: "payload",
                    text: item.payload_excerpt,
                    attrs: { title: item.payload_excerpt },
                  })
                : null,
            ]),
          ]),
          el("td", {}, [el("span", { class: `badge badge-${meta.level}`, text: meta.label })]),
          el("td", {}, [
            el("span", { class: `badge badge-${unhandled ? "new" : "neutral"}`, text: status.label }),
          ]),
        ],
      );
      return row;
    });

    tableSlot.appendChild(
      el("div", { class: "table-wrap" }, [
        el("table", { class: "data" }, [el("thead", {}, [header]), el("tbody", {}, rows)]),
      ]),
    );
  }

  function renderPager(data) {
    clear(pagerSlot);
    const pages = Math.max(1, Number(data.pages) || 0);
    const jump = el("input", {
      type: "text",
      inputMode: "numeric",
      value: String(state.page),
      attrs: { "aria-label": "跳转页码" },
      on: {
        keydown: (event) => {
          if (event.key === "Enter") doJump();
        },
      },
    });

    function doJump() {
      const next = Math.floor(Number(jump.value));
      if (!Number.isFinite(next) || next < 1) {
        toast("页码必须是大于 0 的整数", "warn");
        return;
      }
      state.page = next;
      applyUrl();
      load();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }

    pagerSlot.appendChild(
      el("div", { class: "pager" }, [
        el("span", {
          text: `第 ${formatNumber(state.page)} / ${formatNumber(pages)} 页 · 共 ${formatNumber(data.total)} 条`,
        }),
        el("span", { class: "spacer" }),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          disabled: state.page <= 1,
          on: { click: () => gotoPage(state.page - 1) },
        }, ["上一页"]),
        el("button", {
          class: "btn btn-sm",
          type: "button",
          disabled: state.page >= pages,
          on: { click: () => gotoPage(state.page + 1) },
        }, ["下一页"]),
        el("span", {}, [text("跳转到"), jump, text("页")]),
        el("button", { class: "btn btn-sm btn-primary", type: "button", on: { click: doJump } }, ["跳转"]),
      ]),
    );
  }

  function gotoPage(next) {
    state.page = Math.max(1, next);
    applyUrl();
    load();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function openDetail(id) {
    rememberListQuery(stateToQuery());
    window.location.hash = `#/alerts/${encodeURIComponent(id)}`;
  }

  function stateToQuery() {
    const query = {
      range: state.range,
      start: state.start,
      end: state.end,
      src_ip: state.src_ip,
      signature: state.signature,
      signature_id: state.signature_id,
      severity: state.severity,
      status: state.status,
      // 只有"关掉聚合"才写进地址栏，刷新后才保持住这个选择
      group: state.group ? "" : "0",
      sort: state.sort,
      order: state.order,
      page: state.page,
      page_size: state.page_size,
    };
    for (const key of Object.keys(query)) {
      if (query[key] === "" || query[key] === null || query[key] === undefined) delete query[key];
      else query[key] = String(query[key]);
    }
    // 默认值不写进地址栏，保持链接短
    if (query.sort === DEFAULT_STATE.sort) delete query.sort;
    if (query.order === DEFAULT_STATE.order) delete query.order;
    if (query.page_size === String(DEFAULT_STATE.page_size)) delete query.page_size;
    if (query.page === "1") delete query.page;
    if (query.range === DEFAULT_STATE.range) delete query.range;
    return query;
  }

  /** 把当前状态同步到地址栏（replaceState：不触发 hashchange，避免整页重绘丢焦点） */
  function applyUrl() {
    const hash = buildHash("/alerts", stateToQuery());
    window.history.replaceState(null, "", `${window.location.pathname}${hash}`);
  }

  function apply(resetPage = false) {
    if (resetPage) state.page = 1;
    applyUrl();
    load();
  }

  load();
  return page;
}
