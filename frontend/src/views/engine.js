/**
 * 引擎状态面板（M10/E3）：Suricata 运行状态 / 丢包计数 / 告警吞吐 / 规则加载耗时。
 *
 * 数据来源在设计上就分开，页面上必须写清楚，否则会被当成"一个数据源出来的数字"：
 *  - 运行状态、丢包、包速率、流表、规则条数 → eve.json 的 stats 事件（engine_stats 表）
 *  - 告警吞吐 → events 表最近 N 秒入库的 alert 条数（与告警列表同源）
 *  - 规则加载耗时 → 宿主侧 `suricata -T` 实测（stats 里没有耗时字段），未测量时显示 "—"
 *
 * 为什么 KPI 只放三个大数字：需求验收就是"规则加载耗时、丢包、告警吞吐这三个数"，
 * 把它们塞进明细表里，等于让人自己去找。明细值放在下面的表里，作为判断依据。
 */

import { el, text, clear } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { displayValue, formatNumber, formatTime } from "../lib/format.js";
import { errorCard, skeletonRows, toast } from "../lib/ui.js";

const AUTO_REFRESH_MS = 15000;

const STATE_META = {
  running: { label: "运行中", badge: "badge-neutral" },
  stale: { label: "快照过期", badge: "badge-new" },
  no_data: { label: "无数据", badge: "badge-new" },
};

let autoTimer = null;
let inflight = null;

/** 离开页面时停掉轮询与在途请求（与 stats 页的 ECharts 清理同一套约定） */
export function disposeEngine() {
  if (autoTimer) {
    window.clearInterval(autoTimer);
    autoTimer = null;
  }
  if (inflight) {
    inflight.abort();
    inflight = null;
  }
}

// 复用样式表里已有的 .kpi/.label/.value/.sub（与总览页同一套 KPI 卡片），
// 不新增一套平行样式：同一种"大数字卡片"两套 CSS 迟早会视觉分裂。
function kpiCard({ label, value, unit, sub, tone = "" }) {
  return el(
    "div",
    { class: `kpi ${tone}`.trim(), attrs: { role: "group", "aria-label": label } },
    [
      el("div", { class: "label", text: label }),
      el("div", { class: "value" }, [
        text(displayValue(value)),
        unit ? el("span", { class: "unit", text: unit }) : null,
      ]),
      sub ? el("div", { class: "sub", text: sub }) : null,
    ],
  );
}

function detailRow(label, value, hint = null) {
  return el("tr", {}, [
    el("th", { text: label }),
    el("td", { class: "mono", text: displayValue(value) }),
    el("td", { class: "hint", text: hint || "" }),
  ]);
}

export async function renderEngine() {
  const container = el("section", { class: "view" }, []);

  async function load({ silent = false } = {}) {
    if (inflight) inflight.abort();
    inflight = new AbortController();
    if (!silent) {
      clear(container);
      container.appendChild(skeletonRows(4));
    }
    try {
      const data = await api.engineStatus({}, inflight.signal);
      inflight = null;
      render(data);
    } catch (error) {
      if (error && error.name === "AbortError") return;
      inflight = null;
      // 自动刷新失败不把整页打成错误卡：上一次的数字仍然有参考价值，只提示
      if (silent) {
        toast(`引擎状态刷新失败：${error.message || String(error)}`, "warn");
        return;
      }
      clear(container);
      container.appendChild(errorCard("引擎状态加载失败", error.message, () => load()));
    }
  }

  function render(data) {
    const engine = data.engine || {};
    const rules = data.rules || {};
    const capture = data.capture || {};
    const alerts = data.alerts || {};
    const load = rules.load || null;
    const state = STATE_META[engine.state] || { label: displayValue(engine.state), badge: "badge-neutral" };

    const dropSub = [
      capture.drop_rate === null || capture.drop_rate === undefined
        ? "丢包率不可用（抓包层无 kernel_packets，常见于 pcap 回放）"
        : `丢包率 ${(Number(capture.drop_rate) * 100).toFixed(3)}%`,
      `收包 ${formatNumber(capture.packets)}`,
      capture.ifdrops === null || capture.ifdrops === undefined ? null : `网卡层丢包 ${formatNumber(capture.ifdrops)}`,
    ]
      .filter(Boolean)
      .join(" · ");

    const throughputSub = [
      `近 ${formatNumber(alerts.window_sec)} 秒入库 ${formatNumber(alerts.count_in_window)} 条`,
      alerts.engine_rate_per_sec === null || alerts.engine_rate_per_sec === undefined
        ? "引擎侧速率不可用（快照不足两条）"
        : `引擎侧 ${Number(alerts.engine_rate_per_sec).toFixed(3)} 条/秒`,
      alerts.suppressed === null || alerts.suppressed === undefined
        ? null
        : `threshold 压制 ${formatNumber(alerts.suppressed)} 条`,
    ]
      .filter(Boolean)
      .join(" · ");

    const kpis = el("div", { class: "kpi-grid" }, [
      kpiCard({
        label: "规则加载耗时",
        value: load ? formatNumber(load.duration_ms) : "—",
        unit: load ? "ms" : "",
        sub: load
          ? `suricata -T 实测 ${formatTime(load.measured_at)} · 引擎 ${displayValue(load.engine_version)}`
          : rules.load_missing_hint || "未测量",
        tone: load ? "" : "muted",
      }),
      kpiCard({
        label: "丢包计数",
        value: formatNumber(capture.drops),
        unit: capture.drops === null || capture.drops === undefined ? "" : "包",
        sub: dropSub,
        tone: Number(capture.drops) > 0 ? "warn" : "",
      }),
      kpiCard({
        label: "告警吞吐",
        value: formatNumber(alerts.throughput_per_sec),
        unit: "条/秒",
        sub: throughputSub,
      }),
    ]);

    const header = el("div", { class: "toolbar" }, [
      el("span", { class: `badge ${state.badge}`, text: state.label }),
      el("span", {
        class: "tag",
        text: `最近快照 ${formatTime(engine.last_seen)}`,
        attrs: { title: `快照年龄 ${displayValue(data.stats_age_sec)} 秒；stats 间隔 ${displayValue(engine.stats_interval_sec)} 秒` },
      }),
      el("span", { class: "spacer" }),
      el("span", { class: "hint", text: `每 ${AUTO_REFRESH_MS / 1000} 秒自动刷新` }),
      el("button", { class: "btn btn-sm", type: "button", on: { click: () => load() } }, ["立即刷新"]),
    ]);

    const table = el("div", { class: "table-wrap" }, [
      el("table", { class: "data" }, [
        el("thead", {}, [
          el("tr", {}, [el("th", { text: "指标" }), el("th", { text: "值" }), el("th", { text: "说明" })]),
        ]),
        el("tbody", {}, [
          detailRow("引擎状态", state.label, `快照年龄 ${displayValue(data.stats_age_sec)} 秒；超过 3 个 stats 周期即判过期`),
          detailRow("运行时长", engine.uptime_sec, "stats.uptime；pcap 单次回放恒为 0，不代表引擎没跑"),
          detailRow("stats 上报间隔", engine.stats_interval_sec, "相邻两条快照的 uptime/时间差"),
          detailRow("解码包数", formatNumber(data.decoder && data.decoder.pkts), "stats.decoder.pkts（累计）"),
          detailRow(
            "解码字节",
            formatNumber(data.decoder && data.decoder.bytes),
            "stats.decoder.bytes（累计）",
          ),
          detailRow(
            "包速率",
            data.packets_per_sec === null || data.packets_per_sec === undefined
              ? null
              : Number(data.packets_per_sec).toFixed(3),
            "两条快照的包增量 ÷ 时间差；快照不足两条时为 —",
          ),
          detailRow(
            "流表（活跃/累计）",
            `${formatNumber(data.flow && data.flow.active)} / ${formatNumber(data.flow && data.flow.total)}`,
            "stats.flow.active / total",
          ),
          detailRow(
            "已加载规则",
            rules.loaded,
            `失败 ${formatNumber(rules.failed)} · 跳过 ${formatNumber(rules.skipped)} · 最近重载 ${formatTime(rules.last_reload)}`,
          ),
          detailRow(
            "规则加载耗时",
            load ? `${formatNumber(load.duration_ms)} ms` : "未测量",
            load ? `来源：${displayValue(load.source)}；命令：${displayValue(load.command)}` : rules.load_missing_hint,
          ),
          detailRow("告警吞吐（入库口径）", `${formatNumber(alerts.throughput_per_sec)} 条/秒`, throughputSub),
          detailRow("引擎累计告警", formatNumber(alerts.engine_total), "stats.detect.alert（累计，含被 threshold 计数影响）"),
        ]),
      ]),
    ]);

    clear(container);
    container.appendChild(
      el("div", { class: "card-head" }, [
        el("h3", { text: "引擎状态" }),
        el("p", {
          class: "hint",
          text: "运行状态与丢包来自 eve.json 的 stats 事件；告警吞吐按入库告警统计；规则加载耗时由 suricata -T 实测。",
        }),
      ]),
    );
    container.appendChild(header);
    container.appendChild(kpis);
    container.appendChild(el("section", { class: "card" }, [el("div", { class: "card-body" }, [table])]));
  }

  await load();
  disposeEngine();
  autoTimer = window.setInterval(() => load({ silent: true }), AUTO_REFRESH_MS);
  return container;
}
