/**
 * 总览页（#/stats）：时间趋势 + Top 源 IP / 签名 / 目的端口。
 *
 * 时间窗默认"全部"：回放出来的事件时间戳可能早于当前时间很多，
 * 后端 /api/stats 默认窗口是"最近 24h"，直接用会得到一张空图。
 *
 * ECharts 来自 /vendor/echarts.min.js（本地 vendored，不走 CDN）。
 * 只使用官方配置项，不写返回 HTML 字符串的 tooltip formatter —— 图表里的文字全部
 * 由 Canvas 绘制，不会进入 DOM。
 */

import { el, text, clear } from "../lib/dom.js";
import { api } from "../lib/api.js";
import {
  TIME_PRESETS,
  displayValue,
  epochToDisplay,
  formatNumber,
  sameUtcDay,
  timeRange,
  trendAxisLabel,
  trendAxisRange,
  trendPoints,
  trendTickInterval,
} from "../lib/format.js";
import { emptyState, errorCard, setStatusMeta, skeletonRows, toast } from "../lib/ui.js";

const BUCKETS = [
  { value: "hour", label: "按小时" },
  { value: "day", label: "按天" },
];
const TOP_N_OPTIONS = [5, 10, 20];

let chart = null;
let resizeBound = false;

export function disposeStatsChart() {
  if (chart) {
    chart.dispose();
    chart = null;
  }
}

function ensureResizeBinding() {
  if (resizeBound) return;
  resizeBound = true;
  window.addEventListener("resize", () => {
    if (chart) chart.resize();
  });
}

function segmented(options, active, onPick, label) {
  return el(
    "div",
    { class: "segmented", attrs: { role: "group", "aria-label": label } },
    options.map((option) =>
      el(
        "button",
        {
          type: "button",
          dataset: { active: String(option.value) === String(active) ? "true" : "false" },
          on: {
            click: (event) => {
              for (const button of event.currentTarget.parentElement.querySelectorAll("button")) {
                button.dataset.active = "false";
              }
              event.currentTarget.dataset.active = "true";
              onPick(option.value);
            },
          },
        },
        [option.label],
      ),
    ),
  );
}

function kpi(label, value, sub, accent = false) {
  return el("div", { class: "kpi" }, [
    el("div", { class: "label", text: label }),
    el("div", { class: `value${accent ? " accent" : ""}`, text: value }),
    el("div", { class: "sub", text: sub }),
  ]);
}

/**
 * 时间窗文案。
 * timeRange 的 end 故意多取一天（容错时钟偏差与晚到数据），但直接显示会写成"到明天"，
 * 读者会以为时间轴把未来也画进去了——所以显示时把落在未来的 end 收敛到"现在"。
 */
function windowText(range) {
  const nowSec = Math.floor(Date.now() / 1000);
  const end = Math.min(Number(range.end), nowSec);
  return `${epochToDisplay(range.start)} → ${epochToDisplay(end)}`;
}

/** Top 榜单：条形宽度按占比表达，数值同时用文字给出（不只靠颜色/长度） */
function rankList(items, emptyText) {
  if (!items || items.length === 0) {
    return el("p", { class: "hint", text: emptyText });
  }
  const max = Math.max(...items.map((item) => Number(item.count) || 0), 1);
  const list = el("ul", { class: "rank-list" });
  items.forEach((item, index) => {
    const count = Number(item.count) || 0;
    const width = `${Math.max(4, Math.round((count / max) * 100))}%`;
    list.appendChild(
      el("li", { class: "rank-item", dataset: { top: index < 3 ? "true" : "false" } }, [
        el("span", { class: "fill", style: { width }, attrs: { "aria-hidden": "true" } }),
        el("span", { class: "idx", text: String(index + 1).padStart(2, "0") }),
        el("span", { class: "name", text: displayValue(item.value, "—"), attrs: { title: displayValue(item.value, "—") } }),
        el("span", { class: "count", text: formatNumber(count) }),
      ]),
    );
  });
  return list;
}

export function renderStats() {
  const state = { range: "all", bucket: "hour", topN: 10 };
  const page = el("div", { class: "stats-page" });

  const head = el("div", { class: "page-head" }, [
    el("div", {}, [
      el("h2", { text: "态势总览" }),
      el("p", { text: "告警时间趋势与 Top 排名，用于判断攻击面与热点" }),
    ]),
    el("div", { class: "hint", text: "数据来源：/api/stats（alert 事件）" }),
  ]);

  const windowLabel = el("span", { class: "hint", text: "" });
  const controlBar = el("div", { class: "control-bar" }, [
    el("label", { class: "hint", text: "时间窗" }),
    segmented(TIME_PRESETS, state.range, (value) => {
      state.range = value;
      load();
    }, "时间窗"),
    el("label", { class: "hint", text: "粒度" }),
    segmented(BUCKETS, state.bucket, (value) => {
      state.bucket = value;
      load();
    }, "聚合粒度"),
    el("label", { class: "hint", text: "Top N" }),
    segmented(
      TOP_N_OPTIONS.map((n) => ({ value: n, label: String(n) })),
      state.topN,
      (value) => {
        state.topN = Number(value);
        load();
      },
      "Top N 数量",
    ),
    el("span", { class: "spacer", style: { flex: "1" } }),
    windowLabel,
  ]);

  const kpiRow = el("div", { class: "kpi-grid" });
  const chartBody = el("div", { class: "card-body" });
  const chartCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("h3", { text: "告警时间趋势" }),
      el("span", { class: "hint", text: "纵轴为告警条数（UTC）" }),
    ]),
    chartBody,
  ]);

  const topGrid = el("div", { class: "top-grid" });
  const topCard = el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("h3", { text: "Top 排名" }),
      el("span", { class: "hint", text: "前三名高亮；数字为告警条数" }),
    ]),
    el("div", { class: "card-body" }, [topGrid]),
  ]);

  page.append(head, el("section", { class: "card" }, [controlBar]), kpiRow, chartCard, topCard);

  const chartHost = el("div", { class: "chart", attrs: { role: "img", "aria-label": "告警时间趋势图" } });

  async function load() {
    chartBody.replaceChildren(skeletonRows(3));
    setStatusMeta("正在统计…");

    const range = timeRange(state.range);
    windowLabel.textContent = windowText(range);

    try {
      const data = await api.stats({
        start: range.start,
        end: range.end,
        bucket: state.bucket,
        top_n: state.topN,
      });
      renderKpi(data, range);
      renderChart(data);
      renderTop(data);
      const total = (data.trend || []).reduce((sum, item) => sum + (Number(item.count) || 0), 0);
      setStatusMeta(`最近统计：${formatNumber(total)} 条告警`);
    } catch (error) {
      // 这里必须调用对外导出的 disposeStatsChart（曾经误写成模块内不存在的 disposeChart，
      // 导致错误分支自己抛 ReferenceError，页面停在骨架屏——见 agent-log/bugs.md M5-1）
      disposeStatsChart();
      chartBody.replaceChildren(errorCard("统计加载失败", error.message || String(error), () => load()));
      clear(kpiRow);
      clear(topGrid);
      setStatusMeta("统计失败");
      if (error.status === 0) toast(error.message, "error");
    }
  }

  function renderKpi(data, range) {
    const trend = data.trend || [];
    const total = trend.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
    const topSrc = (data.top_src_ip || [])[0];
    const topPort = (data.top_dest_port || [])[0];
    const signatureKinds = (data.top_signature || []).length;

    clear(kpiRow);
    kpiRow.append(
      kpi("告警总数", formatNumber(total), `时间窗 ${state.range === "all" ? "全部" : state.range}` , true),
      kpi("时间桶数", formatNumber(trend.length), state.bucket === "hour" ? "按小时聚合" : "按天聚合"),
      kpi("热点源 IP", topSrc ? displayValue(topSrc.value) : "—", topSrc ? `${formatNumber(topSrc.count)} 条告警` : "无数据"),
      kpi("热点目的端口", topPort ? displayValue(topPort.value) : "—", topPort ? `${formatNumber(topPort.count)} 条告警` : "无数据", false),
    );
    if (signatureKinds === 0) {
      windowLabel.textContent = `${windowText(range)} · 无告警`;
    }
  }

  function renderChart(data) {
    const trend = data.trend || [];
    // 重复渲染前先销毁旧实例：否则窗口 resize / 切换时间窗会留下多个 canvas 叠加
    disposeStatsChart();
    clear(chartBody);

    if (trend.length === 0) {
      chartBody.appendChild(
        emptyState("该时间窗没有告警", "换一个时间窗，或先回放 pcap 让采集器产生数据。"),
      );
      return;
    }

    chartBody.appendChild(chartHost);

    if (!window.echarts) {
      // ECharts 文件缺失（部署漏挂 vendor 目录）时给出明确原因，而不是留一块空白
      chartBody.replaceChildren(
        errorCard("图表库缺失", "未加载 /vendor/echarts.min.js，请检查 frontend/vendor 是否挂载；数据表格仍可正常使用。"),
      );
      return;
    }

    ensureResizeBinding();
    chart = window.echarts.init(chartHost, null, { renderer: "canvas" });
    // 时间轴（不是类目轴）：点的位置按真实时间戳决定，桶宽只影响刻度密度。
    // 之前用类目轴，样本时间固定在 2026-01-01 而当前时间晚近一年，
    // 横轴只剩一个光杆刻度 "2026-01-01"，看不出该点在时间线上的位置——见 agent-log/bugs.md。
    const points = trendPoints(trend);
    if (points.length === 0) {
      chartBody.replaceChildren(
        errorCard("趋势数据无法解析", "后端返回的 bucket 不是可识别的时间格式，请检查 /api/stats 返回。"),
      );
      return;
    }
    const axis = trendAxisRange(points, state.bucket);
    // 轴范围全在同一天（回放样本几乎都是）时，刻度只写 HH:mm：
    // 否则每个刻度都带一遍 "01-01"，8–12 个刻度挤在一起全是重复日期
    const shortLabel = state.bucket === "hour" && sameUtcDay(axis.min, axis.max);
    const labelOf = (value) => {
      const full = trendAxisLabel(value, state.bucket);
      return shortLabel && full.length > 6 ? full.slice(6) : full;
    };
    chart.setOption({
      // 页面所有时间统一 UTC 口径，时间轴刻度也必须按 UTC 取整，否则 UTC+8 下 00:00 会显示成 08:00
      useUTC: true,
      backgroundColor: "transparent",
      animationDuration: 420,
      // right 留 40：时间轴最后一个刻度标签居中于刻度，边距太小时会被画布右边缘裁掉半截
      grid: { left: 52, right: 40, top: 24, bottom: 42 },
      tooltip: {
        trigger: "axis",
        backgroundColor: "rgba(14,22,33,0.96)",
        borderColor: "#1E2C3A",
        textStyle: { color: "#E6F1FF", fontSize: 12 },
        valueFormatter: (value) => formatNumber(value),
        axisPointer: { label: { formatter: (params) => labelOf(params.value) } },
      },
      xAxis: {
        type: "time",
        min: axis.min,
        max: axis.max,
        // 显式给刻度间隔，不交给 ECharts 自动算：
        //   自动算在窄范围上会切成每 5 分钟一个（标签压字），在宽范围上又会冒出 00:00/12:00 两个 "01-01"；
        //   这里按"半个桶（小时）/一个桶（天）"固定，超出宽度时由 hideOverlap 抽稀。
        interval: trendTickInterval(state.bucket),
        axisLine: { lineStyle: { color: "#1E2C3A" } },
        axisLabel: { color: "#8FA3B8", fontSize: 11, hideOverlap: true, formatter: labelOf },
        axisTick: { show: false },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        axisLabel: { color: "#8FA3B8", fontSize: 11 },
        splitLine: { lineStyle: { color: "#16222E" } },
      },
      series: [
        {
          name: "告警数",
          type: "line",
          smooth: true,
          symbol: "circle",
          symbolSize: 6,
          data: points,
          lineStyle: { color: "#22D3EE", width: 2 },
          itemStyle: { color: "#22D3EE", borderColor: "#070B10", borderWidth: 1 },
          areaStyle: {
            color: {
              type: "linear",
              x: 0,
              y: 0,
              x2: 0,
              y2: 1,
              colorStops: [
                { offset: 0, color: "rgba(34,211,238,0.35)" },
                { offset: 1, color: "rgba(34,211,238,0.02)" },
              ],
            },
          },
        },
      ],
    });
    chart.resize();
  }

  function renderTop(data) {
    clear(topGrid);
    const items = [
      { title: "Top 源 IP", rows: data.top_src_ip, empty: "该时间窗没有源 IP 数据" },
      { title: "Top 签名", rows: data.top_signature, empty: "该时间窗没有签名数据" },
      { title: "Top 目的端口", rows: data.top_dest_port, empty: "该时间窗没有端口数据" },
    ];
    for (const item of items) {
      topGrid.appendChild(
        el("div", { class: "card" }, [
          el("div", { class: "card-head" }, [
            el("h3", { text: item.title }),
            el("span", { class: "hint", text: `N=${state.topN}` }),
          ]),
          el("div", { class: "card-body" }, [rankList(item.rows, item.empty)]),
        ]),
      );
    }
  }

  load();
  return page;
}
