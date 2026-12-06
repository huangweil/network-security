/**
 * 告警详情页（#/alerts/{id}）。
 *
 * 研判需要看的东西按顺序排：概要 → 五元组 → payload → 规则原文 → 原始 eve JSON → 关联 flow。
 * 原始 JSON 与规则原文都放进 <pre> 的 textContent 里，长内容限制高度可滚动，
 * 既不会撑破布局，也不会把 JSON 里的尖括号当 HTML 解析。
 */

import { el, text } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { buildHash, recallListQuery } from "../lib/router.js";
import {
  displayValue,
  endpoint,
  formatNumber,
  formatTime,
  isUnhandled,
  severityMeta,
  statusMeta,
  stringifyJson,
} from "../lib/format.js";
import { errorCard, setStatusMeta, skeletonRows } from "../lib/ui.js";

function keyValue(pairs) {
  const list = el("dl", { class: "kv" });
  for (const [label, value] of pairs) {
    list.appendChild(el("dt", { text: label }));
    list.appendChild(el("dd", {}, [value instanceof Node ? value : text(value)]));
  }
  return list;
}

function card(title, bodyNodes, hint = null) {
  return el("section", { class: "card" }, [
    el("div", { class: "card-head" }, [
      el("h3", { text: title }),
      hint ? el("span", { class: "hint", text: hint }) : null,
    ]),
    el("div", { class: "card-body" }, bodyNodes),
  ]);
}

function preBlock(content, extraClass = "") {
  return el("pre", { class: `code ${extraClass}`.trim(), text: content });
}

export function renderDetail({ params }) {
  const alertId = Number(params.id);
  const page = el("div", { class: "detail-page" });
  const listQuery = recallListQuery();
  const backHref = buildHash("/alerts", listQuery);

  const backBar = el("div", { class: "page-head" }, [
    el("div", {}, [
      el("div", { class: "crumb" }, [
        el("a", { href: backHref, text: "告警列表" }),
        text(" / "),
        el("span", { text: `#${displayValue(params.id, "?")}` }),
      ]),
      el("h2", { text: "告警详情" }),
    ]),
    el("a", { class: "btn btn-ghost", href: backHref }, ["← 返回列表（保留筛选）"]),
  ]);

  const slot = el("div");
  page.append(backBar, slot);

  async function load() {
    slot.replaceChildren(skeletonRows(4));

    if (!Number.isFinite(alertId) || alertId < 1) {
      slot.replaceChildren(errorCard("告警 ID 非法", `地址里的 id 不是正整数：${params.id}`));
      return;
    }

    try {
      const data = await api.alert(alertId);
      slot.replaceChildren(renderBody(data));
      setStatusMeta(`告警 #${alertId} · sid ${displayValue(data.signature_id, "-")}`);
    } catch (error) {
      slot.replaceChildren(
        errorCard(
          error.status === 404 ? "告警不存在" : "加载详情失败",
          error.message || String(error),
          () => load(),
        ),
      );
      setStatusMeta("加载失败");
    }
  }

  function renderBody(data) {
    const sev = severityMeta(data.severity);
    const status = statusMeta(data.status);
    const unhandled = isUnhandled(data.status);

    const summary = el("section", { class: "card" }, [
      el("div", { class: "card-body" }, [
        el("div", { style: { display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center" } }, [
          el("span", { class: `badge badge-${sev.level}`, text: `级别：${sev.label}` }),
          el("span", { class: `badge badge-${unhandled ? "new" : "neutral"}`, text: status.label }),
          el("span", { class: "tag", text: `#${displayValue(data.id, "-")}` }),
          data.app_proto ? el("span", { class: "tag", text: data.app_proto }) : null,
        ]),
        el("h3", { style: { margin: "10px 0 4px" }, text: displayValue(data.signature) }),
        el("div", { class: "hint" }, [
          text("签名 ID "),
          el("code", { text: displayValue(data.signature_id, "-") }),
          text(" · 时间 "),
          el("code", { text: formatTime(data.ts_utc || data.timestamp) }),
        ]),
      ]),
    ]);

    const tupleCard = card(
      "五元组与元数据",
      [
        keyValue([
          ["源", endpoint(data.src_ip, data.src_port)],
          ["目的", endpoint(data.dest_ip, data.dest_port)],
          ["协议", displayValue(data.proto, "-")],
          ["应用协议", displayValue(data.app_proto, "—")],
          ["flow_id", displayValue(data.flow_id, "—")],
          ["原始时间", el("code", { text: displayValue(data.timestamp, "—") })],
          ["处置状态", status.label],
          ["操作人", displayValue(data.operator, "—")],
          ["状态时间", formatTime(data.updated_at)],
          ["事件类型", data.event_type || "alert"],
        ]),
      ],
      `告警 #${displayValue(data.id, "-")}`,
    );

    const payloadCard = card(
      "payload 摘录",
      [
        data.payload_excerpt
          ? preBlock(data.payload_excerpt, "payload-text")
          : el("p", { class: "hint", text: "该告警没有 payload（例如 SYN 扫描只有包头，引擎不输出载荷）。" }),
      ],
      data.payload_excerpt && data.payload_excerpt.length >= 512 ? "已截断（详情接口上限 512 字符）" : null,
    );

    const rule = data.rule;
    const ruleCard = card(
      "命中规则原文",
      [
        rule
          ? el("div", {}, [
              el("div", { class: "hint", style: { marginBottom: "8px" } }, [
                text(`sid ${displayValue(rule.sid, "-")} · ${displayValue(rule.action, "-")}/${displayValue(rule.proto, "-")} · rev ${displayValue(rule.rev, "-")} · 当前${rule.enabled ? "启用" : "禁用"}`),
              ]),
              preBlock(rule.raw_text, "rule"),
            ])
          : el("p", { class: "hint", text: "规则文件中未找到该 sid（规则可能已被删除或改号）。" }),
      ],
      "来自 rules/local.rules",
    );

    const eveCard = card(
      "原始 eve JSON",
      [
        el("details", { class: "fold", open: true }, [
          el("summary", { text: "展开/收起原始行" }),
          preBlock(stringifyJson(data.eve)),
        ]),
      ],
      "可直接用于回溯与对账",
    );

    const flows = Array.isArray(data.related_flow) ? data.related_flow : [];
    const flowCard = card(
      "关联 flow",
      flows.length
        ? flows.map((flow, index) =>
            el("div", { class: "flow-item" }, [
              el("h5", {
                text: `#${index + 1} ${endpoint(flow.src_ip, flow.src_port)} → ${endpoint(flow.dest_ip, flow.dest_port)} · ${displayValue(flow.proto, "-")} · ${formatTime(flow.ts_utc || flow.timestamp)}`,
              }),
              el("div", { class: "hint", style: { marginBottom: "8px" } }, [
                text(`flow_id ${displayValue(flow.flow_id, "-")} · app_proto ${displayValue(flow.app_proto, "—")}`),
              ]),
              el("details", { class: "fold" }, [
                el("summary", { text: "原始 flow 行" }),
                preBlock(stringifyJson(flow.raw_json)),
              ]),
            ]),
          )
        : [el("p", { class: "hint", text: "没有找到同 flow_id 的 flow 事件（可能是阈值告警或 flow 事件尚未入库）。" })],
      flows.length ? `共 ${formatNumber(flows.length)} 条` : null,
    );

    const grid = el("div", { class: "detail-grid" }, [
      el("div", {}, [tupleCard, payloadCard, flowCard]),
      el("div", {}, [ruleCard, eveCard]),
    ]);

    return el("div", {}, [summary, grid]);
  }

  load();
  return page;
}
