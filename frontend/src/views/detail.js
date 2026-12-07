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
import { errorCard, setStatusMeta, skeletonRows, toast } from "../lib/ui.js";

// 处置操作人记在本标签页，避免每次处置都要重敲名字。
// 只做"少打字"，不做身份认证：真正的凭证要等认证模块（M12 预留），
// 这里如实把 X-Operator 当成"自报工号"用，后端也照实记录、不假装可信。
const OPERATOR_KEY = "td.operator";

function rememberedOperator() {
  try {
    return localStorage.getItem(OPERATOR_KEY) || "";
  } catch {
    return "";
  }
}

function rememberOperator(value) {
  try {
    localStorage.setItem(OPERATOR_KEY, value);
  } catch {
    // 隐私模式下 localStorage 可能不可用：不影响本次处置，只是下次要重填
  }
}

// 允许流转到的目标状态：new 也保留，便于误点后回退（审计里会留下两条记录）
const STATUS_ACTIONS = [
  { value: "confirmed", label: "已确认", className: "btn-primary" },
  { value: "false_positive", label: "误报", className: "" },
  { value: "ignored", label: "忽略", className: "" },
  { value: "new", label: "退回未处理", className: "btn-ghost" },
];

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
    const group = data.group || null;
    const audit = Array.isArray(data.audit) ? data.audit : [];
    const groupSize = group && Number(group.hit_count) > 0 ? Number(group.hit_count) : 1;

    const summary = el("section", { class: "card" }, [
      el("div", { class: "card-body" }, [
        el("div", { style: { display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center" } }, [
          el("span", { class: `badge badge-${sev.level}`, text: `级别：${sev.label}` }),
          el("span", { class: `badge badge-${unhandled ? "new" : "neutral"}`, text: status.label }),
          el("span", { class: "tag", text: `#${displayValue(data.id, "-")}` }),
          // 聚合条数放在最显眼的位置：一条"×120"的扫描告警和一次单发告警，
          // 研判优先级完全不同，不能只靠列表页的角标。
          groupSize > 1
            ? el("span", { class: "badge badge-neutral", text: `聚合 ${formatNumber(groupSize)} 条` })
            : null,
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

    // ---------------------------------------------------------------- 处置流转
    let pending = false;
    const operatorInput = el("input", {
      type: "text",
      class: "mono",
      placeholder: "操作人（写入审计，必填）",
      value: rememberedOperator(),
    });
    const noteInput = el("input", { type: "text", placeholder: "备注（可选，≤200 字）" });
    const buttons = STATUS_ACTIONS.map((action) =>
      el(
        "button",
        {
          class: `btn btn-sm ${action.className}`.trim(),
          type: "button",
          dataset: { target: action.value },
          on: { click: () => applyStatus(action) },
        },
        [action.label],
      ),
    );

    async function applyStatus(action) {
      if (pending) return;
      const operator = operatorInput.value.trim();
      if (!operator) {
        toast("请先填写操作人：审计记录必须有主体", "warn");
        operatorInput.focus();
        return;
      }
      pending = true;
      for (const button of buttons) button.disabled = true;
      try {
        const result = await api.updateAlertStatus(
          data.id,
          action.value,
          operator,
          noteInput.value.trim(),
        );
        rememberOperator(operator);
        toast(
          result.changed
            ? `已把 ${formatNumber(result.updated_count)} 条告警置为「${statusMeta(action.value).label}」`
            : `状态未变化：已经是「${statusMeta(action.value).label}」`,
          result.changed ? "info" : "warn",
        );
        // 重新拉详情：状态、操作人、时间、审计都以服务端返回为准，
        // 不在前端"猜"一次成功的模样
        await load();
      } catch (error) {
        toast(error.message || String(error), "error");
      } finally {
        pending = false;
        for (const button of buttons) button.disabled = false;
      }
    }

    const disposeCard = card(
      "处置流转",
      [
        el("p", { class: "hint", style: { marginBottom: "8px" } }, [
          text(
            groupSize > 1
              ? `本组共 ${formatNumber(groupSize)} 条告警，状态变更会同时作用于全部 ${formatNumber(groupSize)} 条（避免列表筛选自相矛盾）。`
              : "状态变更会写入审计：操作人 + 时间 + 前后状态。",
          ),
        ]),
        el("div", { class: "field" }, [el("label", { text: "操作人" }), operatorInput]),
        el("div", { class: "field" }, [el("label", { text: "备注" }), noteInput]),
        el("div", { class: "status-actions" }, buttons),
        el("p", { class: "hint" }, [
          text("当前："),
          text(status.label),
          text(data.operator ? ` · 最近操作人 ${data.operator}` : " · 尚未处置"),
          text(data.updated_at ? ` · ${formatTime(data.updated_at)} UTC` : ""),
        ]),
      ],
      "写操作：参数化 SQL + 审计表",
    );

    // ---------------------------------------------------------------- 聚合组
    const groupCard = card(
      "聚合组",
      group
        ? [
            keyValue([
              ["命中次数", el("strong", { text: `${formatNumber(groupSize)} 条` })],
              ["首条时间", el("code", { text: formatTime(group.first_seen) })],
              ["末条时间", el("code", { text: formatTime(group.last_seen) })],
              [
                "原始告警 ID",
                el("span", { class: "mono", text: (group.alert_ids || []).join(", ") || "—" }),
              ],
              ["组标识", el("code", { text: displayValue(group.group_key) })],
              ["聚合窗口", el("code", { text: `${formatNumber(data.aggregate_window_seconds)} 秒` })],
            ]),
            group.status_mixed
              ? el("p", { class: "hint", style: { marginTop: "8px" } }, [
                  text("组内存在多种状态（历史数据混排）；点任意处置按钮可一次性统一。"),
                ])
              : null,
          ]
        : [el("p", { class: "hint", text: "没有找到该告警的聚合组（时间字段异常时可能无法参与聚合）。" })],
      group ? `${formatNumber(groupSize)} 条合并为 1 条` : null,
    );

    // ---------------------------------------------------------------- 处置历史
    const auditCard = card(
      "处置历史",
      audit.length
        ? [
            el("div", { class: "table-wrap" }, [
              el("table", { class: "data" }, [
                el("thead", {}, [
                  el("tr", {}, [
                    el("th", { text: "时间（UTC）" }),
                    el("th", { text: "操作人" }),
                    el("th", { text: "状态变更" }),
                    el("th", { text: "影响" }),
                    el("th", { text: "备注" }),
                  ]),
                ]),
                el(
                  "tbody",
                  {},
                  audit.map((entry) =>
                    el("tr", {}, [
                      el("td", { class: "mono", text: formatTime(entry.changed_at) }),
                      el("td", { text: displayValue(entry.operator) }),
                      el("td", {}, [
                        el("span", {
                          class: "badge badge-neutral",
                          text: `${statusMeta(entry.from_status).label} → ${statusMeta(entry.to_status).label}`,
                        }),
                      ]),
                      el("td", { text: `${formatNumber(entry.affected)} 条` }),
                      el("td", { text: displayValue(entry.note, "—") }),
                    ]),
                  ),
                ),
              ]),
            ]),
          ]
        : [el("p", { class: "hint", text: "尚无处置记录。" })],
      audit.length ? `最近 ${formatNumber(audit.length)} 次操作` : null,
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

    // 处置卡放最上面：研判完第一件事就是"确认 / 判误报"，不该让人先滚到页尾
    const grid = el("div", { class: "detail-grid" }, [
      el("div", {}, [disposeCard, tupleCard, payloadCard, flowCard]),
      el("div", {}, [groupCard, auditCard, ruleCard, eveCard]),
    ]);

    return el("div", {}, [summary, grid]);
  }

  load();
  return page;
}
