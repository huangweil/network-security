/**
 * 规则管理页（#/rules）：查看 rules/local.rules 里的规则并启停。
 *
 * 关键语义（与后端约定一致）：
 *  - 启停只改规则文件，**不热重载在线引擎**；接口返回 applied_via=next_replay，
 *    页面必须把这句话原样告诉用户，不能让人以为点完立刻生效；
 *  - 不做乐观更新：等接口返回成功后再刷新列表，避免"界面显示已关闭、引擎实际还在跑"；
 *  - 操作人取自输入框，写进 X-Operator，后端会过滤非法字符并记审计。
 */

import { el, text, clear } from "../lib/dom.js";
import { api } from "../lib/api.js";
import { displayValue, formatTime } from "../lib/format.js";
import { emptyState, errorCard, setStatusMeta, skeletonRows, toast } from "../lib/ui.js";

function stateBadge(enabled) {
  return el("span", { class: `badge ${enabled ? "badge-low" : "badge-neutral"}` }, [
    el("span", { class: `state-dot ${enabled ? "on" : "off"}`, attrs: { "aria-hidden": "true" } }),
    text(enabled ? "启用" : "禁用"),
  ]);
}

export function renderRules() {
  const page = el("div", { class: "rules-page" });
  let currentRules = [];
  let busySid = null;

  const operatorInput = el("input", {
    type: "text",
    placeholder: "anonymous",
    attrs: { "aria-label": "操作人", maxlength: "64", autocomplete: "off" },
  });

  const head = el("div", { class: "page-head" }, [
    el("div", {}, [
      el("h2", { text: "规则管理" }),
      el("p", { text: "查看自研规则并启停；改动写入规则文件，下次回放或重启引擎后生效" }),
    ]),
    el("div", { class: "field", style: { minWidth: "180px" } }, [
      el("label", { text: "操作人（X-Operator）" }),
      operatorInput,
    ]),
  ]);

  const overview = el("div", { class: "card" });
  const notice = el("div", { class: "notice", style: { marginTop: "16px" } }, [
    el("span", {}, [
      el("strong", { text: "生效方式：" }),
      text("启停只修改 "),
      el("code", { text: "rules/local.rules" }),
      text("，后端容器内没有 Suricata 二进制与 docker socket，不会热重载在线引擎。"),
      el("br"),
      text("接口返回 "),
      el("code", { text: "applied_via=next_replay" }),
      text("：下次 "),
      el("code", { text: "回放 pcap" }),
      text(" 或重启引擎后才生效；语法建议用 "),
      el("code", { text: "suricata -T" }),
      text(" 复核。"),
    ]),
  ]);

  const tableSlot = el("div", { class: "card" });
  page.append(head, overview, notice, tableSlot);

  async function load() {
    tableSlot.replaceChildren(skeletonRows(3));
    try {
      const data = await api.rules();
      currentRules = data.items || [];
      renderOverview(data);
      renderTable(data);
      setStatusMeta(`规则 ${data.rule_count} 条 · 启用 ${data.enabled_count} 条`);
    } catch (error) {
      clear(overview);
      tableSlot.replaceChildren(errorCard("规则加载失败", error.message || String(error), () => load()));
      setStatusMeta("规则接口不可用");
      if (error.status === 0) toast(error.message, "error");
    }
  }

  function renderOverview(data) {
    clear(overview);
    overview.appendChild(
      el("div", { class: "card-head" }, [
        el("h3", { text: "规则概览" }),
        el("span", { class: "hint", text: `接口状态：${data.applied_via || "next_replay"}` }),
      ]),
    );
    overview.appendChild(
      el("div", { class: "card-body" }, [
        el("dl", { class: "kv" }, [
          el("dt", { text: "规则文件" }),
          el("dd", {}, [el("code", { text: displayValue(data.rules_file, "—") })]),
          el("dt", { text: "规则总数" }),
          el("dd", { text: String(data.rule_count ?? 0) }),
          el("dt", { text: "启用 / 禁用" }),
          el("dd", {
            text: `${data.enabled_count ?? 0} / ${(data.rule_count ?? 0) - (data.enabled_count ?? 0)}`,
          }),
        ]),
      ]),
    );
  }

  function renderTable(data) {
    clear(tableSlot);
    if (!currentRules.length) {
      tableSlot.appendChild(emptyState("规则文件里没有规则", "请检查 rules/local.rules 是否为空。"));
      return;
    }

    const header = el("tr", {}, [
      el("th", { text: "sid" }),
      el("th", { text: "签名" }),
      el("th", { text: "动作/协议" }),
      el("th", { text: "rev" }),
      el("th", { text: "状态" }),
      el("th", { text: "最近操作" }),
      el("th", { text: "操作" }),
    ]);

    const rows = currentRules.map((rule) => {
      const busy = busySid === rule.sid;
      const button = el(
        "button",
        {
          class: `btn btn-sm ${rule.enabled ? "btn-danger" : "btn-primary"}`,
          type: "button",
          disabled: busy,
          attrs: { "aria-label": `${rule.enabled ? "禁用" : "启用"}规则 ${rule.sid}` },
          on: { click: () => toggle(rule, button) },
        },
        [busy ? "处理中…" : rule.enabled ? "禁用" : "启用"],
      );

      return el("tr", {}, [
        el("td", { class: "mono", text: String(rule.sid) }),
        el("td", {}, [
          el("div", { class: "sig" }, [
            el("span", { class: "name", text: displayValue(rule.msg, "(无 msg)") }),
            el("details", { class: "fold rule-raw" }, [
              el("summary", { text: "查看规则原文" }),
              el("pre", { class: "code rule", text: displayValue(rule.raw_text, "") }),
            ]),
          ]),
        ]),
        el("td", {}, [el("span", { class: "tag", text: `${displayValue(rule.action, "-")}/${displayValue(rule.proto, "-")}` })]),
        el("td", { class: "mono", text: displayValue(rule.rev, "—") }),
        el("td", {}, [stateBadge(rule.enabled)]),
        el("td", {}, [
          el("div", { class: "flow-cell" }, [
            el("span", { text: displayValue(rule.operator, "—") }),
            el("span", { class: "sub", text: rule.updated_at ? formatTime(rule.updated_at) : "—" }),
          ]),
        ]),
        el("td", {}, [button]),
      ]);
    });

    tableSlot.appendChild(
      el("div", {}, [
        el("div", { class: "card-head" }, [
          el("h3", { text: "规则列表" }),
          el("span", { class: "hint", text: "状态来自规则文件解析结果" }),
        ]),
        el("div", { class: "table-wrap" }, [
          el("table", { class: "data" }, [el("thead", {}, [header]), el("tbody", {}, rows)]),
        ]),
      ]),
    );
  }

  async function toggle(rule, button) {
    busySid = rule.sid;
    button.disabled = true;
    button.textContent = "处理中…";
    const operator = operatorInput.value.trim();
    try {
      const result = await api.toggleRule(rule.sid, !rule.enabled, operator || undefined);
      toast(
        `${result.enabled ? "已启用" : "已禁用"} sid ${result.sid}；${result.note || "下次回放生效"}`,
        result.enabled ? "info" : "warn",
      );
      busySid = null;
      await load();
    } catch (error) {
      // 失败不改界面状态：等下一次真实读取确认，避免"界面已变、文件没变"
      busySid = null;
      button.disabled = false;
      button.textContent = rule.enabled ? "禁用" : "启用";
      toast(`启停失败：${error.message || String(error)}`, "error");
    }
  }

  load();
  return page;
}
