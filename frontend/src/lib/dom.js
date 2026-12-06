/**
 * 唯一的 DOM 写入入口。
 *
 * 为什么把 createElement / textContent 收口到这一个文件：
 * 验收要求"接口字段插入 DOM 必须转义"，而最容易出事的写法就是把 HTML 字符串
 * 直接交给浏览器解析。只要全项目只用 el()/text() 建节点，接口返回的
 * `<img src=x onerror=...>` 就永远是一串文本节点，不可能被解析成元素——
 * 这是结构性保证，不是靠自觉。
 *
 * 因此本目录禁用"字符串转标记"与"运行时求值"类 API（模板指令式富文本、
 * 字符串赋给节点、document 写入等），frontend/tests/security.test.mjs
 * 会把这条约束变成自动化断言。
 */

/** 是 HTML 属性而不是 DOM 属性、需要走 setAttribute 的键 */
const ATTR_KEYS = new Set(["role", "for", "colspan", "rowspan", "aria-label", "aria-describedby", "aria-live", "data-kind"]);

/**
 * 文本节点。null/undefined/空串统一显示为占位符，避免页面上出现"空白单元格"。
 * 传入的值一律 String() 化后交给 createTextNode —— 不做任何 HTML 解析。
 */
export function text(value, fallback = "—") {
  const isEmpty = value === null || value === undefined || value === "";
  return document.createTextNode(isEmpty ? fallback : String(value));
}

/** 清空子节点：replaceChildren 只做节点操作，不会把字符串解析成标记 */
export function clear(node) {
  node.replaceChildren();
}

/**
 * 创建元素。
 * props 只支持明确的几类：
 *   class / text / attrs / on / dataset / style，其余按 DOM 属性赋值（属性不存在则 setAttribute）。
 * children 支持节点、字符串、数字、数组、null（跳过）。
 */
export function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);

  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;

    if (key === "class") {
      node.className = String(value);
    } else if (key === "text") {
      node.textContent = String(value);
    } else if (key === "on") {
      for (const [eventName, handler] of Object.entries(value)) {
        if (typeof handler === "function") node.addEventListener(eventName, handler);
      }
    } else if (key === "attrs") {
      for (const [attrName, attrValue] of Object.entries(value)) {
        if (attrValue === null || attrValue === undefined || attrValue === false) continue;
        node.setAttribute(attrName, attrValue === true ? "" : String(attrValue));
      }
    } else if (key === "dataset") {
      for (const [dataKey, dataValue] of Object.entries(value)) {
        if (dataValue === null || dataValue === undefined) continue;
        node.dataset[dataKey] = String(dataValue);
      }
    } else if (key === "style") {
      if (typeof value === "string") node.style.cssText = value;
      else for (const [prop, propValue] of Object.entries(value)) node.style.setProperty(prop, String(propValue));
    } else if (ATTR_KEYS.has(key)) {
      node.setAttribute(key, String(value));
    } else if (key in node) {
      node[key] = value;
    } else {
      node.setAttribute(key, String(value));
    }
  }

  append(node, children);
  return node;
}

/** 追加子节点；字符串一律转成文本节点，绝不拼接 HTML */
export function append(parent, children) {
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      append(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
  return parent;
}

/** 快捷构造：带 class 的 div */
export function div(className, children = []) {
  return el("div", { class: className }, children);
}

/** 表格单元格（td/th），支持 colspan 与对齐 */
export function cell(tag, content, extra = {}) {
  return el(tag, { class: extra.class, colspan: extra.colspan }, [
    content instanceof Node ? content : text(content),
  ]);
}

/** 简单防抖：过滤输入 300ms 后再打接口，避免每个按键都产生一次请求 */
export function debounce(fn, wait = 300) {
  let timer = null;
  const wrapped = (...args) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, wait);
  };
  wrapped.cancel = () => {
    if (timer) clearTimeout(timer);
    timer = null;
  };
  return wrapped;
}
