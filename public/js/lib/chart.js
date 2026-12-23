// Small accessible charts built from plain HTML (no library, CSP-safe):
//  - barList: ranked horizontal bars, value at the tip
//  - columnChart: columns over time, optionally stacked (2 series max)
// Every chart has a hover / keyboard tooltip and a "Table" view.
// Colours: --series-1 / --series-2 (validated on the dark card surface).

import { h, icon } from "./dom.js";
import { num } from "./format.js";

function tooltip(host) {
  const tip = h("div", { class: "viz-tip", role: "tooltip", hidden: true });
  host.append(tip);
  const place = (x, y) => {
    const hb = host.getBoundingClientRect();
    const left = Math.max(4, Math.min(x - hb.left + 14, hb.width - tip.offsetWidth - 4));
    let top = y - hb.top - tip.offsetHeight - 12;
    if (top < 0) top = y - hb.top + 18;
    tip.style.setProperty("left", `${left}px`);
    tip.style.setProperty("top", `${top}px`);
  };
  return {
    bind(el, lines) {
      const show = (x, y) => {
        tip.replaceChildren(...lines().map((l, i) => (i === 0 ? h("b", {}, l) : h("div", {}, l))));
        tip.hidden = false;
        place(x, y);
      };
      el.addEventListener("pointermove", (e) => show(e.clientX, e.clientY));
      el.addEventListener("pointerleave", () => { tip.hidden = true; });
      el.addEventListener("focus", () => { const r = el.getBoundingClientRect(); show(r.left + r.width / 2, r.top); });
      el.addEventListener("blur", () => { tip.hidden = true; });
    },
  };
}

/** Figure frame: title, optional legend, chart <-> table toggle. */
function frame(title, sub, chart, table, legend) {
  const tableWrap = h("div", { class: "table-wrap viz-table", hidden: true }, table);
  const btn = h("button", { class: "btn small ghost", type: "button", "aria-pressed": "false", onClick: () => {
    const on = btn.getAttribute("aria-pressed") !== "true";
    btn.setAttribute("aria-pressed", String(on));
    tableWrap.hidden = !on;
    chart.hidden = on;
    btn.replaceChildren(icon(on ? "activity" : "list", 14), on ? "Chart" : "Table");
  } }, icon("list", 14), "Table");
  return h("figure", { class: "viz" },
    h("figcaption", { class: "viz-head" }, h("div", {}, h("b", {}, title), sub ? h("div", { class: "faint small" }, sub) : null), btn),
    legend || null, chart, tableWrap);
}

function simpleTable(cols, rows) {
  return h("table", { class: "table" },
    h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c.label)))),
    h("tbody", {}, rows.map((r) => h("tr", {}, cols.map((c) => h("td", {}, c.get(r)))))));
}

/**
 * items: [{ name, value, tip?: string[] }] (already sorted)
 * opts: { title, sub, unit, onClick?(item), columns?: [{label, get}] }
 */
export function barList(items, opts = {}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  const host = h("div", { class: "viz-plot hbars" });
  const tt = tooltip(host);
  for (const it of items) {
    const row = h(opts.onClick ? "button" : "div", { class: "hbar-row", type: opts.onClick ? "button" : null, tabindex: opts.onClick ? null : "0", "aria-label": `${it.name}: ${num(it.value)} ${opts.unit || ""}`.trim(), onClick: opts.onClick ? () => opts.onClick(it) : null },
      h("span", { class: "hbar-label" }, it.name),
      h("span", { class: "hbar-track" },
        h("i", { class: "hbar", style: { width: `${Math.max(0.6, (it.value / max) * 82)}%` } }),
        h("span", { class: "hbar-val" }, num(it.value))));
    tt.bind(row, () => [it.name, `${num(it.value)} ${opts.unit || ""}`.trim(), ...(it.tip || [])]);
    host.append(row);
  }
  const cols = opts.columns || [{ label: "Name", get: (r) => r.name }, { label: opts.unit || "Value", get: (r) => num(r.value) }];
  return frame(opts.title, opts.sub, host, simpleTable(cols, items));
}

const niceStep = (max, ticks = 4) => {
  const raw = max / ticks;
  const mag = 10 ** Math.floor(Math.log10(raw || 1));
  return [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw) || mag * 10;
};

/**
 * points: [{ label, values: { [seriesKey]: n }, tip?: string[] }] (oldest first)
 * series: [{ key, label, color: "1" | "2" }] - drawn bottom-up in this order
 */
export function columnChart(points, series, opts = {}) {
  const total = (p) => series.reduce((s, x) => s + (p.values[x.key] || 0), 0);
  const peak = Math.max(1, ...points.map(total));
  const step = niceStep(peak);
  const top = Math.ceil(peak / step) * step;
  const host = h("div", { class: "viz-plot cols" });
  const tt = tooltip(host);
  const grid = h("div", { class: "col-grid", "aria-hidden": "true" });
  for (let v = top; v >= 0; v -= step) grid.append(h("div", { class: "col-tick" }, h("span", {}, num(v))));
  const bands = h("div", { class: "col-bands" });
  const peakIdx = points.findIndex((p) => total(p) === peak);
  const every = Math.ceil(points.length / 12);
  points.forEach((p, i) => {
    const t = total(p);
    const stack = h("div", { class: "col-stack", style: { height: `${(t / top) * 100}%` } },
      [...series].reverse().filter((s) => p.values[s.key]).map((s) => h("i", { class: `cseg s${s.color}`, style: { "flex-grow": String(p.values[s.key]) } })));
    const band = h("div", { class: "col-band", tabindex: "0", "aria-label": `${p.label}: ${series.map((s) => `${s.label} ${p.values[s.key] || 0}`).join(", ")}` },
      h("div", { class: "col-area" }, (i === peakIdx || i === points.length - 1) && t ? h("span", { class: "col-cap", style: { bottom: `${(t / top) * 100}%` } }, num(t)) : null, stack),
      h("span", { class: `col-x ${(points.length - 1 - i) % every === 0 ? "" : "blank"}` }, p.label));
    tt.bind(band, () => [p.label, ...series.map((s) => `${s.label}: ${num(p.values[s.key] || 0)}`), ...(series.length > 1 ? [`Total: ${num(t)}`] : []), ...(p.tip || [])]);
    bands.append(band);
  });
  host.append(grid, bands);
  const legend = series.length > 1 ? h("div", { class: "viz-legend" }, series.map((s) => h("span", {}, h("i", { class: `sw s${s.color}` }), s.label))) : null;
  const cols = [{ label: opts.xLabel || "Period", get: (p) => p.label }, ...series.map((s) => ({ label: s.label, get: (p) => num(p.values[s.key] || 0) })), ...(series.length > 1 ? [{ label: "Total", get: (p) => num(total(p)) }] : [])];
  return frame(opts.title, opts.sub, host, simpleTable(cols, [...points].reverse()), legend);
}
