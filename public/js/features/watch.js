// Early warning screen: EPSS movers (this week's jumps) + CISA KEV trends.

import { h, icon, put, toast } from "../lib/dom.js";
import { download, getJson, saveText } from "../lib/api.js";
import { epssPct, fmtDate, num, pct } from "../lib/format.js";
import { barList, columnChart } from "../lib/chart.js";

let S = null;

export function mount(root, ctx) {
  S = { root, ctx, hideKev: false };
  S.tiles = h("div", { class: "stats" });
  S.epss = h("section", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), "Comparing today's EPSS file with last week's (about 300,000 CVEs each - the first load takes 10-30 seconds)…"));
  S.kev = h("div", {}, h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), "Loading CISA KEV…")));
  const pdfBtn = h("button", { class: "btn primary", type: "button" }, icon("download", 16), "Download PDF");
  pdfBtn.addEventListener("click", async () => {
    pdfBtn.disabled = true;
    try {
      const name = await download("/api/watch/pdf", "VulnIntel-EarlyWarning.pdf");
      toast(`Saved ${name} to your Downloads folder`);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      pdfBtn.disabled = false;
    }
  });
  root.replaceChildren(
    h("div", { class: "page-head pt-head" },
      h("div", {},
        h("h1", {}, "Early warning"),
        h("p", {}, "Spot trouble before the headlines: CVEs whose exploit chance (EPSS) jumped this week - especially ones not yet on CISA's exploited list - and what CISA has been adding.")),
      pdfBtn),
    S.tiles, S.epss, S.kev,
  );
  S.state = { epss: null, kev: null };
  loadEpss();
  loadKev();
}

export function unmount() {
  S = null;
}

function tiles() {
  const e = S.state.epss;
  const k = S.state.kev;
  const t = (label, n, tone, sub) => h("div", { class: `stat ${tone}` }, h("span", { class: "num" }, n), h("span", { class: "lab" }, label), sub ? h("span", { class: "faint small" }, sub) : null);
  put(S.tiles,
    e ? t("EPSS jumps (7 days)", num(e.counts.rising), "info", "up 5+ percentage points") : null,
    e ? t("Rising, not in KEV", num(e.counts.notInKev), e.counts.notInKev ? "high" : "none", "of the top 60 movers") : null,
    e ? t("New in top 1%", num(e.counts.newTop1), e.counts.newTop1 ? "medium" : "none", "most likely to be exploited") : null,
    k ? t("KEV added (30 days)", num(k.stats.last30), k.stats.last30 ? "critical" : "none", `about ${num(k.stats.perMonth)} a month`) : null,
    k ? t("KEV due in 21 days", num(k.stats.dueSoon), k.stats.dueSoon ? "high" : "none", "US federal deadlines") : null,
    k ? t("Ransomware share", pct(k.stats.ransomShare12, 0), "none", "of KEV adds, last 12 months") : null,
  );
}

async function loadEpss() {
  try {
    const d = await getJson("/api/watch/epss");
    if (!S) return;
    S.state.epss = d;
    tiles();
    renderEpss();
  } catch (err) {
    S?.epss.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), `EPSS movers: ${err.message}`));
  }
}

async function loadKev() {
  try {
    const d = await getJson("/api/watch/kev");
    if (!S) return;
    S.state.kev = d;
    tiles();
    renderKev(d);
  } catch (err) {
    S?.kev.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), `CISA KEV: ${err.message}`));
  }
}

const cveBtn = (id) => h("button", { class: "cve-link", type: "button", onClick: () => S.ctx.navigate(`#/cve/${id}`) }, id);

function renderEpss() {
  const d = S.state.epss;
  const body = h("tbody");
  const more = h("div", { class: "row", style: { "justify-content": "center", "margin-top": "10px" } });
  let showAll = false;
  const draw = () => {
    const all = d.movers.filter((m) => !S.hideKev || !m.kev);
    const list = showAll ? all : all.slice(0, 20);
    more.replaceChildren(all.length > list.length ? h("button", { class: "btn small", type: "button", onClick: () => { showAll = true; draw(); } }, `Show all ${all.length}`) : "");
    body.replaceChildren(...list.map((m) => h("tr", {},
      h("td", {}, cveBtn(m.id), m.isNew ? h("div", { class: "row-sub" }, "new this week") : null),
      h("td", {}, h("div", { class: "small" }, m.title || "-"), m.product ? h("div", { class: "row-sub" }, m.product) : null),
      h("td", { class: "nowrap" }, h("span", { class: "faint" }, m.before == null ? "new" : epssPct(m.before)), " → ", h("b", {}, epssPct(m.now)), h("div", { class: "row-sub" }, `+${(m.delta * 100).toFixed(1)} points · top ${Math.max(0.1, (1 - m.pctNow) * 100).toFixed(1)}%`)),
      h("td", {}, m.kev ? h("span", { class: "chip critical" }, icon("flame", 13), m.ransomware ? "KEV + ransomware" : "In KEV") : h("span", { class: "chip high" }, "Not yet")),
      h("td", {}, m.tool ? h("span", { class: "chip high" }, "Attack tool") : m.poc ? h("span", { class: "chip medium" }, `${m.poc} PoC`) : m.scanner ? h("span", { class: "chip" }, "Scanner check") : h("span", { class: "faint" }, "-")),
      h("td", {}, m.cvss != null ? h("span", { class: `chip ${m.level}` }, m.cvss.toFixed(1)) : h("span", { class: "faint" }, "-")))));
  };
  const hide = h("button", { class: "btn small", type: "button", "aria-pressed": "false", onClick: () => {
    S.hideKev = !S.hideKev;
    hide.setAttribute("aria-pressed", String(S.hideKev));
    hide.classList.toggle("on", S.hideKev);
    draw();
  } }, icon("filter", 14), `Only ones not in KEV yet (${d.counts.notInKev})`);
  const csv = h("button", { class: "btn small", type: "button", onClick: () => {
    const head = "CVE,Title,Product,EPSS before,EPSS now,Change (points),Percentile now,In CISA KEV,Ransomware,Metasploit modules,Exploit-DB PoCs,CVSS";
    const q = (v) => `"${String(v ?? "").replace(/"/g, '""').replace(/^([=+\-@\t\r])/, "'$1")}"`;
    const lines = d.movers.map((m) => [m.id, m.title, m.product, m.before ?? "", m.now, (m.delta * 100).toFixed(2), m.pctNow, m.kev ? "Yes" : "No", m.ransomware ? "Known" : "", m.tool, m.poc, m.cvss ?? ""].map(q).join(","));
    const name = `VulnIntel-EPSS-movers-${d.date}.csv`;
    saveText([head, ...lines].join("\r\n"), name);
    toast(`Saved ${name} to Downloads`);
  } }, icon("file", 14), "Excel (CSV)");
  draw();
  S.epss.replaceChildren(
    h("h2", { class: "card-title" }, icon("trend"), "Rising fast: exploit chance jumped this week", h("span", { class: "count" }, `${fmtDate(d.baseDate)} → ${fmtDate(d.date)}`)),
    h("p", { class: "faint" }, `EPSS (FIRST.org) estimates the chance a CVE is exploited in the next 30 days. A big jump usually means new exploit code, mass scanning or news. VulnIntel compared all ${num(d.total)} CVEs and shows the top ${d.movers.length} risers.`),
    ...d.notes.map((n) => h("div", { class: "notice warn" }, icon("alert"), n)),
    h("div", { class: "row", style: { "margin-bottom": "10px" } }, hide, csv),
    h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["CVE", "Title / product", "EPSS last week → now", "Exploited", "Exploit", "CVSS"].map((t) => h("th", {}, t)))),
      body)),
    more,
  );
}

function kevList(title, ico, rows, dateKey, dateLabel, empty) {
  return h("section", { class: "card" },
    h("h2", { class: "card-title" }, icon(ico), title, h("span", { class: "count" }, num(rows.length))),
    rows.length
      ? h("div", { class: "table-wrap viz-table" }, h("table", {},
          h("thead", {}, h("tr", {}, ["CVE", "Vulnerability", dateLabel].map((t) => h("th", {}, t)))),
          h("tbody", {}, rows.map((r) => h("tr", {},
            h("td", {}, cveBtn(r.id), r.ransomware ? h("div", {}, h("span", { class: "chip critical" }, "Ransomware")) : null),
            h("td", {}, h("div", { class: "small" }, r.name), h("div", { class: "row-sub" }, `${r.vendor} ${r.product}`)),
            h("td", { class: "nowrap" }, fmtDate(r[dateKey])))))))
      : h("p", { class: "muted" }, empty));
}

function renderKev(k) {
  S.kev.replaceChildren(
    h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("activity"), "CISA KEV trends", h("span", { class: "count" }, `${num(k.total)} in the catalog · v${k.catalogVersion}`)),
      h("div", { class: "viz-grid" },
        columnChart(k.months.map((m) => ({ label: m.label, values: { other: m.other, ransomware: m.ransomware } })),
          [{ key: "other", label: "Other", color: "1" }, { key: "ransomware", label: "Known ransomware use", color: "2" }],
          { title: "Added to KEV per month", sub: "Last 24 months", xLabel: "Month" }),
        barList(k.vendors.map((v) => ({ name: v.name, value: v.count, tip: [`${num(v.ransomware)} with known ransomware use`, ...v.products] })), {
          title: "Most-added vendors", sub: "Last 12 months", unit: "CVEs added",
          columns: [{ label: "Vendor", get: (r) => r.name }, { label: "Added", get: (r) => num(r.value) }, { label: "Ransomware", get: (r) => r.tip[0] }, { label: "Top products", get: (r) => r.tip.slice(1).join(", ") }],
        }))),
    h("div", { class: "viz-grid" },
      kevList("Added in the last 30 days", "clock", k.recent, "dateAdded", "Added", "Nothing added in the last 30 days."),
      kevList("US federal due dates (next 21 days)", "calendar", k.dueSoon, "dueDate", "Due", "No due dates in the next 21 days.")),
  );
}
