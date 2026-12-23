// Patch Tuesday screen: pick a month, see zero-days first, charts of what
// was patched, the KBs to install and a ranked list with SSVC decisions.

import { ext, h, icon, put, toast } from "../lib/dom.js";
import { download, getJson, postJson } from "../lib/api.js";
import { fmtDate, num } from "../lib/format.js";
import { envPanel, getEnv, rankedList } from "../lib/rows.js";
import { barList } from "../lib/chart.js";

let S = null;

export function mount(root, ctx, route) {
  S = { root, ctx, abort: null, data: null };
  S.select = h("select", { class: "select", "aria-label": "Release month", onChange: () => load(S.select.value) });
  S.body = h("div");
  root.replaceChildren(
    h("div", { class: "page-head pt-head" },
      h("div", {},
        h("h1", {}, "Patch Tuesday"),
        h("p", {}, "Microsoft's monthly security updates, ranked by real-world threat: zero-days first, then what attackers are most likely to use, and the KB updates to install.")),
      h("label", { class: "row" }, h("span", { class: "faint" }, "Release"), S.select)),
    S.body,
  );
  init(route?.query.get("m"));
}

export function unmount() {
  S?.abort?.abort();
  S = null;
}

async function init(wanted) {
  S.body.replaceChildren(loading("Loading Microsoft's release list…"));
  try {
    const { releases } = await getJson("/api/patch/releases");
    if (!S) return;
    S.select.replaceChildren(...releases.map((r) => h("option", { value: r.id }, `${r.label}${r.monthly ? "" : ` (${fmtDate(r.released)})`}`)));
    const pick = releases.find((r) => r.id === wanted) || releases.find((r) => r.monthly) || releases[0];
    S.select.value = pick.id;
    load(pick.id);
  } catch (err) {
    S?.body.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  }
}

const loading = (text) => h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), text));

async function load(id, keepScroll = false) {
  S.abort?.abort();
  S.abort = new AbortController();
  S.ctx.replace(`#/patch?m=${encodeURIComponent(id)}`);
  if (!keepScroll) S.body.replaceChildren(loading("Reading Microsoft's update guide for this month (about 25 MB - the first load can take 20-40 seconds, then it is instant)…"));
  try {
    const d = await postJson("/api/patch/month", { id, context: getEnv() }, { signal: S.abort.signal });
    if (!S) return;
    S.data = d;
    render(d);
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.body.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  }
}

const sevChip = (s) => (s ? h("span", { class: `chip ${s === "Critical" ? "critical" : s === "Important" ? "high" : "medium"}` }, s) : null);

function msFlags(r) {
  return [
    r.msExploited ? h("span", { class: "chip critical" }, icon("flame", 13), "Exploited (Microsoft)") : null,
    r.kev ? h("span", { class: "chip critical" }, "In CISA KEV") : null,
    r.disclosed ? h("span", { class: "chip high" }, "Publicly disclosed") : null,
    !r.msExploited && /more likely/i.test(r.assessment || "") ? h("span", { class: "chip medium" }, "Exploitation more likely") : null,
  ];
}

function zeroDayCard(r) {
  return h("div", { class: `zd ${r.msExploited || r.kev ? "" : "disclosed"}` },
    h("div", { class: "zd-top" },
      h("button", { class: "cve-link", type: "button", onClick: () => S.ctx.navigate(`#/cve/${r.id}`) }, r.id),
      ...msFlags(r), sevChip(r.severity),
      r.cvss != null ? h("span", { class: "chip" }, `CVSS ${r.cvss.toFixed(1)}`) : null),
    h("b", {}, r.title),
    r.how ? h("p", {}, r.how) : null,
    h("div", { class: "kb-links" },
      r.kbs.slice(0, 4).map((k) => ext(k.url, k.kb, "chip")),
      r.kbCount > 4 ? h("span", { class: "faint small" }, `+${r.kbCount - 4} more KBs`) : null,
      ext(r.url, "Microsoft advisory", "chip info")));
}

function render(d) {
  const s = d.stats;
  const tiles = h("div", { class: "stats" },
    [["Microsoft CVEs", s.total, "info", `${num(s.isNew)} new this month`],
      ["Critical", s.critical, s.critical ? "critical" : "none", "Microsoft rating"],
      ["Exploited zero-days", s.exploited, s.exploited ? "critical" : "none", "Microsoft: Exploited = Yes"],
      ["Publicly disclosed", s.disclosed, s.disclosed ? "high" : "none", "known before the patch"],
      ["In CISA KEV", s.kev, s.kev ? "critical" : "none", "US government list"],
      ["Exploitation more likely", s.moreLikely, s.moreLikely ? "medium" : "none", "Microsoft's assessment"],
    ].map(([label, n, tone, sub]) => h("div", { class: `stat ${tone}` }, h("span", { class: "num" }, num(n)), h("span", { class: "lab" }, label), h("span", { class: "faint small" }, sub))));

  const extra = [
    { label: "Microsoft", cell: (r) => h("div", { class: "row", style: { gap: "4px" } }, sevChip(r.severity), ...msFlags(r).filter(Boolean).slice(0, 1)), csv: (r) => [r.severity, r.msExploited ? "Exploited" : "", r.disclosed ? "Disclosed" : "", r.assessment].filter(Boolean).join(" | ") },
    { label: "Impact", cell: (r) => h("span", { class: "small" }, r.impact || "-"), csv: (r) => r.impact || "" },
  ];

  put(S.body,
    h("div", { class: "row faint small", style: { "margin-bottom": "10px" } },
      icon("calendar", 14), `Released ${fmtDate(d.released)} · last updated by Microsoft ${fmtDate(d.updated)} · `, ext(d.url, "Microsoft release notes")),
    tiles,
    ...d.notes.map((n) => h("div", { class: "notice warn" }, icon("alert"), n)),
    h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("flame"), "Patch first: zero-days", h("span", { class: "count" }, `${d.zeroDays.length}`)),
      d.zeroDays.length
        ? h("div", { class: "zd-list" }, d.zeroDays.map(zeroDayCard))
        : h("p", { class: "muted" }, "No exploited or publicly disclosed vulnerability this month. Start with the Critical and 'Exploitation more likely' ones in the list below.")),
    h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("activity"), "What was patched"),
      h("div", { class: "viz-grid" },
        barList(d.byImpact.map((x) => ({ name: x.name, value: x.count, tip: [`${num(x.critical)} Critical`, `${num(x.exploited)} exploited`] })), {
          title: "By type of impact", sub: "Microsoft CVEs this month", unit: "CVEs",
          columns: [{ label: "Impact", get: (r) => r.name }, { label: "CVEs", get: (r) => num(r.value) }, { label: "Critical", get: (r) => r.tip[0] }, { label: "Exploited", get: (r) => r.tip[1] }],
        }),
        barList(d.byArea.slice(0, 12).map((x) => ({ name: x.name, value: x.count, tip: [`${num(x.critical)} Critical`, `${num(x.exploited)} exploited`] })), {
          title: "Most-patched product areas", sub: "Top 12 - click one to filter the list", unit: "CVEs",
          onClick: (it) => { S.filterBox.value = it.name; S.filterBox.dispatchEvent(new Event("input")); S.list.scrollIntoView({ behavior: "smooth" }); },
        })),
      h("p", { class: "faint small" }, `Microsoft's guide also lists ${num(d.others.total)} CVEs from other vendors this month (${d.others.top.map((o) => `${o.name} ${num(o.count)}`).join(", ")}) - e.g. the Linux kernel in Azure Linux and Chromium in Edge. They are not counted here.`)),
    kbCard(d),
    envPanel(() => load(d.id, true)),
    (S.list = h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("filter"), "Every Microsoft CVE, ranked", h("span", { class: "count" }, `${num(d.rows.length)} CVEs`)),
      rankedList(d.rows, {
        extra,
        exploited: (r) => r.kev || r.msExploited,
        onOpen: (id) => S.ctx.navigate(`#/cve/${id}`),
        toast,
        csvName: `VulnIntel-PatchTuesday-${d.id}.csv`,
        detail: (r) => h("div", { class: "detail-grid" },
          h("div", {}, h("b", {}, "Area: "), r.tag || "-", r.cwe ? ` · ${r.cwe}` : ""),
          r.assessment ? h("div", {}, h("b", {}, "Microsoft's exploitability: "), r.assessment) : null,
          r.how ? h("div", {}, h("b", {}, "How it could be exploited: "), r.how) : null,
          r.products.length ? h("div", {}, h("b", {}, `Affected (${num(r.productCount)}): `), r.products.join(", "), r.productCount > r.products.length ? " …" : "") : null,
          r.kbs.length ? h("div", { class: "kb-links" }, h("b", {}, "Updates: "), r.kbs.map((k) => ext(k.url, `${k.kb}${k.restart === "Yes" ? " · restart" : ""}`, "chip"))) : h("div", {}, h("b", {}, "Updates: "), r.action ? "see the Microsoft advisory" : "none needed - Microsoft fixed it in the cloud service"),
          h("div", {}, ext(r.url, "Open the Microsoft advisory"))),
        onPdf: async () => {
          try {
            const name = await download("/api/patch/pdf", `VulnIntel-PatchTuesday-${d.id}.pdf`, { id: d.id, context: getEnv() });
            toast(`Saved ${name} to your Downloads folder`);
          } catch (err) {
            toast(err.message, "error");
          }
        },
      }))),
  );
  S.filterBox = S.list.querySelector("input[type=search]");
}

function kbCard(d) {
  if (!d.kbs.length) return null;
  return h("section", { class: "card" },
    h("h2", { class: "card-title" }, icon("package"), "Updates to install", h("span", { class: "count" }, "KBs fixing the most CVEs")),
    h("div", { class: "table-wrap" },
      h("table", {},
        h("thead", {}, h("tr", {}, ["KB", "For", "CVEs", "Exploited", "Restart", "Fixed build"].map((t) => h("th", {}, t)))),
        h("tbody", {}, d.kbs.map((k) => h("tr", {},
          h("td", {}, ext(k.url, k.kb)),
          h("td", { class: "small" }, k.areas.join(", ") || k.type, k.more ? h("span", { class: "faint" }, ` +${k.more} more`) : null),
          h("td", {}, num(k.cves)),
          h("td", {}, k.exploited ? h("span", { class: "chip critical" }, num(k.exploited)) : "0"),
          h("td", {}, k.restart || "-"),
          h("td", { class: "mono small" }, k.fixedBuild || "-")))))));
}
