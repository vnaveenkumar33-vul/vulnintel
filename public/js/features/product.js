// Product / version check screen: search NVD's product dictionary, pick a
// product, type the version, see every CVE that affects it + upgrade target.

import { h, icon, toast } from "../lib/dom.js";
import { download, getJson, postJson } from "../lib/api.js";
import { num } from "../lib/format.js";
import { envPanel, getEnv, rankedList } from "../lib/rows.js";

let S = null;

export function mount(root, ctx, route) {
  S = { root, ctx, product: null, abort: null, data: null };
  S.list = h("div");
  S.picked = h("div");
  S.results = h("div");
  S.q = h("input", { class: "input", type: "search", placeholder: "Product name, e.g. tomcat, fortios, exchange server, openssl", "data-autofocus": "", "aria-label": "Product name",
    onKeydown: (e) => { if (e.key === "Enter") search(); } });
  root.replaceChildren(
    h("div", { class: "page-head" },
      h("h1", {}, "Product / version check"),
      h("p", {}, "Is your version affected? Pick the product from NVD's dictionary, type the version you run, and see every CVE that really includes that version - exploited ones first - and the version to upgrade to.")),
    h("section", { class: "card" },
      h("div", { class: "row" }, S.q, h("button", { class: "btn primary", type: "button", onClick: search }, icon("search", 16), "Find product")),
      S.list, S.picked),
    envPanel(() => { if (S?.data) check(); }),
    S.results,
  );
  const cpe = route?.query.get("cpe");
  const v = route?.query.get("v");
  if (cpe && v) {
    S.product = { cpe, title: route.query.get("t") || cpe };
    showPicked(v);
    check();
  }
}

export function unmount() {
  S?.abort?.abort();
  S = null;
}

async function search() {
  const q = S.q.value.trim();
  if (q.length < 2) return toast("Type at least 2 letters.", "error");
  S.list.replaceChildren(h("div", { class: "row faint", style: { "margin-top": "12px" } }, h("span", { class: "spinner" }), "Searching NVD's product dictionary…"));
  try {
    const r = await getJson(`/api/product/search?q=${encodeURIComponent(q)}`);
    if (!r.products.length) {
      S.list.replaceChildren(h("p", { class: "muted" }, "No product found. Try a shorter name (e.g. \"tomcat\" instead of \"Apache Tomcat Server\")."));
      return;
    }
    S.list.replaceChildren(
      h("div", { class: "sub-title" }, `Pick the product (${r.products.length} found${r.partial ? ", best matches" : ""})`),
      h("div", { class: "prod-grid" }, r.products.map((p) =>
        h("button", { class: "prod", type: "button", onClick: () => { S.product = p; S.list.replaceChildren(); showPicked(""); } },
          h("div", { class: "row" }, h("b", {}, p.title), h("span", { class: "chip" }, p.kind)),
          h("span", { class: "mono faint small" }, p.cpe),
          p.examples.length ? h("span", { class: "faint small" }, `Versions in NVD include: ${p.examples.slice(0, 5).join(", ")}`) : null))));
  } catch (err) {
    S.list.replaceChildren(h("div", { class: "notice warn", style: { "margin-top": "12px" } }, icon("alert"), err.message));
  }
}

function showPicked(v) {
  const p = S.product;
  S.ver = h("input", { class: "input ver-in", type: "text", value: v, placeholder: "Version, e.g. 9.0.80", "aria-label": "Version", list: "ver-list", onKeydown: (e) => { if (e.key === "Enter") check(); } });
  S.picked.replaceChildren(
    h("div", { class: "picked" },
      icon("box", 20),
      h("div", { class: "grow" }, h("b", {}, p.title), h("div", { class: "mono faint small" }, p.cpe)),
      S.ver,
      h("datalist", { id: "ver-list" }, (p.examples || []).map((x) => h("option", { value: x }))),
      h("button", { class: "btn primary", type: "button", onClick: check }, icon("zap", 16), "Check version")));
  setTimeout(() => S?.ver?.focus(), 0);
}

async function check() {
  if (!S.product) return;
  const version = S.ver.value.trim();
  if (!version) return toast("Type the version you run.", "error");
  S.abort?.abort();
  S.abort = new AbortController();
  S.ctx.replace(`#/product?cpe=${encodeURIComponent(S.product.cpe)}&v=${encodeURIComponent(version)}&t=${encodeURIComponent(S.product.title || "")}`);
  S.results.replaceChildren(h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), "Asking NVD for every CVE that matches this version… (NVD's free limit can make this take up to 30 seconds)")));
  try {
    const d = await postJson("/api/product/check", { cpe: S.product.cpe, version, context: getEnv() }, { signal: S.abort.signal });
    if (!S) return;
    S.data = d;
    render(d);
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  }
}

const matchCol = {
  label: "Why it matches",
  cell: (r) => h("div", {}, h("span", { class: "small" }, r.match.text), r.match.fixed ? h("div", { class: "row-sub ok-text" }, `fixed in ${r.match.fixed}`) : r.match.afterIncl ? h("div", { class: "row-sub ok-text" }, `fixed after ${r.match.afterIncl}`) : null),
  csv: (r) => `${r.match.text}${r.match.fixed ? ` | fixed in ${r.match.fixed}` : ""}`,
};

function render(d) {
  const name = `${d.vendor} ${d.product} ${d.version}`;
  const up = d.upgrade;
  const parts = [];
  if (d.rows.length && (up.to || up.after)) {
    parts.push(h("div", { class: `verdict ${d.rows.some((r) => r.kev) ? "active" : "poc"}` },
      h("div", { class: "v-icon" }, icon("wrench", 22)),
      h("div", {},
        h("h2", {}, `Upgrade to ${up.to ? `${up.to} or later` : `a version later than ${up.after}`}`),
        h("p", {}, `Fixes the ${up.covers} CVE${up.covers === 1 ? "" : "s"} that NVD lists with a version range.${up.noFix ? ` ${up.noFix} CVE${up.noFix === 1 ? " has" : "s have"} no fixed version in NVD - check the vendor advisory.` : ""} Confirm with the vendor's release notes.`),
        up.branch ? h("p", {}, h("b", {}, `Staying on ${up.branch.branch}? `), `Upgrade to ${up.branch.to} - fixes ${up.branch.covers}; ${up.branch.other} need a newer branch.`) : null)));
  } else if (d.rows.length) {
    parts.push(h("div", { class: "notice warn" }, icon("alert"), "NVD gives no fixed version for these CVEs - check the vendor's advisories."));
  } else {
    parts.push(h("div", { class: "verdict none" }, h("div", { class: "v-icon" }, icon("check", 22)),
      h("div", {}, h("h2", {}, "No CVE includes this exact version"), h("p", {}, "NVD's version data lists no vulnerability for this version. Check the version is typed the way the vendor writes it."))));
  }
  for (const n of d.notes) parts.push(h("div", { class: "notice warn" }, icon("alert"), n));
  if (d.rows.length) {
    parts.push(h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("box"), `CVEs affecting ${name}`, h("span", { class: "count" }, `${num(d.rows.length)} of ${num(d.nvdTotal)} NVD results`)),
      rankedList(d.rows, {
        extra: [matchCol],
        onOpen: (id) => S.ctx.navigate(`#/cve/${id}`),
        toast,
        csvName: `VulnIntel-${d.product}-${d.version}.csv`,
        onPdf: async () => {
          try {
            const file = await download("/api/product/pdf", "VulnIntel-product.pdf", { cpe: d.cpe, version: d.version, context: getEnv() });
            toast(`Saved ${file} to your Downloads folder`);
          } catch (err) {
            toast(err.message, "error");
          }
        },
      })));
  }
  if (d.possible.length) {
    parts.push(h("details", { class: "card more-card" },
      h("summary", {}, icon("info", 16), `Possible matches - NVD lists every version (${d.possible.length})`),
      h("p", { class: "faint" }, "These CVEs have no version limit in NVD, so every version matches. They are often old or very broad entries: read the description before acting."),
      rankedList(d.possible, { onOpen: (id) => S.ctx.navigate(`#/cve/${id}`), toast, csvName: `VulnIntel-${d.product}-${d.version}-possible.csv` })));
  }
  if (d.excluded.length) {
    parts.push(h("details", { class: "card more-card" },
      h("summary", {}, icon("filter", 16), `Filtered out as not affected (${d.excluded.length})`),
      h("p", { class: "faint" }, `NVD's broad search returned these too, but none of their version ranges includes ${d.version}. VulnIntel checks the ranges itself to remove these false positives.`),
      h("div", { class: "row" }, d.excluded.map((x) => h("button", { class: `cve-chip ${x.kev ? "kev" : ""}`, type: "button", title: x.title, onClick: () => S.ctx.navigate(`#/cve/${x.id}`) }, x.id)))));
  }
  S.results.replaceChildren(...parts);
}
