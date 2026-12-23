// Screen: Today's News (#/news?days=1&tag=zeroday)

import { ext, h, icon, toast } from "../lib/dom.js";
import { download, getJson } from "../lib/api.js";
import { fmtDate, fmtDateTime, num, timeAgo } from "../lib/format.js";

const WINDOWS = [[1, "Today"], [3, "3 days"], [7, "7 days"]];
const STAT_ORDER = [
  ["kev", "Newly exploited · KEV", "critical"],
  ["zeroday", "Zero-day", "critical"],
  ["exploited", "Exploited", "critical"],
  ["ransomware", "Ransomware", "high"],
  ["breach", "Breach / leak", "high"],
  ["advisory", "Patches & advisories", "info"],
  ["all", "All items", "none"],
];
const TONE = { zeroday: "critical", exploited: "critical", ransomware: "high", breach: "high", advisory: "info", general: "none" };
const TYPE_LABEL = { government: "Gov", vendor: "Vendor", research: "Research", news: "News" };

let S = null;

export function mount(root, ctx, route) {
  S = { root, ctx, days: 1, tag: "all", q: "", source: "all", data: null, abort: null, timer: null };
  readQuery(route);
  S.head = h("div");
  S.stats = h("div");
  S.filters = h("div");
  S.body = h("div");
  root.append(S.head, S.stats, S.filters, S.body);
  renderHead();
  load(false);
}

export function update(route) {
  if (!S) return;
  const before = S.days;
  readQuery(route);
  renderHead();
  if (S.days !== before || !S.data) load(false);
  else renderAll();
}

export function unmount() {
  S?.abort?.abort();
  clearTimeout(S?.timer);
  S = null;
}

function readQuery(route) {
  const d = Number(route.query.get("days"));
  S.days = [1, 3, 7].includes(d) ? d : 1;
  const tag = route.query.get("tag");
  S.tag = STAT_ORDER.some(([k]) => k === tag) ? tag : "all";
}

function syncHash() {
  const p = new URLSearchParams();
  if (S.days !== 1) p.set("days", String(S.days));
  if (S.tag !== "all") p.set("tag", S.tag);
  const q = p.toString();
  S.ctx.replace(`#/news${q ? `?${q}` : ""}`);
}

/* ---------------------------------------------------------------- head */

function renderHead() {
  const pdfBtn = h("button", { class: "btn primary", type: "button" }, icon("download", 16), "Download PDF");
  pdfBtn.addEventListener("click", async () => {
    pdfBtn.disabled = true;
    pdfBtn.replaceChildren(h("span", { class: "spinner" }), "Preparing PDF…");
    try {
      const p = new URLSearchParams({ days: String(S.days) });
      if (S.tag === "kev") p.set("source", "cisa-kev");
      else if (S.tag !== "all") p.set("tag", S.tag);
      if (S.source !== "all" && S.tag !== "kev") p.set("source", S.source);
      if (S.q.trim()) p.set("q", S.q.trim());
      const name = await download(`/api/news/pdf?${p}`, "VulnIntel-news.pdf");
      toast(`Saved ${name} to your Downloads folder`);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      pdfBtn.disabled = false;
      pdfBtn.replaceChildren(icon("download", 16), "Download PDF");
    }
  });

  S.head.replaceChildren(
    h("div", { class: "news-head" },
      h("div", { class: "grow" },
        h("span", { class: "eyebrow" }, icon("radar", 14), "Live from CISA, vendors and security news"),
        h("h1", { style: { "margin-top": "14px" } }, "Today's security news"),
        h("p", {}, "Zero-days, newly exploited vulnerabilities, ransomware, breaches and vendor advisories - sorted and tagged for you.")),
      h("div", { class: "row" },
        h("div", { class: "seg", role: "group", "aria-label": "Time window" },
          WINDOWS.map(([d, label]) => h("button", {
            type: "button",
            "aria-pressed": String(S.days === d),
            onClick: () => {
              if (S.days === d) return;
              S.days = d;
              syncHash();
              renderHead();
              load(false);
            },
          }, label))),
        h("button", { class: "btn", type: "button", title: "Fetch every feed again now", onClick: () => load(true) }, icon("refresh", 16), "Refresh"),
        pdfBtn,
      ),
    ),
  );
}

/* ---------------------------------------------------------------- load */

async function load(fresh) {
  S.abort?.abort();
  const ac = new AbortController();
  S.abort = ac;
  S.data = null;
  S.stats.replaceChildren(h("div", { class: "stats" }, STAT_ORDER.map(() => h("div", { class: "skel", style: { height: "76px" } }))));
  S.filters.replaceChildren();
  S.body.replaceChildren(
    h("div", { class: "row faint", style: { "margin-bottom": "12px" } }, h("span", { class: "spinner" }), "Reading CISA KEV and 12 security feeds…"),
    h("div", { class: "feed" }, [1, 2, 3, 4].map(() => h("div", { class: "skel", style: { height: "112px" } }))),
  );
  try {
    const data = await getJson(`/api/news?days=${S.days}${fresh ? "&fresh=1" : ""}`, { signal: ac.signal });
    if (!S || ac.signal.aborted) return;
    S.data = data;
    if (S.source !== "all" && !data.sources.some((s) => s.id === S.source)) S.source = "all";
    renderAll();
    if (fresh) toast("News refreshed");
  } catch (err) {
    if (err.name === "AbortError" || !S || ac.signal.aborted) return;
    S.stats.replaceChildren();
    S.body.replaceChildren(h("div", { class: "card empty" }, icon("alert", 34), h("p", {}, `News could not be loaded: ${err.message}`),
      h("button", { class: "btn", type: "button", onClick: () => load(true) }, icon("refresh", 16), "Try again")));
  }
}

function renderAll() {
  renderStats();
  renderFilters();
  renderBody();
}

/* --------------------------------------------------------------- stats */

function renderStats() {
  const c = S.data.counts;
  S.stats.replaceChildren(
    h("div", { class: "stats" },
      STAT_ORDER.map(([key, label, tone]) =>
        h("button", {
          class: `stat ${tone}`,
          type: "button",
          "aria-pressed": String(S.tag === key),
          onClick: () => {
            S.tag = S.tag === key ? "all" : key;
            syncHash();
            renderStats();
            renderBody();
          },
        }, h("span", { class: "num" }, num(c[key] ?? 0)), h("span", { class: "lab" }, label))),
    ),
  );
}

/* ------------------------------------------------------------- filters */

function renderFilters() {
  const input = h("input", { class: "input", type: "search", value: S.q, placeholder: "Filter by word, product or CVE (e.g. Fortinet, ransomware, CVE-2026)", "aria-label": "Filter news", "data-autofocus": true });
  input.addEventListener("input", () => {
    clearTimeout(S.timer);
    S.timer = setTimeout(() => {
      S.q = input.value;
      renderBody();
    }, 150);
  });
  const select = h("select", { class: "select", "aria-label": "Source" },
    h("option", { value: "all" }, "All sources"),
    S.data.sources.filter((s) => s.count > 0).map((s) => h("option", { value: s.id }, `${s.name} (${s.count})`)),
  );
  select.value = S.source;
  select.addEventListener("change", () => {
    S.source = select.value;
    renderBody();
  });
  S.countEl = h("span", { class: "faint" });
  S.filters.replaceChildren(h("div", { class: "filters" }, icon("search", 17), input, select, S.countEl));
}

/* ---------------------------------------------------------------- body */

function filtered() {
  const words = S.q.toLowerCase().trim();
  const ok = (it) =>
    (S.tag === "all" || (S.tag === "kev" ? it.source.id === "cisa-kev" : it.tags.includes(S.tag))) &&
    (S.source === "all" || it.source.id === S.source) &&
    (!words || `${it.title} ${it.summary} ${it.source.name} ${it.cves.join(" ")}`.toLowerCase().includes(words));
  return { kev: S.data.kevItems.filter(ok), items: S.data.items.filter(ok) };
}

function renderBody() {
  const d = S.data;
  const { kev, items } = filtered();
  if (S.countEl) S.countEl.textContent = `${kev.length + items.length} shown`;
  const parts = [];

  if (kev.length) {
    parts.push(h("section", { class: "card", style: { "margin-bottom": "16px" } },
      h("h2", { class: "card-title" }, icon("flame"), "Newly exploited - added to CISA KEV", h("span", { class: "count" }, `${kev.length}`)),
      h("div", { class: "kev-strip" }, kev.map(kevCard))));
  } else if ((S.tag === "all" || S.tag === "kev" || S.tag === "exploited") && d.kevMeta) {
    parts.push(h("div", { class: "notice", style: { "margin-bottom": "16px" } }, icon("info"),
      h("div", {}, `No new CVEs on CISA's exploited list in this window. Last addition: ${fmtDate(d.kevMeta.latestDateAdded)} (catalog ${d.kevMeta.catalogVersion}, ${num(d.kevMeta.count)} CVEs). `,
        S.days < 7 ? h("button", { class: "btn small", type: "button", onClick: () => { S.days = 7; syncHash(); renderHead(); load(false); } }, "Show 7 days") : null)));
  }

  if (S.tag !== "kev") {
    if (items.length) parts.push(h("div", { class: "feed" }, items.map(itemCard)));
    else if (!kev.length) {
      parts.push(h("div", { class: "card empty" }, icon("radar", 34),
        h("p", {}, "Nothing matches in this window."),
        h("p", { class: "faint" }, S.days < 7 ? "Try 3 or 7 days, another category, or clear the filter." : "Try another category or clear the filter.")));
    }
  }

  parts.push(sourceLine(d));
  S.body.replaceChildren(...parts);
}

function kevCard(it) {
  const k = it.kev;
  return h("article", { class: "kev-card" },
    h("div", { class: "row" },
      h("button", { class: "cve-chip kev", type: "button", title: "Open the full CVE report", onClick: () => S.ctx.navigate(`#/cve/${it.cves[0]}`) }, it.cves[0]),
      k.ransomware ? h("span", { class: "chip critical" }, icon("lock", 12), "Ransomware") : null,
      h("span", { class: "grow" }),
      h("span", { class: "faint" }, `added ${fmtDate(it.date.slice(0, 10))}`)),
    h("h3", {}, k.name),
    h("p", {}, it.summary),
    h("div", { class: "row faint" },
      h("span", {}, `${k.vendor} · ${k.product}`),
      h("span", { class: "grow" }),
      k.dueDate ? h("span", {}, `fix by ${fmtDate(k.dueDate)}`) : null),
    h("div", { class: "row" },
      h("button", { class: "btn small", type: "button", onClick: () => S.ctx.navigate(`#/cve/${it.cves[0]}`) }, icon("search", 14), "Full report"),
      ext(it.link, h("span", { class: "btn small ghost" }, icon("external", 14), "CISA"), "")),
  );
}

function itemCard(it) {
  const tone = TONE[it.tags[0]] || "none";
  return h("article", { class: `item ${tone}` },
    h("div", { class: "meta" },
      h("span", { class: "src" }, it.source.name, h("span", { class: `src-type ${it.source.type}` }, TYPE_LABEL[it.source.type] || it.source.type)),
      h("span", { title: fmtDateTime(it.date) }, icon("clock", 13), " ", timeAgo(it.date)),
      h("span", { class: "grow" }),
      it.tags.filter((t) => t !== "general").map((t) => h("span", { class: `chip ${TONE[t]}` }, S.data.tags[t]?.label || t)),
    ),
    h("h3", {}, ext(it.link, it.title, "")),
    it.summary ? h("p", {}, it.summary) : null,
    it.cves.length
      ? h("div", { class: "row" }, it.cves.slice(0, 8).map((c) =>
          h("button", { class: `cve-chip ${it.kevCves.includes(c) ? "kev" : ""}`, type: "button", title: it.kevCves.includes(c) ? "On CISA's exploited list - open report" : "Open report", onClick: () => S.ctx.navigate(`#/cve/${c}`) }, c)),
          it.cves.length > 8 ? h("span", { class: "faint" }, `+${it.cves.length - 8} more`) : null)
      : null,
  );
}

function sourceLine(d) {
  const okCount = d.sources.filter((s) => s.ok).length;
  const bad = d.sources.filter((s) => !s.ok);
  return h("div", { class: "notice", style: { "margin-top": "18px" } },
    h("span", { class: `status-dot ${bad.length ? "bad" : "ok"}`, style: { "margin-top": "7px" } }),
    h("div", { class: "faint" },
      `${okCount} of ${d.sources.length} sources answered · gathered ${timeAgo(d.generatedAt)} · categories are assigned automatically from the words used.`,
      bad.length ? h("div", {}, `Not answering: ${bad.map((b) => `${b.name} (${b.error})`).join(", ")}`) : null),
  );
}
