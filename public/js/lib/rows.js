// Shared screen parts for ranked CVE lists (Triage, Product check, SBOM,
// Exposure): "Your environment" panel, decision tiles, filters, the ranked
// table with expandable rows, CSV export, progress bar.

import { h, icon } from "./dom.js";
import { daysFromNow, epssPct, fmtDate, num } from "./format.js";
import { saveText } from "./api.js";

export const DEC = {
  act: ["Act", "critical", "Fix now, top priority"],
  attend: ["Attend", "high", "Fix sooner than normal"],
  trackstar: ["Track*", "medium", "Normal cycle, watch closely"],
  track: ["Track", "low", "Normal patch cycle"],
};

/* ------------------------------------------------ your environment */

// Kept in memory for this browser tab only (nothing is saved).
let ENV = { mission: "support", wellbeing: "minimal", internet: "mixed", sla: { act: 7, attend: 30, trackstar: 90, track: 180 } };
export const getEnv = () => JSON.parse(JSON.stringify(ENV));

const ENV_Q = [
  ["mission", "How important are these systems?", [["minimal", "Minimal"], ["support", "Supports the business"], ["essential", "Essential"]]],
  ["wellbeing", "If attacked, how bad is the harm to people?", [["minimal", "Minimal"], ["material", "Material (money, privacy, safety)"], ["irreversible", "Irreversible"]]],
  ["internet", "Are they reachable from the internet?", [["yes", "Yes"], ["no", "No, internal"], ["mixed", "Mixed / not sure"]]],
];

export function envPanel(onChange) {
  const segs = ENV_Q.map(([key, q, opts]) => {
    const btns = opts.map(([v, label]) => h("button", { type: "button", "aria-pressed": String(ENV[key] === v), onClick: () => set(key, v) }, label));
    const set = (k, v) => {
      ENV[k] = v;
      btns.forEach((b, i) => b.setAttribute("aria-pressed", String(opts[i][0] === v)));
      onChange?.(getEnv());
    };
    return h("div", { class: "env-q" }, h("div", { class: "env-label" }, q), h("div", { class: "seg wrap" }, btns));
  });
  const sla = Object.keys(DEC).map((k) =>
    h("label", { class: "sla" },
      h("span", { class: `chip ${DEC[k][1]}` }, DEC[k][0]),
      h("input", { class: "input num-in", type: "number", min: "1", max: "365", value: String(ENV.sla[k]), "aria-label": `${DEC[k][0]} fix-by days`,
        onChange: (e) => {
          const n = Math.round(Number(e.target.value));
          if (n >= 1 && n <= 365) {
            ENV.sla[k] = n;
            onChange?.(getEnv());
          } else e.target.value = String(ENV.sla[k]);
        } }),
      h("span", { class: "faint" }, "days")));
  return h("section", { class: "card env" },
    h("h2", { class: "card-title" }, icon("sliders"), "Your environment",
      h("span", { class: "count" }, "CISA SSVC")),
    h("p", { class: "faint", style: { "margin-top": 0 } }, "These answers set CISA's \"Mission & Well-being\" input. Exploitation, automation and impact come from the data for each CVE."),
    h("div", { class: "env-grid" }, segs),
    h("details", { class: "more" }, h("summary", {}, "Fix-by policy (days)"),
      h("div", { class: "sla-row" }, sla),
      h("p", { class: "faint" }, "Internet-facing: Act and Attend deadlines are halved. A sooner CISA KEV due date always wins.")),
  );
}

/* ------------------------------------------------------- progress */

export function progressBar() {
  const fill = h("div", { class: "prog-fill" });
  const label = h("div", { class: "prog-label" }, "Starting…");
  const el = h("div", { class: "prog", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100" }, h("div", { class: "prog-track" }, fill), label);
  return {
    el,
    set(done, total, text) {
      const p = total ? Math.round((done / total) * 100) : 0;
      fill.style.setProperty("width", `${p}%`);
      el.setAttribute("aria-valuenow", String(p));
      label.textContent = text || `${num(done)} of ${num(total)}`;
    },
  };
}

/* --------------------------------------------------- ranked list */

const csvCell = (v) => {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function rowsToCsv(rows, extra = []) {
  const head = ["Decision", "CVE", "Title / product", "Score", "CVSS", "EPSS", "EPSS percentile", "CISA KEV", "KEV added", "KEV due", "Ransomware", "Metasploit modules", "Exploit-DB PoCs", "Nuclei check", "Threat groups", "Fix by", "Fix-by reason", "Why", ...extra.map((e) => e.label)];
  const lines = [head.map(csvCell).join(",")];
  for (const r of rows) {
    lines.push([
      r.label, r.id, r.title || r.product || "", r.score, r.cvss ?? (r.level && r.level !== "none" ? r.level : ""), r.epss ?? "", r.epssPercentile ?? "",
      r.kev ? "Yes" : "No", r.kevDate || "", r.kevDue || "", r.ransomware ? "Known" : "", r.tool, r.poc, r.scanner ? "Yes" : "", r.actors,
      r.fixBy || "", r.fixReason || "", r.why || "", ...extra.map((e) => e.csv(r)),
    ].map(csvCell).join(","));
  }
  return lines.join("\r\n");
}

/**
 * @param {object[]} rows  ranked rows from the server
 * @param {{ extra?: {label:string, cell:(r)=>any, csv:(r)=>string}[], detail?: (r)=>any, onOpen:(id)=>void, csvName:string, onPdf?:()=>Promise<void> }} opts
 */
export function rankedList(rows, opts) {
  const extra = opts.extra || [];
  const st = { decision: "all", q: "", kevOnly: false, limit: 200 };
  const counts = { all: rows.length, act: 0, attend: 0, trackstar: 0, track: 0 };
  for (const r of rows) if (counts[r.decision] !== undefined) counts[r.decision]++;
  const isExp = opts.exploited || ((r) => r.kev);
  const kevCount = rows.filter(isExp).length;

  const tiles = h("div", { class: "stats" });
  const body = h("tbody");
  const more = h("div");
  const shown = h("span", { class: "faint" });

  const tile = (key, label, tone, n, sub) => h("button", { class: `stat ${tone}`, type: "button", "aria-pressed": String(st.decision === key), onClick: () => { st.decision = st.decision === key && key !== "all" ? "all" : key; st.limit = 200; draw(); } },
    h("span", { class: "num" }, num(n)), h("span", { class: "lab" }, label), sub ? h("span", { class: "faint small" }, sub) : null);

  const search = h("input", { class: "input", type: "search", placeholder: "Filter: CVE, product, host…", "aria-label": "Filter the list", onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); st.limit = 200; draw(); } });
  const kevBtn = h("button", { class: "btn small", type: "button", "aria-pressed": "false", onClick: () => { st.kevOnly = !st.kevOnly; kevBtn.setAttribute("aria-pressed", String(st.kevOnly)); kevBtn.classList.toggle("on", st.kevOnly); st.limit = 200; draw(); } }, icon("flame", 14), `Exploited only (${kevCount})`);
  const csvBtn = h("button", { class: "btn small", type: "button", onClick: () => { saveText(rowsToCsv(filtered(), extra), opts.csvName); opts.toast?.(`Saved ${opts.csvName} to Downloads`); } }, icon("file", 14), "Excel (CSV)");
  const pdfBtn = opts.onPdf ? h("button", { class: "btn small primary", type: "button" }, icon("download", 14), "Download PDF") : null;
  pdfBtn?.addEventListener("click", async () => {
    pdfBtn.disabled = true;
    pdfBtn.replaceChildren(h("span", { class: "spinner" }), "Preparing PDF…");
    try {
      await opts.onPdf();
    } finally {
      pdfBtn.disabled = false;
      pdfBtn.replaceChildren(icon("download", 14), "Download PDF");
    }
  });

  function filtered() {
    return rows.filter((r) => (st.decision === "all" || r.decision === st.decision) && (!st.kevOnly || isExp(r))
      && (!st.q || [r.id, r.title, r.product, ...(extra.map((e) => e.csv(r)))].join(" ").toLowerCase().includes(st.q)));
  }

  function draw() {
    tiles.replaceChildren(
      tile("all", "All CVEs", "none", counts.all),
      ...Object.entries(DEC).map(([k, [label, tone, sub]]) => tile(k, label, tone, counts[k], sub)),
    );
    const list = filtered();
    shown.textContent = `${num(Math.min(list.length, st.limit))} of ${num(list.length)} shown`;
    body.replaceChildren(...list.slice(0, st.limit).flatMap((r) => rowEl(r)));
    more.replaceChildren(list.length > st.limit
      ? h("button", { class: "btn", type: "button", onClick: () => { st.limit += 300; draw(); } }, `Show ${num(Math.min(300, list.length - st.limit))} more`)
      : "");
    if (!list.length) body.replaceChildren(h("tr", {}, h("td", { colspan: String(10 + extra.length), class: "muted" }, "Nothing matches the filter.")));
  }

  function rowEl(r) {
    const detailRow = h("tr", { class: "detail-row", hidden: true }, h("td", { colspan: String(10 + extra.length) }, ""));
    const toggle = h("button", { class: "row-toggle", type: "button", "aria-expanded": "false", "aria-label": `Details for ${r.id}`, onClick: () => {
      const open = detailRow.hidden;
      detailRow.hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
      if (open && !detailRow.dataset.filled) {
        detailRow.dataset.filled = "1";
        detailRow.firstChild.replaceChildren(detailBox(r, opts.detail));
      }
    } }, icon("arrowLeft", 14));
    const left = daysFromNow(r.fixBy);
    const tr = h("tr", { class: `rank-row ${r.tone || ""}` },
      h("td", {}, toggle),
      h("td", {}, r.label ? h("span", { class: `chip ${r.tone}`, title: r.why }, r.label) : "-"),
      h("td", {}, h("button", { class: "cve-link", type: "button", title: "Open the full CVE report", onClick: () => opts.onOpen(r.id) }, r.id),
        r.title || r.product ? h("div", { class: "row-sub" }, r.title || r.product) : null),
      h("td", {}, h("div", { class: "score" }, h("b", {}, String(r.score)), h("span", { class: "score-bar" }, h("i", { style: { width: `${r.score}%` } })))),
      h("td", {}, r.cvss != null ? h("span", { class: `chip ${r.level}` }, r.cvss.toFixed(1)) : r.level && r.level !== "none" ? h("span", { class: `chip ${r.level}`, title: "No CVSS number - this is the advisory's own severity" }, r.level[0].toUpperCase() + r.level.slice(1)) : h("span", { class: "faint" }, "-")),
      h("td", { class: "mono" }, r.epss != null ? epssPct(r.epss) : h("span", { class: "faint" }, "-")),
      h("td", {}, r.kev ? h("span", { class: "chip critical", title: `CISA KEV since ${fmtDate(r.kevDate)}` }, icon("flame", 12), "KEV") : null,
        r.ransomware ? h("span", { class: "chip critical", title: "Used in ransomware campaigns" }, icon("lock", 12)) : null,
        !r.kev ? h("span", { class: "faint" }, "-") : null),
      h("td", {}, r.tool ? h("span", { class: "chip high" }, "Tool") : r.poc ? h("span", { class: "chip high" }, "PoC") : r.scanner ? h("span", { class: "chip info" }, "Check") : h("span", { class: "faint" }, "-")),
      h("td", {}, r.actors ? h("span", { class: "chip", title: "Threat groups / campaigns in MITRE ATT&CK" }, icon("users", 12), String(r.actors)) : h("span", { class: "faint" }, "-")),
      ...extra.map((e) => h("td", {}, e.cell(r))),
      h("td", {}, r.fixBy ? h("div", { title: r.fixReason || "" }, h("b", {}, fmtDate(r.fixBy)), left != null ? h("div", { class: `row-sub ${left < 0 ? "late" : ""}` }, left < 0 ? `${-left} days late` : left === 0 ? "today" : `in ${left} days`) : null) : "-"),
    );
    return [tr, detailRow];
  }

  draw();
  return h("div", { class: "ranked" },
    tiles,
    h("div", { class: "filters" }, search, kevBtn, h("span", { class: "grow" }), shown, csvBtn, pdfBtn),
    h("div", { class: "table-wrap rank-table" },
      h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, ""), h("th", {}, "Decision"), h("th", {}, "CVE"), h("th", {}, "Score"), h("th", {}, "CVSS"), h("th", {}, "EPSS"), h("th", {}, "Exploited"), h("th", {}, "Exploit"), h("th", {}, "Groups"), ...extra.map((e) => h("th", {}, e.label)), h("th", {}, "Fix by"))),
        body)),
    more,
  );
}

function detailBox(r, detail) {
  const inp = r.inputs;
  return h("div", { class: "detail" },
    inp ? h("div", { class: "ssvc-path" },
      h("span", { class: "faint" }, "CISA SSVC:"),
      h("span", { class: `chip ${inp.exploitation === "active" ? "critical" : inp.exploitation === "poc" ? "high" : ""}` }, `Exploitation: ${inp.exploitation}`),
      h("span", { class: `chip ${inp.automatable === "yes" ? "high" : ""}` }, `Automatable: ${inp.automatable}`),
      h("span", { class: `chip ${inp.technicalImpact === "total" ? "high" : ""}` }, `Impact: ${inp.technicalImpact}`),
      h("span", { class: "chip info" }, `Mission & well-being: ${inp.mwb}`),
      h("span", { class: "faint" }, "→"),
      h("span", { class: `chip ${r.tone}` }, r.label),
      r.estimated?.length ? h("span", { class: "faint small" }, `(estimated: ${r.estimated.join(", ")})`) : null)
      : null,
    h("div", { class: "detail-grid" },
      h("div", {}, h("b", {}, "Fix by: "), r.fixBy ? `${fmtDate(r.fixBy)} - ${r.fixReason}` : "-"),
      r.kev ? h("div", {}, h("b", {}, "CISA KEV: "), `added ${fmtDate(r.kevDate)}${r.kevDue ? `, federal due date ${fmtDate(r.kevDue)}` : ""}${r.ransomware ? ", ransomware use known" : ""}`) : null,
      h("div", {}, h("b", {}, "Public exploits: "), [r.tool ? `${r.tool} Metasploit module${r.tool === 1 ? "" : "s"}` : null, r.poc ? `${r.poc} Exploit-DB PoC${r.poc === 1 ? "" : "s"}` : null, r.scanner ? "Nuclei check" : null].filter(Boolean).join(", ") || "none found"),
      r.vector ? h("div", { class: "mono faint" }, r.vector) : null),
    detail ? detail(r) : null,
  );
}
