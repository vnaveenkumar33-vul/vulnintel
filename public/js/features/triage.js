// Bulk triage screen: paste CVEs or upload a scanner file, answer three
// questions, get a ranked list with CISA SSVC decisions and fix-by dates.
// Everything stays in this browser tab; nothing is saved.

import { h, icon, toast } from "../lib/dom.js";
import { download, postJson, uploadFile } from "../lib/api.js";
import { num } from "../lib/format.js";
import { envPanel, getEnv, progressBar, rankedList } from "../lib/rows.js";

let S = null;
const BATCH = 50;

export function mount(root, ctx) {
  S = { root, ctx, mode: "paste", file: null, parsed: null, rows: null, abort: null, source: "" };
  S.results = h("div");
  root.replaceChildren(
    h("div", { class: "page-head" },
      h("div", {},
        h("h1", {}, "Bulk triage"),
        h("p", {}, "Paste CVEs (or any text) or upload a scan file. Every CVE is ranked with CISA's SSVC decision, real-world threat data and a fix-by date."))),
    inputCard(),
    envPanel(() => {
      if (S?.rows) S.rescore.hidden = false;
    }),
    h("div", { class: "row", style: { "margin": "16px 0" } },
      (S.go = h("button", { class: "btn primary big", type: "button", onClick: run }, icon("zap", 18), "Analyze")),
      (S.rescore = h("button", { class: "btn", type: "button", hidden: true, onClick: () => scoreAll() }, icon("refresh", 16), "Re-score with new answers")),
      h("span", { class: "faint" }, "Nothing is saved - the file is read in memory and forgotten.")),
    S.results,
  );
}

export function unmount() {
  S?.abort?.abort();
  S = null;
}

function inputCard() {
  const text = h("textarea", { class: "input area", rows: "7", spellcheck: "false", "data-autofocus": "",
    placeholder: "CVE-2024-3400, CVE-2021-44228, CVE-2023-4863\n\n…or paste an email, a ticket, an advisory or a scanner export - VulnIntel finds every CVE in it." });
  S.text = text;

  const fileName = h("span", { class: "faint" }, "No file chosen");
  const input = h("input", { type: "file", accept: ".nessus,.xml,.csv,.tsv,.txt,.json", hidden: true, onChange: (e) => pick(e.target.files?.[0]) });
  const pick = (file) => {
    if (!file) return;
    const maxMb = S?.ctx?.status?.mode?.limits?.uploadMb ?? 60;
    if (file.size > maxMb * 1048576) {
      toast(`That file is bigger than ${maxMb} MB.`, "error");
      return;
    }
    S.file = file;
    fileName.textContent = `${file.name} · ${(file.size / 1048576).toFixed(file.size > 1048576 ? 1 : 2)} MB`;
    drop.classList.add("has-file");
  };
  const drop = h("div", { class: "drop", tabindex: "0", role: "button", "aria-label": "Choose a scan file",
    onClick: () => input.click(),
    onKeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } },
    onDragover: (e) => { e.preventDefault(); drop.classList.add("over"); },
    onDragleave: () => drop.classList.remove("over"),
    onDrop: (e) => { e.preventDefault(); drop.classList.remove("over"); pick(e.dataTransfer?.files?.[0]); } },
    icon("upload", 28),
    h("b", {}, "Drop a scan file here, or click to choose"),
    fileName,
    h("div", { class: "row", style: { "justify-content": "center" } },
      ["Nessus .nessus", "OpenVAS / Greenbone .xml", "Qualys CSV", "Any CSV export", ".txt / .json"].map((t) => h("span", { class: "chip" }, t))),
    input);

  const panes = { paste: h("div", {}, text), file: h("div", { hidden: true }, drop) };
  const tabs = [["paste", "Paste CVEs or text", "list"], ["file", "Upload a scan file", "upload"]].map(([k, label, ico]) =>
    h("button", { type: "button", "aria-pressed": String(k === "paste"), onClick: () => {
      S.mode = k;
      tabs.forEach((b, i) => b.setAttribute("aria-pressed", String(i === (k === "paste" ? 0 : 1))));
      panes.paste.hidden = k !== "paste";
      panes.file.hidden = k !== "file";
    } }, icon(ico, 15), label));
  return h("section", { class: "card" },
    h("div", { class: "seg", style: { "margin-bottom": "14px" } }, tabs),
    panes.paste, panes.file);
}

async function run() {
  S.abort?.abort();
  S.abort = new AbortController();
  const { signal } = S.abort;
  S.go.disabled = true;
  S.rescore.hidden = true;
  S.results.replaceChildren(h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), "Reading…")));
  try {
    if (S.mode === "file") {
      if (!S.file) throw new Error("Choose a scan file first.");
      S.parsed = await uploadFile("/api/triage/parse", S.file, { signal });
      S.source = S.file.name;
    } else {
      if (!S.text.value.trim()) throw new Error("Paste some CVE ids first.");
      S.parsed = await postJson("/api/triage/parse-text", { text: S.text.value }, { signal });
      S.source = "pasted text";
    }
    if (!S.parsed.cves.length) throw new Error("No CVE ids were found in that input.");
    await scoreAll();
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  } finally {
    if (S) S.go.disabled = false;
  }
}

async function scoreAll() {
  const p = S.parsed;
  if (!p) return;
  S.abort?.abort();
  S.abort = new AbortController();
  const { signal } = S.abort;
  S.rescore.hidden = true;
  const bar = progressBar();
  const summary = parsedSummary(p);
  S.results.replaceChildren(summary, h("div", { class: "card" }, h("div", { class: "sub-title", style: { "margin-top": 0 } }, "Checking every CVE against CISA KEV, EPSS, CVE.org, exploit databases and MITRE ATT&CK"), bar.el));
  const context = getEnv();
  const items = p.cves.map((c) => ({ id: c.id, cvss: c.cvss, vector: c.vector }));
  const byId = new Map(p.cves.map((c) => [c.id, c]));
  const rows = [];
  const notes = new Set();
  bar.set(0, items.length);
  try {
    for (let i = 0; i < items.length; i += BATCH) {
      const part = await postJson("/api/triage/score", { items: items.slice(i, i + BATCH), context }, { signal });
      rows.push(...part.rows);
      part.notes.forEach((n) => notes.add(n));
      bar.set(Math.min(items.length, i + BATCH), items.length, `${num(Math.min(items.length, i + BATCH))} of ${num(items.length)} CVEs checked`);
    }
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(summary, h("div", { class: "notice warn" }, icon("alert"), `Scoring stopped: ${err.message}`));
    return;
  }
  const ORDER = { act: 0, attend: 1, trackstar: 2, track: 3 };
  rows.sort((a, b) => ORDER[a.decision] - ORDER[b.decision] || b.score - a.score);
  for (const r of rows) Object.assign(r, { hosts: byId.get(r.id)?.hosts || [], hostCount: byId.get(r.id)?.hostCount || 0, ports: byId.get(r.id)?.ports || [], findings: byId.get(r.id)?.titles || [] });
  S.rows = rows;

  const hasHosts = rows.some((r) => r.hostCount);
  const extra = hasHosts ? [{
    label: "Hosts",
    cell: (r) => (r.hostCount ? h("span", { title: r.hosts.slice(0, 20).join(", ") }, h("b", {}, num(r.hostCount)), h("div", { class: "row-sub" }, r.hosts[0] || "")) : h("span", { class: "faint" }, "-")),
    csv: (r) => r.hosts.join(" "),
  }] : [];

  S.results.replaceChildren(
    summary,
    ...[...notes].map((n) => h("div", { class: "notice warn" }, icon("alert"), n)),
    h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("filter"), "Ranked by CISA SSVC", h("span", { class: "count" }, `${num(rows.length)} CVEs`)),
      rankedList(rows, {
        extra,
        onOpen: (id) => S.ctx.navigate(`#/cve/${id}`),
        toast,
        csvName: `VulnIntel-Triage-${new Date().toISOString().slice(0, 10)}.csv`,
        detail: (r) => (r.hostCount || r.findings.length
          ? h("div", { class: "detail-grid" },
              r.findings.length ? h("div", {}, h("b", {}, "Scanner finding: "), r.findings.join(" | ")) : null,
              r.ports.length ? h("div", {}, h("b", {}, "Ports: "), r.ports.join(", ")) : null,
              r.hostCount ? h("div", { class: "hosts" }, h("b", {}, `Hosts (${num(r.hostCount)}): `), r.hosts.join(", "), r.hostCount > r.hosts.length ? " …" : "") : null)
          : null),
        onPdf: async () => {
          try {
            const name = await download("/api/triage/pdf", "VulnIntel-Triage.pdf", {
              items: rows.map((r) => ({ id: r.id, cvss: byId.get(r.id)?.cvss, vector: byId.get(r.id)?.vector, hosts: r.hosts.slice(0, 6), hostCount: r.hostCount })),
              context: getEnv(),
              source: S.source,
            });
            toast(`Saved ${name} to your Downloads folder`);
          } catch (err) {
            toast(err.message, "error");
          }
        },
      })),
  );
}

function parsedSummary(p) {
  return h("div", { class: "notice info" }, icon("check"),
    h("div", {},
      h("b", {}, `Found ${num(p.cveCount)} CVE${p.cveCount === 1 ? "" : "s"}`),
      p.hostCount ? ` on ${num(p.hostCount)} host${p.hostCount === 1 ? "" : "s"}` : "",
      ` · ${p.format}${S.source && S.source !== "pasted text" ? ` · ${S.source}` : ""}`,
      p.truncated ? h("div", { class: "faint" }, `Only the first ${num(p.cves.length)} (most hosts first) are scored.`) : null,
      p.columns ? h("div", { class: "faint small" }, `Columns used: ${Object.entries(p.columns).filter(([, v]) => v).map(([k, v]) => `${k} = "${v}"`).join(", ") || "CVEs found anywhere in each row"}`) : null));
}
