// Patch Tuesday -> PDF.

import { C, fmtDate, startPdf } from "../../pdf/kit.js";
import { contextBox, decisionCounts, methodNotes, priorityTable } from "../../intel/pdf.js";
import { countRows } from "../../intel/rows.js";

const PDF_ROWS = 250;
const msText = (r) => [r.msExploited ? "Exploited" : null, r.disclosed ? "Disclosed" : null, !r.msExploited && /more likely/i.test(r.assessment || "") ? "More likely" : null].filter(Boolean).join(", ") || "-";

export function writePatchPdf(res, d, ctx) {
  const s = d.stats;
  const w = startPdf(res, { filename: `VulnIntel-PatchTuesday-${d.id}.pdf`, title: `VulnIntel - ${d.label} Patch Tuesday`, subject: "Microsoft monthly security update analysis" });
  w.cover({
    kicker: "VulnIntel  ·  Patch Tuesday",
    title: `${d.label} Patch Tuesday`,
    subtitle: `${s.total} Microsoft CVEs · ${s.critical} Critical · ${s.exploited} exploited · ${s.disclosed} publicly disclosed`,
    badge: { big: String(s.exploited), small: "ZERO-DAYS EXPLOITED", color: s.exploited ? C.sev.critical : C.sev.low },
    meta: `Released ${fmtDate(d.released)}  ·  updated ${fmtDate(d.updated)}  ·  Generated ${new Date().toLocaleString("en-IN")}  ·  Sources: Microsoft MSRC, CISA KEV, FIRST EPSS, Metasploit, Exploit-DB`,
  });
  if (d.zeroDays.length) {
    w.callout({
      title: `Patch first: ${d.zeroDays.length} zero-day${d.zeroDays.length === 1 ? "" : "s"} (exploited or publicly disclosed)`,
      body: d.zeroDays.slice(0, 12).map((r) => `${r.id} - ${r.title}${r.msExploited || r.kev ? " [EXPLOITED]" : " [disclosed]"}`).join("\n"),
      tone: "critical",
    });
  } else {
    w.callout({ title: "No zero-days this month", body: "Microsoft lists no exploited or publicly disclosed vulnerability in this release. Start with the Critical, 'Exploitation More Likely' ones below.", tone: "ok" });
  }
  for (const n of d.notes) w.callout({ title: "Note", body: n, tone: "medium" });

  w.h2("This month at a glance");
  w.facts([
    ["Microsoft CVEs", String(s.total)],
    ["Critical (Microsoft)", String(s.critical), s.critical ? "critical" : null],
    ["Important", String(s.important)],
    ["Exploited (Microsoft)", String(s.exploited), s.exploited ? "critical" : null],
    ["In CISA KEV", String(s.kev), s.kev ? "critical" : null],
    ["Publicly disclosed", String(s.disclosed), s.disclosed ? "high" : null],
    ["Exploitation more likely", String(s.moreLikely), s.moreLikely ? "high" : null],
    ["Cloud - no action needed", String(s.noAction)],
  ], 4);
  w.muted(`Microsoft's update guide also lists ${d.others.total} CVEs from other vendors this month (${d.others.top.map((o) => `${o.name} ${o.count}`).join(", ")}) - e.g. Linux kernel in Azure Linux, Chromium in Edge. They are not counted here.`);

  w.h2("By type of impact");
  w.table(
    [{ key: "name", label: "Impact", width: 0.55 }, { key: "count", label: "CVEs", width: 0.15 }, { key: "critical", label: "Critical", width: 0.15, tone: (r) => (r.critical ? "critical" : null) }, { key: "exploited", label: "Exploited", width: 0.15, tone: (r) => (r.exploited ? "critical" : null) }],
    d.byImpact.map((x) => ({ ...x, count: String(x.count), critical: String(x.critical), exploited: String(x.exploited) })),
  );
  w.h2("Most-patched areas");
  w.table(
    [{ key: "name", label: "Product area", width: 0.55 }, { key: "count", label: "CVEs", width: 0.15 }, { key: "critical", label: "Critical", width: 0.15, tone: (r) => (r.critical ? "critical" : null) }, { key: "exploited", label: "Exploited", width: 0.15, tone: (r) => (r.exploited ? "critical" : null) }],
    d.byArea.map((x) => ({ ...x, count: String(x.count), critical: String(x.critical), exploited: String(x.exploited) })),
  );
  if (d.kbs.length) {
    w.h2("Updates to install (KBs fixing the most CVEs)");
    w.table(
      [
        { key: "kb", label: "KB", width: 0.13, mono: true, link: (r) => r.url },
        { key: "areas", label: "For", width: 0.39 },
        { key: "cves", label: "CVEs", width: 0.075 },
        { key: "exploited", label: "Exploited", width: 0.115, tone: (r) => (r.exploited !== "0" ? "critical" : null) },
        { key: "restart", label: "Restart", width: 0.09 },
        { key: "fixedBuild", label: "Fixed build", width: 0.2, mono: true },
      ],
      d.kbs.map((k) => ({ ...k, areas: `${k.areas.join(", ") || k.type}${k.more ? ` +${k.more} more` : ""}`, cves: String(k.cves), exploited: String(k.exploited), restart: k.restart || "-", fixedBuild: k.fixedBuild || "-" })),
    );
  }

  w.h2("Your environment");
  contextBox(w, ctx);
  w.h2("Decisions");
  decisionCounts(w, countRows(d.rows));
  w.h2(`Ranked list${d.rows.length > PDF_ROWS ? ` (top ${PDF_ROWS} of ${d.rows.length} - the CSV on screen has all)` : ""}`);
  priorityTable(w, d.rows.slice(0, PDF_ROWS), [
    { key: "msSev", label: "MS rating", width: 0.1, value: (r) => r.severity || "-" },
    { key: "msFlag", label: "MS says", width: 0.1, value: msText },
  ]);
  methodNotes(w);
  w.bullets(["For this page, Microsoft's own 'Exploited: Yes' counts as active exploitation and 'Publicly disclosed' or exploit code maturity counts as PoC. 'Exploitation More Likely' adds 5 to the score."]);
  w.finish(`VulnIntel · ${d.label} Patch Tuesday · ${new Date().toISOString().slice(0, 10)}`);
}
