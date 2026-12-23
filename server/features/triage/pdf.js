// Triage -> PDF: environment, decision counts, the ranked list, method.

import { C, startPdf } from "../../pdf/kit.js";
import { contextBox, decisionCounts, methodNotes, priorityTable } from "../../intel/pdf.js";
import { countRows } from "../../intel/rows.js";

export function writeTriagePdf(res, { rows, notes, ctx, source }) {
  const day = new Date().toISOString().slice(0, 10);
  const w = startPdf(res, { filename: `VulnIntel-Triage-${day}.pdf`, title: "VulnIntel - Vulnerability triage", subject: "CVE triage with CISA SSVC" });
  const c = countRows(rows);
  const hosts = new Set(rows.flatMap((r) => r.hosts || []));
  w.cover({
    kicker: "VulnIntel  ·  Vulnerability triage",
    title: "Triage report",
    subtitle: `${c.total} CVEs ranked with CISA SSVC${source ? `  ·  from ${source}` : ""}`,
    badge: { big: String(c.act + c.attend), small: "ACT + ATTEND", color: c.act ? C.sev.critical : c.attend ? C.sev.high : C.sev.low },
    meta: `Generated ${new Date().toLocaleString("en-IN")}  ·  Sources: CISA KEV, FIRST EPSS, CVE.org, Metasploit, Exploit-DB, Nuclei, MITRE ATT&CK`,
  });
  if (c.act) w.callout({ title: `${c.act} CVE${c.act === 1 ? "" : "s"} need action now (Act)`, body: rows.filter((r) => r.decision === "act").slice(0, 12).map((r) => r.id).join(", ") + (c.act > 12 ? " ..." : ""), tone: "critical" });
  for (const n of notes) w.callout({ title: "Note", body: n, tone: "medium" });

  w.h2("Your environment");
  contextBox(w, ctx);
  w.h2("Summary");
  decisionCounts(w, c);
  if (hosts.size || rows.some((r) => r.hostCount)) w.p(`Hosts in the file: ${Math.max(hosts.size, ...rows.map((r) => r.hostCount || 0))} or more.`);

  w.h2("Ranked list");
  const withHosts = rows.some((r) => r.hostCount);
  priorityTable(w, rows, withHosts ? [{ key: "hostsText", label: "Hosts", width: 0.14, value: (r) => (r.hostCount ? `${r.hostCount}${r.hosts?.length ? `: ${r.hosts.slice(0, 3).join(", ")}${r.hostCount > 3 ? " ..." : ""}` : ""}` : "-") }] : []);

  methodNotes(w);
  w.finish(`VulnIntel · Triage · ${day}`);
}
