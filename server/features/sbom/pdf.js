// SBOM scan -> PDF.

import { C, startPdf } from "../../pdf/kit.js";
import { contextBox, decisionCounts, methodNotes, priorityTable } from "../../intel/pdf.js";
import { countRows } from "../../intel/rows.js";
import { DECISION_INFO } from "../../intel/ssvc.js";

export function writeSbomPdf(res, d, ctx, { source, format }) {
  const day = new Date().toISOString().slice(0, 10);
  const c = countRows(d.rows);
  const w = startPdf(res, { filename: `VulnIntel-SBOM-${day}.pdf`, title: `VulnIntel - Dependency scan ${source || ""}`.trim(), subject: "Open-source dependency vulnerability scan" });
  w.cover({
    kicker: "VulnIntel  ·  SBOM / dependency scan",
    title: source || "Dependency scan",
    subtitle: `${d.checked} packages checked · ${d.vulnerablePackages} vulnerable · ${d.advisories} advisories${format ? ` · ${format}` : ""}`,
    badge: { big: String(d.malicious || c.kev), small: d.malicious ? "MALICIOUS PACKAGES" : "EXPLOITED (KEV)", color: d.malicious || c.kev ? C.sev.critical : C.sev.low },
    meta: `Generated ${new Date().toLocaleString("en-IN")}  ·  Sources: OSV.dev (GitHub Advisories, PyPI, Go, RustSec...), CISA KEV, FIRST EPSS, Metasploit, Exploit-DB`,
  });
  if (d.malicious) w.callout({ title: `${d.malicious} malicious package${d.malicious === 1 ? "" : "s"} found`, body: "OSV lists these package versions as malware (not a bug - the package itself is harmful). Remove them, rotate any secrets on machines that installed them, and check how they got in.", tone: "critical" });
  else if (!d.rows.length) w.callout({ title: "No known vulnerabilities", body: "OSV.dev lists no vulnerability for these package versions today.", tone: "ok" });
  for (const n of d.notes) w.callout({ title: "Note", body: n, tone: "medium" });
  w.h2("Your environment");
  contextBox(w, ctx);
  w.h2("Summary");
  decisionCounts(w, c);
  if (d.plan.length) {
    w.h2("Upgrade plan (one line per package)");
    w.table(
      [
        { key: "worstText", label: "Worst", width: 0.12, tone: (r) => (r.malicious ? "critical" : DECISION_INFO[r.worst]?.tone) },
        { key: "pkg", label: "Package", width: 0.35, mono: true },
        { key: "version", label: "In use", width: 0.11, mono: true },
        { key: "up", label: "Upgrade to", width: 0.13, mono: true },
        { key: "countText", label: "Vulns", width: 0.08 },
        { key: "kevText", label: "In KEV", width: 0.09, tone: (r) => (r.kev ? "critical" : null) },
        { key: "eco", label: "Ecosystem", width: 0.12 },
      ],
      d.plan.slice(0, 400).map((p) => ({
        ...p,
        worstText: p.malicious ? "MALWARE" : DECISION_INFO[p.worst]?.label || p.worst,
        pkg: `${p.name}${p.dev ? " (dev)" : ""}`,
        up: p.malicious ? "remove" : p.upgradeTo ? `${p.upgradeTo}${p.noFix ? " *" : ""}` : "no fix yet",
        countText: String(p.count),
        kevText: p.kev ? String(p.kev) : "-",
        eco: p.ecosystem,
      })),
    );
    w.muted("* some advisories for this package have no fixed version yet - check the advisory for a workaround.");
    w.h2("Every advisory, ranked");
    priorityTable(w, d.rows.slice(0, 500), [{ key: "pkgv", label: "Package", width: 0.18, value: (r) => `${r.package}@${r.version}${r.fixed ? ` -> ${r.fixed}` : ""}` }]);
  }
  methodNotes(w);
  w.finish(`VulnIntel · Dependency scan · ${day}`);
}
