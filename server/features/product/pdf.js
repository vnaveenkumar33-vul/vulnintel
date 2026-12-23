// Product check -> PDF.

import { C, startPdf } from "../../pdf/kit.js";
import { contextBox, decisionCounts, methodNotes, priorityTable } from "../../intel/pdf.js";
import { countRows } from "../../intel/rows.js";

export function writeProductPdf(res, d, ctx) {
  const day = new Date().toISOString().slice(0, 10);
  const name = `${d.vendor} ${d.product} ${d.version}`;
  const w = startPdf(res, { filename: `VulnIntel-${d.product}-${d.version}.pdf`, title: `VulnIntel - ${name}`, subject: "Product version vulnerability check" });
  const c = countRows(d.rows);
  w.cover({
    kicker: "VulnIntel  ·  Product / version check",
    title: name,
    subtitle: `${d.rows.length} CVEs match this version${d.possible.length ? ` (+${d.possible.length} where NVD lists every version)` : ""}`,
    badge: { big: String(c.kev), small: "EXPLOITED (KEV)", color: c.kev ? C.sev.critical : C.sev.low },
    meta: `Generated ${new Date().toLocaleString("en-IN")}  ·  ${d.cpe}:${d.version}  ·  Sources: NVD, CISA KEV, FIRST EPSS, Metasploit, Exploit-DB, Nuclei, MITRE ATT&CK`,
  });
  if (d.upgrade.to || d.upgrade.after) {
    w.callout({
      title: `Upgrade to ${d.upgrade.to ? `${d.upgrade.to} or later` : `a version later than ${d.upgrade.after}`}`,
      body: `This fixes the ${d.upgrade.covers} CVE${d.upgrade.covers === 1 ? "" : "s"} that NVD lists with a version range.${d.upgrade.after && d.upgrade.to ? ` Some fixes are only described as "later than ${d.upgrade.after}".` : ""}${d.upgrade.noFix ? ` ${d.upgrade.noFix} CVE${d.upgrade.noFix === 1 ? " has" : "s have"} no fixed version in NVD - check the vendor advisory.` : ""} Always confirm with the vendor's release notes.`,
      tone: c.kev ? "critical" : "info",
    });
    if (d.upgrade.branch) {
      w.callout({
        title: `Staying on ${d.upgrade.branch.branch}? Upgrade to ${d.upgrade.branch.to}`,
        body: `Fixes ${d.upgrade.branch.covers} CVE${d.upgrade.branch.covers === 1 ? "" : "s"} on this branch. ${d.upgrade.branch.other} other CVE${d.upgrade.branch.other === 1 ? " is" : "s are"} only fixed in a newer branch.`,
        tone: "info",
      });
    }
  } else if (d.rows.length) {
    w.callout({ title: "No fixed version listed", body: "NVD gives no version range for these CVEs. Check the vendor's advisories for the fixed release.", tone: "medium" });
  } else {
    w.callout({ title: "No CVEs match this exact version", body: "NVD lists no vulnerability for this product version. Check that the version is typed exactly as the vendor writes it.", tone: "ok" });
  }
  for (const n of d.notes) w.callout({ title: "Note", body: n, tone: "medium" });
  w.h2("Your environment");
  contextBox(w, ctx);
  w.h2("Summary");
  decisionCounts(w, c);
  if (d.rows.length) {
    w.h2("CVEs affecting this version");
    priorityTable(w, d.rows, [{ key: "matchText", label: "Why it matches", width: 0.16, value: (r) => `${r.match.text}${r.match.fixed ? ` -> fixed in ${r.match.fixed}` : ""}` }]);
  }
  if (d.possible.length) {
    w.h2("Possible matches - NVD lists every version");
    w.muted("NVD's data for these CVEs has no version limit, so every version matches. They are often old or very broad entries: check the description before acting.");
    priorityTable(w, d.possible);
  }
  if (d.excluded.length) {
    w.h2(`Filtered out - not affected per NVD's version data (${d.excluded.length})`);
    w.muted(`NVD's broad search returned these CVEs, but none of their version ranges includes ${d.version}. Listed for transparency: ${d.excluded.slice(0, 120).map((x) => x.id).join(", ")}${d.excluded.length > 120 ? " ..." : ""}`);
  }
  methodNotes(w);
  w.finish(`VulnIntel · ${name} · ${day}`);
}
