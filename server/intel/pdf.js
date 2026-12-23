// PDF parts shared by the list features (Triage, Product check, SBOM,
// Exposure): environment box, decision counts, ranked table, method notes.

import { CONTEXT_TEXT } from "./ssvc.js";
import { fmtDate } from "../pdf/kit.js";

const pct = (v) => (v == null ? "-" : v >= 0.9999 ? ">99.99%" : `${(v * 100).toFixed(v < 0.01 ? 2 : 1)}%`);

export function contextBox(w, ctx) {
  w.facts([
    ["Business importance", CONTEXT_TEXT.mission[ctx.mission]],
    ["Possible harm", CONTEXT_TEXT.wellbeing[ctx.wellbeing]],
    ["Exposure", CONTEXT_TEXT.internet[ctx.internet]],
    ["Fix-by policy (days)", `Act ${ctx.sla.act} · Attend ${ctx.sla.attend} · Track* ${ctx.sla.trackstar} · Track ${ctx.sla.track}${ctx.internet === "yes" ? " (Act / Attend halved: internet-facing)" : ""}`],
  ], 2);
}

export function decisionCounts(w, c) {
  w.facts([
    ["Act", String(c.act), c.act ? "critical" : null],
    ["Attend", String(c.attend), c.attend ? "high" : null],
    ["Track*", String(c.trackstar), c.trackstar ? "medium" : null],
    ["Track", String(c.track)],
    ["Exploited (CISA KEV)", String(c.kev), c.kev ? "critical" : null],
    ["Ransomware use", String(c.ransomware), c.ransomware ? "critical" : null],
    ["Public exploit / PoC", String(c.exploit), c.exploit ? "high" : null],
    ["Critical CVSS", String(c.critical), c.critical ? "critical" : null],
  ], 4);
}

/** Ranked table. extra: [{ key, label, width, value(row) }] added before "Fix by". */
export function priorityTable(w, rows, extra = []) {
  // core columns keep their width (a CVE id must never wrap); extra columns share the rest
  // fractions of the 499 pt A4 text width, measured: "CVE-2026-142748" (Courier 8.5) is 77 pt, "EXPLOITED" header 45 pt
  const core = { label: 0.098, id: 0.176, score: 0.078, cvssText: 0.066, epssText: 0.09, kevText: 0.124, exploitText: 0.09, fixText: 0.082 };
  const coreSum = Object.values(core).reduce((s, x) => s + x, 0);
  const scale = extra.length ? 1 : 1 / coreSum;
  const extraSum = extra.reduce((s, e) => s + e.width, 0);
  extra = extra.map((e) => ({ ...e, width: (e.width / extraSum) * (1 - coreSum) }));
  const col = (key, label, width, more = {}) => ({ key, label, width: core[key] * scale, ...more });
  w.table(
    [
      col("label", "Decision", 0.1, { tone: (r) => r.tone }),
      col("id", "CVE", 0.15, { mono: true, link: (r) => `https://nvd.nist.gov/vuln/detail/${r.id}` }),
      col("score", "Score", 0.07),
      col("cvssText", "CVSS", 0.07, { tone: (r) => (["critical", "high"].includes(r.level) ? r.level : null) }),
      col("epssText", "EPSS", 0.09),
      col("kevText", "Exploited", 0.1, { tone: (r) => (r.kev ? "critical" : null) }),
      col("exploitText", "Exploit", 0.1, { tone: (r) => (r.tool || r.poc ? "high" : null) }),
      ...extra.map((e) => ({ key: e.key, label: e.label, width: e.width })),
      col("fixText", "Fix by", 0.1),
    ],
    rows.map((r) => ({
      ...r,
      label: r.label || "-",
      // no numeric score: show the advisory's own level word (e.g. GitHub "High") if there is one
      cvssText: r.cvss != null ? r.cvss.toFixed(1) : r.level && r.level !== "none" ? r.level[0].toUpperCase() + r.level.slice(1) : "-",
      epssText: pct(r.epss),
      kevText: r.kev ? `KEV${r.ransomware ? " + ransomware" : ""}` : "-",
      exploitText: r.tool ? "Attack tool" : r.poc ? "PoC" : r.scanner ? "Scanner check" : "-",
      fixText: r.fixBy ? fmtDate(r.fixBy) : "-",
      ...Object.fromEntries(extra.map((e) => [e.key, e.value(r)])),
    })),
  );
}

export function methodNotes(w) {
  w.h3("How the decision is made");
  w.bullets([
    "Decision = CISA SSVC (Stakeholder-Specific Vulnerability Categorization): Exploitation (none / PoC / active), Automatable (yes / no), Technical impact (partial / total) and Mission & Well-being (from your environment answers) -> Track, Track*, Attend or Act.",
    "CISA's own SSVC values (CVE.org Vulnrichment) are used when they exist; otherwise they are estimated from CISA KEV, Metasploit / Exploit-DB and the CVSS vector.",
    "Score (0-100) ranks items inside a decision: CISA KEV +45, ransomware +10, EPSS up to +25, attack tool +8 or PoC +5, CVSS up to +15, known threat group +5.",
    "Fix-by dates follow the policy above; a CISA KEV due date wins when it is sooner.",
  ]);
}
