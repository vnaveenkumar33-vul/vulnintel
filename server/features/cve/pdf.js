// CVE report -> PDF (same content as the screen, laid out for print).

import { C, fmtDate, startPdf } from "../../pdf/kit.js";

const LEVEL = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", none: "NOT SCORED" };
const VERDICT_TONE = { active: "critical", poc: "high", none: "ok", unknown: "none" };
const pct = (x, d = 1) => (x == null || !Number.isFinite(x) ? "-" : `${(x * 100).toFixed(d)}%`);
const epssPct = (x) => (x >= 0.99995 ? ">99.99%" : pct(x, 2));
const rankText = (p) => (p >= 0.9 ? `top ${Math.max(0.1, (1 - p) * 100).toFixed(1)}% of all CVEs` : `higher than ${pct(p, 1)} of CVEs`);

export function writeCvePdf(res, r, related) {
  const w = startPdf(res, {
    filename: `VulnIntel-${r.id}.pdf`,
    title: `${r.id} - VulnIntel CVE report`,
    subject: r.title || r.description.slice(0, 120),
  });
  const sev = r.severity;
  const ex = r.exploitation;
  const rem = r.remediation;

  w.cover({
    kicker: "VulnIntel  ·  CVE intelligence report",
    title: r.id,
    subtitle: r.title || r.description,
    badge: { big: sev.score != null ? sev.score.toFixed(1) : "N/A", small: `${LEVEL[sev.level] || "UNKNOWN"}${sev.version ? `  ·  CVSS ${sev.version}` : ""}`, color: C.sev[sev.level] || C.sev.none },
    meta: `Generated ${fmtDate(r.generatedAt, true)}  ·  Sources: NVD, CVE.org, CISA KEV, FIRST EPSS, GitHub, OSV.dev, Metasploit, Exploit-DB, Nuclei`,
  });

  /* verdict */
  const kevLine = ex.kev
    ? `On the CISA KEV list since ${fmtDate(ex.kev.dateAdded)}${ex.kev.dueDate ? ` (federal fix deadline ${fmtDate(ex.kev.dueDate)})` : ""}.${ex.kev.ransomware ? " Known to be used in ransomware campaigns." : ""}`
    : ex.verdict === "poc"
      ? "Public exploit code or a proof-of-concept is referenced."
      : "Not on the CISA Known Exploited Vulnerabilities list.";
  w.callout({ title: ex.verdictText, body: kevLine, tone: VERDICT_TONE[ex.verdict] });

  if (r.rejected) w.callout({ title: "This CVE was REJECTED", body: "The CVE Program withdrew this id (duplicate, not a vulnerability, or reserved in error). Nothing to fix.", tone: "medium" });
  if (r.nvdBacklog) w.callout({ title: "NVD analysis not finished", body: `NVD status is "${r.nvdStatus}". Scores and product lists may come from the vendor (CNA) instead of NVD and can still change.`, tone: "info" });

  /* key facts */
  w.facts([
    ["Severity", sev.score != null ? `${sev.score.toFixed(1)} ${LEVEL[sev.level]}` : "Not scored yet", sev.level],
    ["Exploit chance (EPSS, 30 days)", ex.epss ? `${epssPct(ex.epss.score)}  (${rankText(ex.epss.percentile)})` : "No score yet"],
    ["CISA KEV", ex.kev ? `YES - added ${fmtDate(ex.kev.dateAdded)}` : "No", ex.kev ? "critical" : null],
    ["Published", fmtDate(r.dates.published)],
    ["Last updated", fmtDate(r.dates.updated)],
    ["Assigned by", r.assigner || "-"],
    ["Weakness", r.cwes.map((c) => `${c.id}${c.name ? ` ${c.name}` : ""}`).join(", ") || "-"],
    ["Ransomware use", ex.kev ? (ex.kev.ransomware ? "Known" : "Not known") : "-", ex.kev?.ransomware ? "critical" : null],
    ["NVD status", r.nvdStatus || "No NVD record"],
    ...(r.attack
      ? [
          ["Attack type", r.attack.mechanism.label],
          ["Exploit maturity", r.attack.maturity.steps.filter((s) => s.on).at(-1)?.label || "Nothing public found", { details: "info", poc: "high", tool: "high", wild: "critical", ransom: "critical" }[r.attack.maturity.level] || null],
          ["Public exploits / PoCs", String(r.attack.poc.filter((p) => p.kind === "tool" || p.kind === "poc").length), r.attack.poc.some((p) => p.kind === "tool" || p.kind === "poc") ? "high" : null],
        ]
      : []),
  ]);

  w.h2("What it is");
  w.p(r.description || "No description available yet.", { color: C.ink });

  if (r.vectorParts.length) {
    w.h3(`Attack profile (CVSS ${sev.version}${sev.source ? `, scored by ${sev.source}` : ""})`);
    w.facts(r.vectorParts.map((p) => [p.label, p.value, p.risk === "high" ? "critical" : p.risk === "med" ? "medium" : null]), 4);
    w.muted(`Vector: ${sev.vector}`);
  }

  /* exploitation */
  w.h2("Exploitation");
  if (ex.kev) {
    w.facts([
      ["Added to KEV", fmtDate(ex.kev.dateAdded), "critical"],
      ["Fix deadline (US federal)", fmtDate(ex.kev.dueDate)],
      ["Ransomware campaigns", ex.kev.ransomware ? "Known" : "Not known", ex.kev.ransomware ? "critical" : null],
    ]);
    if (ex.kev.requiredAction) w.callout({ title: "CISA required action", body: ex.kev.requiredAction, tone: "critical" });
  }
  if (ex.ssvc) {
    w.facts([
      ["Exploitation (CISA SSVC)", ex.ssvc.exploitation || "-", ex.ssvc.exploitation === "active" ? "critical" : ex.ssvc.exploitation === "poc" ? "high" : null],
      ["Automatable", ex.ssvc.automatable || "-", ex.ssvc.automatable === "yes" ? "high" : null],
      ["Technical impact", ex.ssvc.technicalImpact || "-", ex.ssvc.technicalImpact === "total" ? "high" : null],
    ]);
  }
  if (ex.epss) {
    const first = ex.epss.series[0];
    w.p(`EPSS ${epssPct(ex.epss.score)} on ${fmtDate(ex.epss.date)} - ${rankText(ex.epss.percentile)}${first && first.date !== ex.epss.date ? ` (was ${epssPct(first.score)} on ${fmtDate(first.date)})` : ""}. EPSS estimates the chance of exploitation attempts in the next 30 days.`);
  }
  if (ex.vendorNote) {
    w.h3("Vendor's note on exploitation");
    w.p(ex.vendorNote);
  }
  if (ex.exploitRefs.length) {
    w.h3("References tagged as exploit / proof-of-concept");
    w.links(ex.exploitRefs.map((x) => ({ label: x.name || x.url, url: x.url, note: x.host })));
  }

  /* how it's exploited */
  const a = r.attack;
  if (a) {
    w.h2("How it's exploited");
    w.p(`Type of attack: ${a.mechanism.label}${a.mechanism.others.length ? ` (also: ${a.mechanism.others.join(", ")})` : ""}.${a.zeroDay && !/zero-day/.test(a.speed || "") ? " Described as a zero-day." : ""}${a.speed ? ` ${a.speed}` : ""}`, { color: C.ink });
    w.h3("The attack, step by step");
    w.table(
      [
        { key: "step", label: "Step", width: 0.22, tone: (row) => (row.tone === "none" ? null : row.tone) },
        { key: "what", label: "What the attacker does", width: 0.4 },
        { key: "stop", label: "How to stop it", width: 0.38 },
      ],
      a.chain.map((s, i) => ({ step: `${i + 1}. ${s.title}`, what: s.what, stop: s.stop, tone: s.tone })),
    );
    if (a.techniques.length) {
      w.h3("MITRE ATT&CK techniques (likely)");
      w.table(
        [
          { key: "id", label: "ID", width: 0.12, mono: true, link: (row) => row.url },
          { key: "name", label: "Technique", width: 0.34 },
          { key: "tactic", label: "Tactic", width: 0.18 },
          { key: "why", label: "Why", width: 0.36 },
        ],
        a.techniques,
      );
    }
    if (a.timeline.length > 1) {
      w.h3("Timeline");
      w.table(
        [
          { key: "date", label: "Date", width: 0.22 },
          { key: "label", label: "Event", width: 0.78, tone: (row) => (["critical", "high"].includes(row.tone) ? row.tone : null) },
        ],
        a.timeline.map((e) => ({ date: fmtDate(e.date), label: e.label, tone: e.tone })),
      );
    }
    w.h3("Read how it was exploited - researcher write-ups");
    w.links(a.readMore.map((x) => ({ label: x.label, url: x.url, note: `${x.host}${x.tags.length ? ` - ${x.tags.join(", ")}` : ""}` })));
    w.muted(a.note);

    w.h2("Exploit and proof-of-concept");
    const RUNG_TONE = { details: "info", poc: "medium", tool: "high", wild: "critical", ransom: "critical" };
    w.facts(a.maturity.steps.map((s) => [s.label, s.on ? "Yes" : "No", s.on ? RUNG_TONE[s.key] : null]), 5);
    w.callout({ title: "Exploit maturity", body: a.maturity.summary, tone: { none: "ok", details: "info", poc: "high", tool: "high", wild: "critical", ransom: "critical" }[a.maturity.level] || "info" });
    if (a.poc.length) {
      const KIND = { tool: ["Ready-made attack tool", "critical"], poc: ["Proof-of-concept", "high"], scanner: ["Scanner", "medium"], detect: ["Detection check", "ok"] };
      w.table(
        [
          { key: "kind", label: "Type", width: 0.2, tone: (row) => row.tone },
          { key: "source", label: "Source", width: 0.13 },
          { key: "title", label: "Name (link)", width: 0.4, link: (row) => row.url },
          { key: "details", label: "Details", width: 0.27 },
        ],
        a.poc.map((p) => ({
          kind: KIND[p.kind]?.[0] || p.type,
          tone: KIND[p.kind]?.[1] || null,
          source: p.source,
          title: p.title,
          url: p.url,
          details: [p.date ? `Published ${fmtDate(p.date)}` : null, ...p.details].filter(Boolean).join("; "),
        })),
      );
    } else {
      w.p("No public exploit, proof-of-concept or scanner check was found in Metasploit, Exploit-DB, Nuclei or the CVE references.");
    }
    w.muted("VulnIntel lists where exploits are published; it never downloads or includes exploit code. Public PoC code can contain malware - only run it in an isolated lab, on systems you own or are allowed to test.");
  }

  /* threat actors */
  if (r.threat) {
    w.h2("Threat actors");
    if (r.threat.ransomware) w.callout({ title: "Used in ransomware campaigns", body: "CISA reports this CVE is used by ransomware groups.", tone: "critical" });
    if (r.threat.actors.length) {
      w.table(
        [
          { key: "kind", label: "Type", width: 0.14, tone: (row) => (row.kind === "Threat group" ? "critical" : row.kind === "Campaign" ? "high" : null) },
          { key: "name", label: "Name", width: 0.2, link: (row) => row.url },
          { key: "attackId", label: "ATT&CK ID", width: 0.1, mono: true },
          { key: "how", label: "What ATT&CK documents", width: 0.56 },
        ],
        r.threat.actors.map((a) => ({ kind: a.kind, name: `${a.name}${a.aliases.length ? ` (${a.aliases.slice(0, 3).join(", ")})` : ""}`, url: a.url, attackId: a.attackId || "-", how: a.how || a.about || "-" })),
      );
      w.muted("Source: MITRE ATT&CK (Enterprise).");
    } else {
      w.p(r.threat.available ? "No threat group is linked to this CVE in MITRE ATT&CK (ATT&CK only records well-researched cases)." : "MITRE ATT&CK could not be loaded when this report was made.");
    }
  }

  /* detection */
  if (r.detection) {
    const d = r.detection;
    w.h2("Detection rules");
    w.h3(`Network - Suricata / Snort (ET Open)${d.suricataTotal ? `: ${d.suricataTotal} rule${d.suricataTotal === 1 ? "" : "s"}` : ""}`);
    if (d.suricata.length) {
      w.table(
        [
          { key: "sid", label: "SID", width: 0.12, mono: true },
          { key: "msg", label: "Rule", width: 0.6 },
          { key: "severity", label: "Severity", width: 0.13 },
          { key: "updated", label: "Updated", width: 0.15 },
        ],
        d.suricata.map((x) => ({ sid: x.sid || "-", msg: x.msg, severity: x.severity || "-", updated: x.updated || x.created || "-" })),
      );
    } else w.p("No ET Open rule references this CVE.");
    w.h3(`Logs / SIEM - Sigma${d.sigmaTotal ? `: ${d.sigmaTotal} rule${d.sigmaTotal === 1 ? "" : "s"}` : ""}`);
    if (d.sigma.length) {
      w.table(
        [
          { key: "title", label: "Rule", width: 0.5, link: (row) => row.url },
          { key: "level", label: "Level", width: 0.12 },
          { key: "logsource", label: "Log source", width: 0.38 },
        ],
        d.sigma.map((x) => ({ title: x.title, url: x.url, level: x.level || "-", logsource: x.logsource || "-" })),
      );
    } else w.p("No Sigma rule is tagged with this CVE.");
    if (d.nuclei) {
      w.h3("Vulnerability scanner check");
      w.links([{ label: `Nuclei template: ${d.nuclei.name}`, url: d.nuclei.url, note: "Free open-source scanner check for your own systems" }]);
    }
    w.muted("Full rule text is in VulnIntel (Detection rules section, Copy button). Test rules in alert-only mode before blocking.");
  }

  /* remediation */
  w.h2("Remediation - action plan");
  w.steps(rem.plan);
  if (rem.fixedVersions.length) {
    w.h3("Affected and fixed versions");
    w.table(
      [
        { key: "product", label: "Product", width: 0.28 },
        { key: "affected", label: "Affected", width: 0.42 },
        { key: "fixed", label: "Fixed in", width: 0.3, tone: (row) => (row.fixed !== "-" ? "ok" : null) },
      ],
      rem.fixedVersions.map((f) => ({ product: f.product, affected: f.affected.join("; ") || "-", fixed: f.fixed.join(", ") || "-" })),
    );
  }
  if (rem.packages.length) {
    w.h3("Open-source packages");
    w.table(
      [
        { key: "pkg", label: "Package", width: 0.4, mono: true },
        { key: "vulnerable", label: "Vulnerable", width: 0.3 },
        { key: "patched", label: "Fixed in", width: 0.3, tone: () => "ok" },
      ],
      rem.packages.map((p) => ({ pkg: `${p.ecosystem ? `${p.ecosystem}: ` : ""}${p.name}`, vulnerable: p.vulnerable || "-", patched: p.patched || (p.fixed || []).join(", ") || "-" })),
    );
  }
  if (rem.solutions.length) {
    w.h3("Vendor solution");
    rem.solutions.forEach((s) => w.p(s, { color: C.ink }));
  }
  if (rem.workarounds.length) {
    w.h3("Workaround / mitigation");
    rem.workarounds.forEach((s) => w.p(s, { color: C.ink }));
  }
  if (rem.patchRefs.length) {
    w.h3("Patch, mitigation and release-note links");
    w.links(rem.patchRefs.map((x) => ({ label: x.name || x.url, url: x.url, note: x.tags.join(", ") })));
  }

  /* advisories */
  w.h2("Vendor and official advisories");
  const KIND = { vendor: "Vendor advisory", government: "Government", github: "GitHub", database: "Database" };
  w.links(r.advisories.map((a) => ({ label: a.label && a.label !== a.host ? `${a.label} - ${a.url}` : a.url, url: a.url, note: KIND[a.kind] })));

  /* affected products */
  const prods = r.affected.products.filter((p) => p.versions.length);
  if (prods.length || r.affected.cpes.length) {
    w.h2("Affected products");
    for (const p of prods.slice(0, 15)) {
      w.h3(p.name);
      w.bullets(p.versions.slice(0, 20).map((v) => `${v.status === "affected" ? "Affected" : v.status === "unaffected" ? "Not affected" : v.status}: ${v.text}${v.fixed.length ? `  ->  fixed in ${v.fixed.join(", ")}` : ""}`));
    }
    if (!prods.length) {
      for (const c of r.affected.cpes.slice(0, 15)) {
        w.h3(`${c.label} (${c.kind})`);
        const lines = [...c.ranges, ...(c.versions.length ? [`Versions: ${c.versions.join(", ")}${c.moreVersions ? ` and ${c.moreVersions} more` : ""}`] : [])];
        w.bullets(lines.length ? lines : ["All versions listed by NVD"]);
      }
    }
  }

  /* related */
  if (related && (related.kev.length || related.nvd.length)) {
    w.h2(`Related CVEs${related.product ? ` - ${related.product}` : ""}`);
    if (related.kev.length) {
      w.h3("Also exploited in the same product (CISA KEV)");
      w.table(
        [
          { key: "id", label: "CVE", width: 0.2, mono: true, link: (row) => `https://nvd.nist.gov/vuln/detail/${row.id}` },
          { key: "name", label: "Name", width: 0.52 },
          { key: "dateAdded", label: "Added", width: 0.14 },
          { key: "ransom", label: "Ransomware", width: 0.14, tone: (row) => (row.ransom === "Known" ? "critical" : null) },
        ],
        related.kev.map((k) => ({ id: k.id, name: k.name, dateAdded: fmtDate(k.dateAdded), ransom: k.ransomware ? "Known" : "-" })),
      );
    }
    if (related.nvd.length) {
      w.h3(`Newest CVEs for this product (NVD${related.nvdTotal ? `, ${related.nvdTotal} in total` : ""})`);
      w.table(
        [
          { key: "id", label: "CVE", width: 0.2, mono: true, link: (row) => `https://nvd.nist.gov/vuln/detail/${row.id}` },
          { key: "score", label: "Score", width: 0.12, tone: (row) => row.level },
          { key: "kev", label: "KEV", width: 0.08, tone: (row) => (row.kev === "YES" ? "critical" : null) },
          { key: "summary", label: "Summary", width: 0.6 },
        ],
        related.nvd.map((n) => ({ id: n.id, score: n.score != null ? `${n.score.toFixed(1)} ${n.level}` : "-", level: n.level, kev: n.inKev ? "YES" : "-", summary: n.summary })),
      );
    }
  }

  /* all scores */
  if (r.metrics.length > 1) {
    w.h2("All severity scores");
    w.table(
      [
        { key: "version", label: "CVSS", width: 0.1 },
        { key: "score", label: "Score", width: 0.14, tone: (row) => row.level },
        { key: "source", label: "Scored by", width: 0.22 },
        { key: "vector", label: "Vector", width: 0.54, mono: true },
      ],
      r.metrics.map((m) => ({ version: m.version, score: `${m.score.toFixed(1)} ${m.level}`, level: m.level, source: m.source, vector: m.vector || "-" })),
    );
  }

  /* references */
  if (r.references.length) {
    w.h2(`All references (${r.references.length})`);
    w.links(r.references.slice(0, 80).map((x) => ({ label: x.url, url: x.url, note: x.tags.join(", ") || x.host })));
  }

  /* sources */
  w.ensure(70 + r.sources.length * 22); // keep the small sources table on one page
  w.h2("Sources checked");
  w.table(
    [
      { key: "name", label: "Source", width: 0.25 },
      { key: "status", label: "Result", width: 0.15, tone: (row) => (row.status === "error" ? "critical" : row.status === "ok" ? "ok" : null) },
      { key: "note", label: "Note", width: 0.6 },
    ],
    r.sources.map((s) => ({ name: s.name, status: s.status === "ok" ? "OK" : s.status === "none" ? "No data" : "Unreachable", note: s.note })),
  );
  w.muted("Built from free public sources at the time shown. Always confirm versions and fixes with the vendor's own advisory before you change production systems.");

  w.finish(`VulnIntel  ·  ${r.id}  ·  generated ${fmtDate(r.generatedAt, true)}`);
}
