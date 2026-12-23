// Internet exposure check -> PDF.

import { C, startPdf } from "../../pdf/kit.js";
import { contextBox, decisionCounts, methodNotes, priorityTable } from "../../intel/pdf.js";
import { countRows } from "../../intel/rows.js";
import { DECISION_INFO } from "../../intel/ssvc.js";

export function writeExposurePdf(res, d, ctx) {
  const day = new Date().toISOString().slice(0, 10);
  const c = countRows(d.rows);
  const w = startPdf(res, { filename: `VulnIntel-Exposure-${day}.pdf`, title: "VulnIntel - Internet exposure check", subject: "Public IP exposure (Shodan InternetDB)" });
  w.cover({
    kicker: "VulnIntel  ·  Internet exposure check",
    title: `${d.checked} public address${d.checked === 1 ? "" : "es"} checked`,
    subtitle: `${d.seen} seen by Shodan · ${d.openPorts} open ports · ${d.risky} risky services · ${d.rows.length} CVEs by software version`,
    badge: { big: String(d.compromised || c.kev), small: d.compromised ? "LOOK COMPROMISED" : "EXPLOITED CVES (KEV)", color: d.compromised || c.kev ? C.sev.critical : C.sev.low },
    meta: `Generated ${new Date().toLocaleString("en-IN")}  ·  Sources: Shodan InternetDB (already-collected scan data), CISA KEV, FIRST EPSS, CVE.org, Metasploit, Exploit-DB`,
  });
  w.callout({ title: "How to read this", body: "VulnIntel did not scan anything. It read what Shodan's own internet-wide scans have already seen. CVEs are matched from software version banners, so some may already be patched (backported fixes) - confirm on the host. Only check addresses you own or are authorised to assess.", tone: "info" });
  if (d.compromised) w.callout({ title: `${d.compromised} address${d.compromised === 1 ? "" : "es"} may be compromised`, body: "Shodan tagged them as compromised, malware, C2 or DoublePulsar. Treat as an incident: isolate, investigate, and involve your incident response team.", tone: "critical" });
  for (const n of [...d.notes, ...d.skipped.slice(0, 10).map((s) => `Skipped: ${s}`)]) w.callout({ title: "Note", body: n, tone: "medium" });

  w.h2("Addresses");
  w.table(
    [
      { key: "ip", label: "IP", width: 0.176, mono: true, link: (r) => `https://www.shodan.io/host/${r.ip}` },
      { key: "names", label: "Name / from", width: 0.18 },
      { key: "portText", label: "Open ports", width: 0.19 },
      { key: "riskText", label: "Risky / tags", width: 0.214, tone: (r) => (r.critical ? "critical" : r.riskText !== "-" ? "high" : null) },
      { key: "cveText", label: "CVEs", width: 0.08 },
      { key: "kevText", label: "KEV", width: 0.06, tone: (r) => (r.kev ? "critical" : null) },
      { key: "worstText", label: "Worst", width: 0.1, tone: (r) => (r.worst ? DECISION_INFO[r.worst].tone : null) },
    ],
    d.hosts.map((h) => ({
      ...h,
      names: [h.hostnames.slice(0, 2).join(", "), h.from !== h.ip ? `(${h.from})` : ""].filter(Boolean).join(" ") || "-",
      portText: h.seen ? h.ports.join(", ") || "none" : h.failed ? "check failed" : "no Shodan data",
      riskText: [...h.risky.map((r) => `${r.name} ${r.port}`), ...h.flags.filter((f) => f.tone !== "info").map((f) => f.tag)].join(", ") || "-",
      critical: h.flags.some((f) => f.tone === "critical"),
      cveText: String(h.cveCount),
      kevText: h.kev ? String(h.kev) : "-",
      worstText: h.worst ? DECISION_INFO[h.worst].label : "-",
    })),
  );
  const risky = d.hosts.flatMap((h) => h.risky.map((r) => ({ ...r, ip: h.ip })));
  if (risky.length) {
    w.h2("Risky services open to the internet");
    w.table(
      [{ key: "ip", label: "IP", width: 0.18, mono: true }, { key: "svc", label: "Service", width: 0.2 }, { key: "why", label: "Why it matters", width: 0.62 }],
      risky.slice(0, 200).map((r) => ({ ip: r.ip, svc: `${r.name} (${r.port})`, why: r.why })),
    );
  }
  w.h2("Your environment");
  contextBox(w, ctx);
  w.h2("Decisions");
  decisionCounts(w, c);
  if (d.rows.length) {
    w.h2(`CVEs by software version${d.rows.length > 400 ? " (top 400)" : ""}`);
    priorityTable(w, d.rows.slice(0, 400), [{ key: "hostText", label: "Hosts", width: 0.14, value: (r) => `${r.hostCount}: ${r.hosts.slice(0, 2).join(", ")}${r.hostCount > 2 ? " ..." : ""}` }]);
  }
  methodNotes(w);
  w.finish(`VulnIntel · Internet exposure check · ${day}`);
}
