// Early warning -> PDF.

import { C, fmtDate, startPdf } from "../../pdf/kit.js";

const pct = (v) => (v == null ? "-" : v >= 0.9999 ? ">99.99%" : `${(v * 100).toFixed(v < 0.01 ? 2 : 1)}%`);

export function writeWatchPdf(res, { epss, epssError, kev }) {
  const day = new Date().toISOString().slice(0, 10);
  const w = startPdf(res, { filename: `VulnIntel-EarlyWarning-${day}.pdf`, title: `VulnIntel - Early warning ${day}`, subject: "EPSS movers and CISA KEV trends" });
  const notKev = epss ? epss.movers.filter((m) => !m.kev) : [];
  w.cover({
    kicker: "VulnIntel  ·  Early warning",
    title: "What is heating up",
    subtitle: epss ? `EPSS ${fmtDate(epss.baseDate)} -> ${fmtDate(epss.date)}  ·  CISA KEV catalog ${kev?.catalogVersion || "-"}` : `CISA KEV catalog ${kev?.catalogVersion || "-"}`,
    badge: { big: String(notKev.length), small: "RISING, NOT IN KEV", color: notKev.length ? C.sev.high : C.sev.low },
    meta: `Generated ${new Date().toLocaleString("en-IN")}  ·  Sources: FIRST EPSS daily files, CISA KEV, CVE.org, Metasploit, Exploit-DB, MITRE ATT&CK`,
  });

  if (epss) {
    w.h2("EPSS movers - exploit chance jumped in 7 days");
    w.facts([
      ["CVEs up 5+ points", String(epss.counts.rising)],
      ["New in the top 1%", String(epss.counts.newTop1), epss.counts.newTop1 ? "high" : null],
      ["Crossed 10% chance", String(epss.counts.crossed10)],
      ["Of the top 60: not in KEV yet", String(epss.counts.notInKev), epss.counts.notInKev ? "high" : null],
    ], 4);
    w.muted("EPSS (FIRST.org) is the chance a CVE is exploited in the next 30 days. A big jump usually means new exploit code, scanning or news. Ones not yet in CISA KEV are the early warnings.");
    w.table(
      [
        { key: "id", label: "CVE", width: 0.176, mono: true, link: (r) => `https://nvd.nist.gov/vuln/detail/${r.id}` },
        { key: "title", label: "Title / product", width: 0.306 },
        { key: "move", label: "EPSS before -> now", width: 0.16 },
        { key: "pctNowText", label: "Percentile", width: 0.12 },
        { key: "kevText", label: "In KEV", width: 0.08, tone: (r) => (r.kev ? "critical" : null) },
        { key: "xp", label: "Exploit", width: 0.092, tone: (r) => (r.tool || r.poc ? "high" : null) },
        { key: "cvssText", label: "CVSS", width: 0.066, tone: (r) => (["critical", "high"].includes(r.level) ? r.level : null) },
      ],
      epss.movers.map((m) => ({
        ...m,
        title: [m.title, m.product].filter(Boolean).join(" - ") || "-",
        move: `${m.before == null ? "new" : pct(m.before)} -> ${pct(m.now)}`,
        pctNowText: pct(m.pctNow),
        kevText: m.kev ? "KEV" : "not yet",
        xp: m.tool ? "Tool" : m.poc ? "PoC" : "-",
        cvssText: m.cvss != null ? m.cvss.toFixed(1) : "-",
      })),
    );
  } else if (epssError) {
    w.callout({ title: "EPSS movers unavailable", body: epssError, tone: "medium" });
  }

  if (kev) {
    w.h2("CISA KEV trends");
    w.facts([
      ["In the catalog", String(kev.total)],
      ["Added last 30 days", String(kev.stats.last30), kev.stats.last30 ? "high" : null],
      ["Added last 12 months", String(kev.stats.last12)],
      ["Ransomware share (12 mo)", pct(kev.stats.ransomShare12)],
    ], 4);
    w.h3("Added per month (last 24 months)");
    w.table(
      [{ key: "label", label: "Month", width: 0.25 }, { key: "other", label: "Other", width: 0.25 }, { key: "ransomware", label: "Known ransomware use", width: 0.25 }, { key: "total", label: "Total", width: 0.25 }],
      [...kev.months].reverse().map((m) => ({ label: m.label, other: String(m.other), ransomware: String(m.ransomware), total: String(m.other + m.ransomware) })),
    );
    w.h3("Most-added vendors (last 12 months)");
    w.table(
      [{ key: "name", label: "Vendor", width: 0.22 }, { key: "count", label: "Added", width: 0.1 }, { key: "ransomware", label: "Ransomware", width: 0.14 }, { key: "products", label: "Top products", width: 0.54 }],
      kev.vendors.map((v) => ({ name: v.name, count: String(v.count), ransomware: String(v.ransomware), products: v.products.join(", ") })),
    );
    const list = (title, rows, dateKey, dateLabel) => {
      if (!rows.length) return;
      w.h3(title);
      w.table(
        [{ key: "id", label: "CVE", width: 0.176, mono: true, link: (r) => `https://nvd.nist.gov/vuln/detail/${r.id}` }, { key: "what", label: "Vulnerability", width: 0.5 }, { key: "rw", label: "Ransomware", width: 0.14, tone: (r) => (r.ransomware ? "critical" : null) }, { key: "date", label: dateLabel, width: 0.184 }],
        rows.map((r) => ({ ...r, what: `${r.vendor} ${r.product}: ${r.name}`, rw: r.ransomware ? "Known" : "-", date: fmtDate(r[dateKey]) })),
      );
    };
    list("Added in the last 30 days", kev.recent, "dateAdded", "Added");
    list("US federal due dates in the next 21 days", kev.dueSoon, "dueDate", "Due");
  }
  w.finish(`VulnIntel · Early warning · ${day}`);
}
