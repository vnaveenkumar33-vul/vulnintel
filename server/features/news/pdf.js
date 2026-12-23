// Today's News -> PDF briefing (respects the filter chosen on screen).

import { C, fmtDate, pdfText as pdfSafe, startPdf } from "../../pdf/kit.js";
import { filterNews } from "./service.js";

const WINDOW = { 1: "last 24 hours", 3: "last 3 days", 7: "last 7 days" };

export function writeNewsPdf(res, news, filter) {
  const { kevItems, items } = filterNews(news, filter);
  const tagLabel = filter.tag && filter.tag !== "all" ? news.tags[filter.tag]?.label : null;
  const stamp = new Date().toISOString().slice(0, 10);

  const w = startPdf(res, {
    filename: `VulnIntel-news-${stamp}${filter.tag && filter.tag !== "all" ? `-${filter.tag}` : ""}.pdf`,
    title: "VulnIntel - security news briefing",
  });

  w.cover({
    kicker: "VulnIntel  ·  Security news briefing",
    title: tagLabel ? `${tagLabel} news` : "Today's security news",
    subtitle: `Zero-days, exploited vulnerabilities, ransomware, breaches and vendor advisories - ${WINDOW[news.days] || `last ${news.days} days`}.`,
    badge: { big: String(kevItems.length + items.length), small: "ITEMS", color: C.accent },
    meta: `Generated ${fmtDate(news.generatedAt, true)}${filter.q ? `  ·  Search: "${filter.q}"` : ""}${filter.source && filter.source !== "all" ? `  ·  Source: ${filter.source}` : ""}`,
  });

  const c = news.counts;
  w.facts([
    ["Newly exploited (CISA KEV)", String(c.kev), c.kev ? "critical" : null],
    ["Zero-day", String(c.zeroday), c.zeroday ? "critical" : null],
    ["Exploited", String(c.exploited), c.exploited ? "critical" : null],
    ["Ransomware", String(c.ransomware), c.ransomware ? "high" : null],
    ["Breach / leak", String(c.breach), c.breach ? "high" : null],
    ["Patches & advisories", String(c.advisory)],
  ]);
  if (news.kevMeta) {
    w.muted(`CISA KEV catalog ${news.kevMeta.catalogVersion}: ${news.kevMeta.count.toLocaleString("en-IN")} CVEs, last addition ${fmtDate(news.kevMeta.latestDateAdded)}. Counts above are for the whole window; the lists below follow your filter.`);
  }

  if (kevItems.length) {
    w.h2(`Newly exploited - added to CISA KEV (${kevItems.length})`);
    w.table(
      [
        { key: "cve", label: "CVE", width: 0.19, mono: true, link: (row) => `https://nvd.nist.gov/vuln/detail/${row.cve}` },
        { key: "name", label: "Vulnerability", width: 0.43 },
        { key: "added", label: "Added", width: 0.13 },
        { key: "due", label: "Fix by", width: 0.13 },
        { key: "ransom", label: "Ransomware", width: 0.12, tone: (row) => (row.ransom === "Known" ? "critical" : null) },
      ],
      kevItems.map((k) => ({ cve: k.cves[0], name: k.kev.name, added: fmtDate(k.date.slice(0, 10)), due: fmtDate(k.kev.dueDate), ransom: k.kev.ransomware ? "Known" : "-" })),
    );
  }

  const groups = [
    ["zeroday", "Zero-day"],
    ["exploited", "Exploited in the wild"],
    ["ransomware", "Ransomware"],
    ["breach", "Breaches and data leaks"],
    ["advisory", "Patches and vendor advisories"],
    ["general", "Other security news"],
  ];
  const placed = new Set();
  for (const [tag, title] of groups) {
    const list = items.filter((it) => !placed.has(it.id) && it.tags.includes(tag));
    if (!list.length) continue;
    w.h2(`${title} (${list.length})`);
    for (const it of list) {
      placed.add(it.id);
      const tags = it.tags.map((t) => news.tags[t]?.label || t).join(", ");
      const head = `${it.source.name}  ·  ${fmtDate(it.date, true)}  ·  ${tags}${it.cves.length ? `  ·  ${it.cves.slice(0, 6).join(", ")}` : ""}`;
      const h = w.measure(it.title, { size: 10.5, font: "Helvetica-Bold" }) + w.measure(it.summary, { size: 9 }) + 26;
      w.ensure(Math.min(h, 120));
      w.doc.fillColor(C.link).font("Helvetica-Bold").fontSize(10.5).text(pdfSafe(it.title), w.left, w.doc.y, { width: w.width, link: it.link || undefined });
      w.doc.fillColor(it.kevCves.length ? C.sev.critical : C.faint).font("Helvetica").fontSize(8).text(pdfSafe(head), w.left, w.doc.y + 2, { width: w.width });
      if (it.summary) w.doc.fillColor(C.sub).font("Helvetica").fontSize(9).text(pdfSafe(it.summary), w.left, w.doc.y + 3, { width: w.width, lineGap: 1.5 });
      w.doc.y += 9;
      w.doc.x = w.left;
    }
  }

  if (!kevItems.length && !items.length) w.callout({ title: "Nothing in this window", body: "No items match this filter. Try a longer window (3 or 7 days) or another category.", tone: "none" });

  w.h2("Sources");
  w.table(
    [
      { key: "name", label: "Source", width: 0.4 },
      { key: "type", label: "Type", width: 0.2 },
      { key: "count", label: "Items", width: 0.12 },
      { key: "status", label: "Status", width: 0.28, tone: (row) => (row.status === "OK" ? "ok" : "critical") },
    ],
    news.sources.map((s) => ({ name: s.name, type: s.type, count: String(s.count), status: s.ok ? "OK" : `Failed: ${s.error || ""}` })),
  );
  w.muted("Headlines and summaries belong to their publishers; open the links for the full story. Categories are assigned automatically from the words used.");

  w.finish(`VulnIntel  ·  Security news briefing  ·  generated ${fmtDate(news.generatedAt, true)}`);
}
