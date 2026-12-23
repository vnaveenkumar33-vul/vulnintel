// Microsoft Security Response Center (MSRC) - the official monthly security
// update guide in CVRF format. Free, no key. One month is ~25 MB of JSON, so
// it is turned into a small summary and the raw document is dropped.

import { fetchJson } from "../lib/http.js";
import { createCache } from "../lib/cache.js";

const BASE = "https://api.msrc.microsoft.com/cvrf/v3.0";
const HEADERS = { Accept: "application/json" };
const releaseCache = createCache({ ttlMs: 3 * 60 * 60 * 1000, max: 2 });
const monthCache = createCache({ ttlMs: 6 * 60 * 60 * 1000, max: 4 });

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const SEV_RANK = { Critical: 4, Important: 3, Moderate: 2, Low: 1 };
const text = (html) => String(html || "").replace(/<[^>]*>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/\s+/g, " ").trim();

export function validReleaseId(id) {
  return /^(\d{4}-[A-Z][a-z]{2}|[A-Z][a-z]{2}-\d{4})(-[A-Za-z0-9]{1,20})?$/.test(String(id || ""));
}

/** All monthly update documents, newest first. Monthly Patch Tuesday ones are marked. */
export function msrcReleases() {
  return releaseCache.get("all", async () => {
    const data = await fetchJson(`${BASE}/updates`, { source: "msrc", headers: HEADERS, timeoutMs: 30_000 });
    return (data?.value || [])
      .filter((u) => validReleaseId(u.ID))
      .map((u) => ({
        id: u.ID,
        title: u.DocumentTitle || u.ID,
        released: String(u.InitialReleaseDate || "").slice(0, 10),
        updated: String(u.CurrentReleaseDate || "").slice(0, 10),
        monthly: /^\d{4}-[A-Z][a-z]{2}$/.test(u.ID) && /security updates$/i.test(u.DocumentTitle || ""),
      }))
      .sort((a, b) => b.released.localeCompare(a.released));
  });
}

function productNames(tree) {
  const map = new Map();
  for (const p of tree?.FullProductName || []) map.set(p.ProductID, p.Value);
  const walk = (items) => {
    for (const it of items || []) {
      if (it.ProductID && it.Value && !map.has(it.ProductID)) map.set(it.ProductID, it.Value);
      walk(it.Items);
    }
  };
  walk(tree?.Branch);
  return map;
}

function parseVuln(v, names) {
  const notes = v.Notes || [];
  const threats = v.Threats || [];
  const impacts = new Map();
  let severity = null;
  let status = "";
  for (const t of threats) {
    const val = t.Description?.Value || "";
    if (t.Type === 0 && val) impacts.set(val, (impacts.get(val) || 0) + 1);
    else if (t.Type === 3 && SEV_RANK[val] && (!severity || SEV_RANK[val] > SEV_RANK[severity])) severity = val;
    else if (t.Type === 1 && val) status = val;
  }
  const flag = (k) => new RegExp(`${k}:\\s*Yes`, "i").test(status);
  const assess = (status.match(/Latest Software Release:\s*([^;]+)/i) || [])[1]?.trim() || null;

  let cvss = null;
  for (const s of v.CVSSScoreSets || []) {
    if (typeof s.BaseScore === "number" && (!cvss || s.BaseScore > cvss.score)) cvss = { score: s.BaseScore, vector: s.Vector || null };
  }
  const maturity = cvss?.vector?.match(/\/E:([UPFHX])/)?.[1] || null;
  if (cvss?.vector) cvss.vector = cvss.vector.replace(/\/(E|RL|RC):[A-Z]/g, "");

  const kbs = new Map();
  for (const r of v.Remediations || []) {
    const kb = r.Description?.Value;
    if (r.Type !== 2 || !/^\d{6,8}$/.test(kb || "") || kbs.has(kb)) continue;
    kbs.set(kb, {
      kb: `KB${kb}`,
      url: /^https:\/\//.test(r.URL || "") ? r.URL : `https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB${kb}`,
      type: r.SubType || "Security Update",
      restart: r.RestartRequired?.Value || null,
      supersedes: /^\d{6,8}$/.test(r.Supercedence || "") ? `KB${r.Supercedence}` : null,
      fixedBuild: r.FixedBuild || null,
      for: [...new Set((r.ProductID || []).map((id) => names.get(id)).filter(Boolean))].slice(0, 8),
    });
  }
  const pids = new Set((v.ProductStatuses || []).flatMap((s) => s.ProductID || []));
  const products = [...new Set([...pids].map((id) => names.get(id)).filter(Boolean))];
  const revs = (v.RevisionHistory || []).map((r) => String(r.Date || "").slice(0, 10)).filter(Boolean).sort();
  const faqHow = notes.filter((n) => n.Type === 4).map((n) => text(n.Value)).find((t) => /how could an attacker exploit/i.test(t));

  return {
    id: v.CVE,
    title: text(v.Title?.Value),
    tag: notes.find((n) => n.Type === 7)?.Title || null,
    description: text(notes.find((n) => n.Type === 2)?.Value).slice(0, 400) || null,
    how: faqHow ? faqHow.replace(/^how could an attacker exploit (this|the) vulnerability\?\s*/i, "").slice(0, 400) : null,
    impact: [...impacts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || null,
    severity,
    exploited: flag("Exploited"),
    disclosed: flag("Publicly Disclosed"),
    assessment: assess,
    maturity,
    cvss,
    cwe: (v.CWE || [])[0] ? `${v.CWE[0].ID} ${v.CWE[0].Value || ""}`.trim() : null,
    action: notes.find((n) => n.Type === 6)?.Value !== "No",
    kbs: [...kbs.values()].slice(0, 40),
    kbCount: kbs.size,
    products: products.slice(0, 40),
    productCount: products.length,
    first: revs[0] || null,
    last: revs[revs.length - 1] || null,
    url: `https://msrc.microsoft.com/update-guide/vulnerability/${v.CVE}`,
  };
}

/** One month: only Microsoft's own CVEs (other vendors' CVEs in the guide are counted, not listed). */
export function msrcMonth(id) {
  if (!validReleaseId(id)) throw new Error("bad release id");
  return monthCache.get(id, async () => {
    const d = await fetchJson(`${BASE}/cvrf/${encodeURIComponent(id)}`, { source: "msrc", headers: HEADERS, timeoutMs: 90_000, maxBytes: 120 * 1048576 });
    const names = productNames(d?.ProductTree);
    const others = new Map();
    const items = [];
    for (const v of d?.Vulnerability || []) {
      if (!/^CVE-\d{4}-\d{4,}$/.test(v.CVE || "")) continue;
      const cna = (v.Notes || []).find((n) => n.Type === 8)?.Title || "Unknown";
      if (cna !== "Microsoft") {
        others.set(cna, (others.get(cna) || 0) + 1);
        continue;
      }
      items.push(parseVuln(v, names));
    }
    const released = String(d?.DocumentTracking?.InitialReleaseDate || "").slice(0, 10);
    return {
      id,
      title: d?.DocumentTitle?.Value || id,
      released,
      updated: String(d?.DocumentTracking?.CurrentReleaseDate || "").slice(0, 10),
      items,
      others: [...others.entries()].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })),
      url: `https://msrc.microsoft.com/update-guide/releaseNote/${id}`,
    };
  });
}

export const monthLabel = (id) => {
  const m = String(id).match(/^(\d{4})-([A-Z][a-z]{2})$/) || String(id).match(/^([A-Z][a-z]{2})-(\d{4})$/);
  if (!m) return id;
  const [y, mon] = /^\d/.test(m[1]) ? [m[1], m[2]] : [m[2], m[1]];
  const i = MONTHS.indexOf(mon);
  return i < 0 ? id : `${new Date(Date.UTC(+y, i, 1)).toLocaleString("en-US", { month: "long", timeZone: "UTC" })} ${y}`;
};
