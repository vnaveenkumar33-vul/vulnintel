// Early warning: what is heating up BEFORE it hits the headlines.
//  - EPSS movers: CVEs whose exploit chance jumped in the last 7 days
//    (two full daily EPSS files compared - about 300 000 CVEs each).
//  - CISA KEV trends: additions per month, ransomware share, top vendors,
//    recently added and federal due dates coming up.

import { eachEpssRow, epssDayText } from "../../sources/epss.js";
import { loadKev } from "../../sources/kev.js";
import { enrichMany } from "../../intel/enrich.js";
import { createCache } from "../../lib/cache.js";
import { AppError } from "../../lib/errors.js";
import { own } from "../../lib/text.js";

const DAY = 86_400_000;
const isoDay = (ms) => new Date(ms).toISOString().slice(0, 10);
const cache = createCache({ ttlMs: 3 * 60 * 60 * 1000, max: 2 });
const MOVERS = 60;

async function latestFile(fromMs, tries) {
  for (let i = 0; i < tries; i++) {
    const date = isoDay(fromMs - i * DAY);
    try {
      return { date, text: await epssDayText(date) };
    } catch {
      // not published (yet) - try the day before
    }
  }
  return null;
}

// Compares the two days in one pass and keeps only the result: last week's
// scores sit in two number arrays, and both texts are dropped afterwards.
async function compareDays() {
  const now = await latestFile(Date.now(), 4);
  if (!now) throw new AppError(502, "EPSS_DOWN", "The daily EPSS file could not be downloaded. Try again later.");
  const base = await latestFile(Date.parse(now.date) - 7 * DAY, 3);
  if (!base) throw new AppError(502, "EPSS_DOWN", "Last week's EPSS file could not be downloaded, so there is nothing to compare with.");

  const index = new Map();
  const bScore = [];
  const bPct = [];
  eachEpssRow(base.text, (id, score, pct) => {
    index.set(id, bScore.length);
    bScore.push(score);
    bPct.push(pct);
  });

  const rising = [];
  let total = 0;
  let newTop1 = 0;
  let crossed10 = 0;
  let newCves = 0;
  eachEpssRow(now.text, (id, score, pct) => {
    total++;
    const k = index.get(id);
    const before = k === undefined ? null : bScore[k];
    const pctBefore = k === undefined ? null : bPct[k];
    if (k === undefined) newCves++;
    if (pct >= 0.99 && (pctBefore ?? 0) < 0.99) newTop1++;
    if (score >= 0.1 && (before ?? 0) < 0.1) crossed10++;
    const delta = score - (before ?? 0);
    if (delta >= 0.05) rising.push({ id: own(id), now: score, before, pctNow: pct, pctBefore, delta, isNew: k === undefined });
  });
  rising.sort((a, b) => b.delta - a.delta || b.now - a.now);
  return { date: now.date, baseDate: base.date, total, counts: { rising: rising.length, newTop1, crossed10, newCves }, top: rising.slice(0, MOVERS) };
}

export function epssMovers() {
  return cache.get("movers", async () => {
    const cmp = await compareDays();
    const top = cmp.top;
    const { facts, notes } = await enrichMany(top.map((r) => r.id), { records: true });
    const movers = top.map((r) => {
      const f = facts.get(r.id) || {};
      return {
        ...r,
        title: f.title || null,
        product: f.product || (f.kev ? `${f.kev.vendor} ${f.kev.product}` : null),
        kev: Boolean(f.kev),
        kevDate: f.kev?.dateAdded || null,
        ransomware: Boolean(f.kev?.ransomware),
        tool: f.exploit?.tool || 0,
        poc: f.exploit?.poc || 0,
        scanner: Boolean(f.exploit?.scanner),
        actors: f.actors || 0,
        cvss: f.cvss?.score ?? null,
        level: f.cvss?.level || "none",
      };
    });
    return {
      date: cmp.date,
      baseDate: cmp.baseDate,
      total: cmp.total,
      counts: { ...cmp.counts, notInKev: movers.filter((m) => !m.kev).length },
      movers,
      notes,
    };
  });
}

export async function kevTrends() {
  const kev = await loadKev();
  const now = Date.now();
  const today = isoDay(now);
  const since = (days) => isoDay(now - days * DAY);
  const ransom = (v) => v.knownRansomwareCampaignUse === "Known";

  const months = [];
  const d = new Date();
  for (let i = 23; i >= 0; i--) {
    const m = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - i, 1));
    months.push({ key: m.toISOString().slice(0, 7), label: m.toLocaleString("en-US", { month: "short", year: "2-digit", timeZone: "UTC" }), ransomware: 0, other: 0 });
  }
  const byMonth = new Map(months.map((m) => [m.key, m]));
  const vendors = new Map();
  const y1 = since(365);
  let last12 = 0;
  let last12Ransom = 0;
  for (const v of kev.list) {
    const m = byMonth.get(String(v.dateAdded).slice(0, 7));
    if (m) m[ransom(v) ? "ransomware" : "other"]++;
    if (v.dateAdded >= y1) {
      last12++;
      if (ransom(v)) last12Ransom++;
      const e = vendors.get(v.vendorProject) || { name: v.vendorProject, count: 0, ransomware: 0, products: new Map() };
      e.count++;
      if (ransom(v)) e.ransomware++;
      e.products.set(v.product, (e.products.get(v.product) || 0) + 1);
      vendors.set(v.vendorProject, e);
    }
  }
  const item = (v) => ({ id: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName, dateAdded: v.dateAdded, dueDate: v.dueDate, ransomware: ransom(v), action: String(v.requiredAction || "").slice(0, 220) });
  const recent = kev.list.filter((v) => v.dateAdded >= since(30)).sort((a, b) => b.dateAdded.localeCompare(a.dateAdded)).slice(0, 80).map(item);
  const dueSoon = kev.list.filter((v) => v.dueDate >= today && v.dueDate <= isoDay(now + 21 * DAY)).sort((a, b) => a.dueDate.localeCompare(b.dueDate)).slice(0, 80).map(item);
  return {
    catalogVersion: kev.catalogVersion,
    total: kev.count,
    latest: kev.latestDateAdded,
    stats: {
      last30: kev.list.filter((v) => v.dateAdded >= since(30)).length,
      last12,
      perMonth: Math.round(last12 / 12),
      ransomShare12: last12 ? last12Ransom / last12 : 0,
      ransomAll: kev.list.filter(ransom).length,
      dueSoon: dueSoon.length,
    },
    months: months.map(({ key, label, ransomware, other }) => ({ key, label, ransomware, other })),
    vendors: [...vendors.values()].sort((a, b) => b.count - a.count).slice(0, 12).map((v) => ({ name: v.name, count: v.count, ransomware: v.ransomware, products: [...v.products.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([p, n]) => `${p} (${n})`) })),
    recent,
    dueSoon,
  };
}
