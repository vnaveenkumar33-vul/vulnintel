// Patch Tuesday: Microsoft's monthly security updates, ranked by real-world
// threat (Microsoft "exploited / publicly disclosed", CISA KEV, EPSS, public
// exploits) with CISA SSVC decisions and the KB updates to install.

import { msrcMonth, msrcReleases, monthLabel, validReleaseId } from "../../sources/msrc.js";
import { applySsvc, enrichMany, priorityScore } from "../../intel/enrich.js";
import { countRows, sortRows, toRow } from "../../intel/rows.js";
import { createCache } from "../../lib/cache.js";
import { badRequest } from "../../lib/errors.js";

const factCache = createCache({ ttlMs: 30 * 60 * 1000, max: 4 });

export async function releases() {
  const list = await msrcReleases();
  return list.slice(0, 40).map((r) => ({ ...r, label: r.monthly ? monthLabel(r.id) : r.title }));
}

async function monthFacts(id) {
  return factCache.get(id, async () => {
    const m = await msrcMonth(id);
    const byId = new Map(m.items.map((i) => [i.id, i]));
    const cvss = new Map(m.items.filter((i) => i.cvss).map((i) => [i.id, { score: i.cvss.score, vector: i.cvss.vector, version: "3.1" }]));
    const { facts, notes } = await enrichMany([...byId.keys()], { records: false, cvss });
    for (const f of facts.values()) {
      const it = byId.get(f.id);
      f.title = it.title;
      f.product = it.tag;
      if (!f.kev && it.exploited) f.ssvc = { exploitation: "active", source: "Microsoft" };
      else if (!f.kev && !f.exploit.tool && !f.exploit.poc && (it.disclosed || ["P", "F", "H"].includes(it.maturity))) {
        f.ssvc = { exploitation: "poc", pocWhy: it.disclosed ? "publicly disclosed (Microsoft)" : "exploit code exists (Microsoft)" };
      }
      f.score = Math.min(100, priorityScore(f) + (/more likely/i.test(it.assessment || "") ? 5 : 0));
    }
    return { m, byId, facts, notes };
  });
}

const count = (list, key) => {
  const map = new Map();
  for (const r of list) {
    const k = key(r);
    if (!k) continue;
    const e = map.get(k) || { name: k, count: 0, critical: 0, exploited: 0 };
    e.count++;
    if (r.severity === "Critical") e.critical++;
    if (r.msExploited || r.kev) e.exploited++;
    map.set(k, e);
  }
  return [...map.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
};

export async function patchMonth(idRaw, ctx) {
  const list = await msrcReleases();
  const id = idRaw ? String(idRaw) : list.find((r) => r.monthly)?.id;
  if (!validReleaseId(id) || !list.some((r) => r.id === id)) throw badRequest("Pick a month from the list.");
  const { m, byId, facts, notes } = await monthFacts(id);
  const monthStart = `${m.released.slice(0, 7)}-01`;

  const rows = applySsvc([...facts.values()].map((f) => ({ ...f })), ctx).map((f) => {
    const it = byId.get(f.id);
    return Object.assign(toRow(f), {
      severity: it.severity,
      impact: it.impact,
      assessment: it.assessment,
      maturity: it.maturity,
      msExploited: it.exploited,
      disclosed: it.disclosed,
      action: it.action,
      tag: it.tag,
      how: it.how,
      cwe: it.cwe,
      kbs: it.kbs.slice(0, 8),
      kbCount: it.kbCount,
      products: it.products.slice(0, 12),
      productCount: it.productCount,
      first: it.first,
      isNew: !it.first || it.first >= monthStart,
      url: it.url,
    });
  });
  sortRows(rows);

  const kbMap = new Map();
  for (const it of m.items) {
    for (const k of it.kbs) {
      const e = kbMap.get(k.kb) || { ...k, cves: 0, critical: 0, exploited: 0, products: new Set() };
      e.cves++;
      if (it.severity === "Critical") e.critical++;
      if (it.exploited) e.exploited++;
      for (const name of k.for || []) e.products.add(name);
      kbMap.set(k.kb, e);
    }
  }
  const kbs = [...kbMap.values()]
    .sort((a, b) => b.exploited - a.exploited || b.cves - a.cves)
    .slice(0, 25)
    .map((k) => ({ kb: k.kb, url: k.url, type: k.type, restart: k.restart, fixedBuild: k.fixedBuild, cves: k.cves, critical: k.critical, exploited: k.exploited, areas: [...k.products].slice(0, 3), more: Math.max(0, k.products.size - 3) }));

  const zeroDays = rows.filter((r) => r.msExploited || r.disclosed || r.kev);
  const c = countRows(rows);
  return {
    id,
    label: monthLabel(id),
    title: m.title,
    released: m.released,
    updated: m.updated,
    url: m.url,
    stats: {
      total: rows.length,
      isNew: rows.filter((r) => r.isNew).length,
      critical: rows.filter((r) => r.severity === "Critical").length,
      important: rows.filter((r) => r.severity === "Important").length,
      exploited: rows.filter((r) => r.msExploited).length,
      kev: c.kev,
      disclosed: rows.filter((r) => r.disclosed).length,
      moreLikely: rows.filter((r) => /more likely/i.test(r.assessment || "")).length,
      noAction: rows.filter((r) => !r.action).length,
      act: c.act,
      attend: c.attend,
    },
    byImpact: count(rows, (r) => r.impact),
    byArea: count(rows, (r) => r.tag).slice(0, 15),
    kbs,
    zeroDays,
    rows,
    others: { total: m.others.reduce((s, o) => s + o.count, 0), top: m.others.slice(0, 6) },
    notes,
  };
}
