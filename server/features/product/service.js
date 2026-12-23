// Product / version check: find the product in NVD's dictionary, list every
// CVE NVD matches to that exact version, explain WHY it matches (version
// range / exact version / "all versions"), and work out the upgrade target.

import { cvesForCpe, searchCpes } from "../../sources/nvd.js";
import { applySsvc, enrichMany } from "../../intel/enrich.js";
import { sortRows, toRow } from "../../intel/rows.js";
import { collectMetrics, levelOf } from "../cve/cvss.js";
import { createCache } from "../../lib/cache.js";
import { compareVersions, isConcrete, maxVersion } from "../../lib/version.js";
import { badRequest } from "../../lib/errors.js";
import { clamp } from "../../lib/text.js";

const PART = { a: "Application", o: "Operating system / firmware", h: "Hardware" };
const pretty = (s) => String(s || "").replace(/\\(.)/g, "$1").replace(/_/g, " ");

const searchCache = createCache({ ttlMs: 24 * 60 * 60 * 1000, max: 100 });
const checkCache = createCache({ ttlMs: 30 * 60 * 1000, max: 40 });

export function cleanBase(cpe) {
  const s = String(cpe || "").trim();
  if (!/^cpe:2\.3:[aoh]:[^:\s*?]{1,100}:[^:\s*?]{1,100}$/.test(s)) throw badRequest("Pick a product from the search list first.");
  return s;
}
export function cleanVersion(v) {
  const s = String(v || "").trim();
  if (!/^[A-Za-z0-9][\w.+~-]{0,39}$/.test(s)) throw badRequest("Type a version like 9.0.80 (letters, numbers, dots and dashes only).");
  return s;
}

/** Products (vendor + product) for a search word, best matches first. */
export function searchProducts(q) {
  const query = String(q || "").trim().replace(/\s+/g, " ");
  if (query.length < 2 || query.length > 60) throw badRequest("Type 2 to 60 letters, for example: tomcat, fortios, exchange server.");
  return searchCache.get(query.toLowerCase(), async () => {
    const { total, products } = await searchCpes(query);
    const groups = new Map();
    const words = query.toLowerCase().split(" ");
    for (const c of products) {
      const p = c.cpeName.split(":");
      if (p.length < 6) continue;
      const key = `cpe:2.3:${p[2]}:${p[3]}:${p[4]}`;
      const g = groups.get(key) || { cpe: key, part: p[2], kind: PART[p[2]] || "Product", vendor: pretty(p[3]), product: pretty(p[4]), title: "", count: 0, versions: new Set() };
      g.count++;
      if (isConcrete(p[5]) && g.versions.size < 400) g.versions.add(p[5].replace(/\\/g, ""));
      if (!g.title) g.title = String(c.titles?.find((t) => t.lang === "en")?.title || "").replace(/\s+v?\d[\w.\-]*(\s.*)?$/, "").trim();
      groups.set(key, g);
    }
    const score = (g) => {
      const name = `${g.vendor} ${g.product}`.toLowerCase();
      let s = Math.log2(1 + g.count);
      if (words.every((w) => g.product.toLowerCase().includes(w))) s += 6;
      if (g.product.toLowerCase() === query.toLowerCase().replace(/ /g, " ")) s += 6;
      if (words.every((w) => name.includes(w))) s += 3;
      return s;
    };
    const list = [...groups.values()].sort((a, b) => score(b) - score(a)).slice(0, 25).map((g) => {
      const versions = [...g.versions].sort((a, b) => compareVersions(b, a));
      return { cpe: g.cpe, kind: g.kind, vendor: g.vendor, product: g.product, title: g.title || `${g.vendor} ${g.product}`, cpeCount: g.count, examples: versions.slice(0, 8) };
    });
    return { query, total, products: list, partial: total > products.length };
  });
}

/** How one NVD CVE matches the product + version. */
function matchOf(cve, vendor, product, version) {
  let best = null;
  const rank = { range: 3, exact: 3, any: 1 };
  const walk = (nodes) => {
    for (const node of nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable) continue;
        const p = String(m.criteria || "").split(":");
        if (p[3] !== vendor || p[4] !== product) continue;
        let hit = null;
        const hasRange = m.versionStartIncluding || m.versionStartExcluding || m.versionEndIncluding || m.versionEndExcluding;
        if (hasRange) {
          const okStart = (!m.versionStartIncluding || compareVersions(version, m.versionStartIncluding) >= 0) && (!m.versionStartExcluding || compareVersions(version, m.versionStartExcluding) > 0);
          const okEnd = (!m.versionEndExcluding || compareVersions(version, m.versionEndExcluding) < 0) && (!m.versionEndIncluding || compareVersions(version, m.versionEndIncluding) <= 0);
          if (okStart && okEnd) {
            const text = [m.versionStartIncluding ? `from ${m.versionStartIncluding}` : m.versionStartExcluding ? `after ${m.versionStartExcluding}` : null, m.versionEndExcluding ? `before ${m.versionEndExcluding}` : m.versionEndIncluding ? `up to ${m.versionEndIncluding}` : null].filter(Boolean).join(" ");
            hit = { type: "range", text, fixed: m.versionEndExcluding || null, afterIncl: m.versionEndIncluding || null };
          }
        } else if (isConcrete(p[5])) {
          if (compareVersions(p[5].replace(/\\/g, ""), version) === 0) hit = { type: "exact", text: `version ${p[5].replace(/\\/g, "")}`, fixed: null, afterIncl: null };
        } else {
          hit = { type: "any", text: "NVD lists every version", fixed: null, afterIncl: null };
        }
        if (hit && (!best || rank[hit.type] > rank[best.type])) best = hit;
      }
      walk(node.children);
    }
  };
  for (const cfg of cve.configurations || []) walk(cfg.nodes);
  // NVD's broad search returned it, but none of its version data includes this version
  return best || { type: "none", text: "version not in NVD's affected list", fixed: null, afterIncl: null };
}

async function loadCheck(base, version) {
  return checkCache.get(`${base}|${version}`, async () => {
    const [, , , vendor, product] = base.split(":");
    const { total, items } = await cvesForCpe(`${base}:${version}`);
    const info = new Map();
    const cvss = new Map();
    for (const cve of items) {
      const best = collectMetrics(cve, null, null)[0];
      if (best) cvss.set(cve.id, { score: best.score, vector: best.vector, version: best.version });
      const d = (cve.descriptions || []).find((x) => x.lang === "en")?.value || "";
      info.set(cve.id, { match: matchOf(cve, vendor, product, version), summary: clamp(d.replace(/\s+/g, " "), 170), published: cve.published?.slice(0, 10) || null });
    }
    const { facts, notes } = await enrichMany([...info.keys()], { records: false, cvss });
    return { vendor, product, total, truncated: total > items.length, info, facts, notes };
  });
}

export async function checkProduct(baseRaw, versionRaw, ctx) {
  const base = cleanBase(baseRaw);
  const version = cleanVersion(versionRaw);
  const data = await loadCheck(base, version);
  const rows = applySsvc([...data.facts.values()].map((f) => ({ ...f })), ctx).map((f) => {
    const i = data.info.get(f.id);
    const r = toRow(f);
    r.title = i.summary;
    r.match = i.match;
    r.published = i.published;
    if (!f.cvss) r.level = "none";
    else r.level = levelOf(f.cvss.score);
    return r;
  });
  sortRows(rows);
  const main = rows.filter((r) => r.match.type === "range" || r.match.type === "exact");
  const possible = rows.filter((r) => r.match.type === "any");
  const excluded = rows.filter((r) => r.match.type === "none").map((r) => ({ id: r.id, title: r.title, kev: r.kev, cvss: r.cvss, level: r.level }));

  // upgrade target: the highest "fixed in" among version-range matches
  const fixes = main.map((r) => r.match.fixed).filter((v) => v && compareVersions(v, version) > 0);
  const laterThan = main.map((r) => r.match.afterIncl).filter(Boolean);
  const to = maxVersion(fixes);
  const after = maxVersion(laterThan);
  const noFix = main.filter((r) => !r.match.fixed && !r.match.afterIncl).length;
  // best upgrade that stays on the same branch (e.g. 7.2.x)
  const branch = version.split(".").slice(0, 2).join(".");
  const onBranch = (v) => v && (v === branch || v.startsWith(`${branch}.`));
  const branchFixes = fixes.filter(onBranch);
  const branchTo = maxVersion(branchFixes);
  const upgrade = {
    to,
    after: after && (!to || compareVersions(after, to) >= 0) ? after : null,
    covers: main.filter((r) => r.match.fixed || r.match.afterIncl).length,
    noFix,
    branch: branchTo && branchTo !== to
      ? { branch: `${branch}.x`, to: branchTo, covers: main.filter((r) => onBranch(r.match.fixed)).length, other: main.filter((r) => r.match.fixed && !onBranch(r.match.fixed)).length }
      : null,
  };
  return {
    cpe: base,
    vendor: pretty(data.vendor),
    product: pretty(data.product),
    version,
    nvdTotal: data.total,
    truncated: data.truncated,
    rows: main,
    possible,
    excluded,
    upgrade,
    notes: data.notes,
  };
}
