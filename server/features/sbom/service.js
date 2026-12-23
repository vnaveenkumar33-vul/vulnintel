// SBOM / dependency scan: packages -> OSV.dev vulnerabilities -> fixed
// versions, CISA KEV / EPSS / exploits for the CVEs, SSVC decisions and an
// upgrade plan per package. Malicious packages (OSV "MAL-") come first.

import { osvIdsForPackages, osvVuln } from "../../sources/osv.js";
import { applySsvc, enrichMany } from "../../intel/enrich.js";
import { DECISION_ORDER, sortRows, toRow } from "../../intel/rows.js";
import { levelOf } from "../cve/cvss.js";
import { cvss3Score } from "../../lib/cvss3.js";
import { compareVersions, maxVersion } from "../../lib/version.js";
import { mapLimit } from "../../lib/pool.js";
import { badRequest } from "../../lib/errors.js";

const ECOS = new Set(["npm", "PyPI", "Maven", "Go", "crates.io", "RubyGems", "Packagist", "NuGet", "Pub", "Hex", "SwiftURL", "CocoaPods", "ConanCenter"]);
const LABEL_LEVEL = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };
const normName = (eco, n) => (eco === "PyPI" ? n.toLowerCase().replace(/[-_.]+/g, "-") : eco === "Go" || eco === "Packagist" ? n.toLowerCase() : n);

export function cleanPackages(list) {
  if (!Array.isArray(list) || !list.length) throw badRequest("No packages to check.");
  if (list.length > 5000) throw badRequest("At most 5,000 packages per scan.");
  const out = [];
  for (const p of list) {
    const ecosystem = String(p?.ecosystem || "");
    const name = String(p?.name || "").trim();
    const version = String(p?.version || "").trim();
    if (!ECOS.has(ecosystem) || !name || name.length > 214 || !version || version.length > 60 || /[\s<>]/.test(version)) continue;
    out.push({ ecosystem, name, version, dev: Boolean(p.dev) });
  }
  if (!out.length) throw badRequest("None of the packages had a usable name and version.");
  return out;
}

function vulnInfo(v, pkg) {
  const aliases = [v.id, ...(v.aliases || [])];
  const cves = aliases.filter((a) => /^CVE-\d{4}-\d{4,}$/.test(a));
  let cvss = null;
  for (const s of v.severity || []) {
    if (/^CVSS_V3/.test(s.type)) {
      const score = cvss3Score(s.score);
      if (score != null) cvss = { score, vector: s.score, version: s.score.slice(5, 8) };
    }
  }
  const label = String(v.database_specific?.severity || "").toUpperCase();
  // the lowest "fixed" version above the version in use, for THIS package
  const fixes = [];
  for (const a of v.affected || []) {
    if (a.package?.ecosystem !== pkg.ecosystem || normName(pkg.ecosystem, a.package?.name || "") !== normName(pkg.ecosystem, pkg.name)) continue;
    for (const r of a.ranges || []) {
      if (r.type === "GIT") continue;
      for (const e of r.events || []) if (e.fixed && compareVersions(e.fixed, pkg.version) > 0) fixes.push(e.fixed);
    }
  }
  fixes.sort(compareVersions);
  return {
    osvId: v.id,
    aliases: [...new Set(aliases)].slice(0, 8),
    cve: cves[0] || null,
    summary: String(v.summary || v.details || "").replace(/\s+/g, " ").slice(0, 200),
    // OSV "MAL-" ids, and GitHub malware advisories ("Malicious code in x", "Malware in x")
    malicious: v.id.startsWith("MAL-") || /^(malicious|malware|embedded malicious code)\b/i.test(String(v.summary || "").trim()),
    cvss,
    level: cvss ? levelOf(cvss.score) : LABEL_LEVEL[label] || "none",
    fixed: fixes[0] || null,
    published: String(v.published || "").slice(0, 10) || null,
  };
}

export async function scanPackages(pkgs, ctx) {
  const notes = [];
  const idsByPkg = await osvIdsForPackages(pkgs);
  const key = (p) => `${p.ecosystem}|${p.name}|${p.version}`;
  const allIds = [...new Set([...idsByPkg.values()].flat())];
  if (allIds.length > 3000) notes.push(`OSV listed ${allIds.length} advisories; the first 3,000 were checked.`);
  const details = new Map();
  let missing = 0;
  await mapLimit(allIds.slice(0, 3000), 10, async (id) => {
    try {
      const v = await osvVuln(id);
      if (v && !v.withdrawn) details.set(id, v);
    } catch {
      missing++;
    }
  });
  if (missing) notes.push(`${missing} OSV advisories could not be loaded - try again for a complete result.`);

  // one entry per package + vulnerability (GHSA / PYSEC / CVE aliases merged)
  const pairs = [];
  for (const p of pkgs) {
    const byAlias = new Map();
    for (const id of idsByPkg.get(key(p)) || []) {
      const v = details.get(id);
      if (!v) continue;
      const info = vulnInfo(v, p);
      const hit = info.aliases.map((a) => byAlias.get(a)).find(Boolean);
      if (hit) {
        hit.aliases = [...new Set([...hit.aliases, ...info.aliases])].slice(0, 10);
        hit.cve = hit.cve || info.cve;
        hit.cvss = hit.cvss || info.cvss;
        if (hit.level === "none") hit.level = info.level;
        // databases can disagree on the fixed release: keep the higher (safer) one
        if (info.fixed && (!hit.fixed || compareVersions(info.fixed, hit.fixed) > 0)) hit.fixed = info.fixed;
        hit.summary = hit.summary || info.summary;
        hit.malicious = hit.malicious || info.malicious;
        for (const a of info.aliases) byAlias.set(a, hit);
        continue;
      }
      const entry = { pkg: p, ...info };
      for (const a of info.aliases) byAlias.set(a, entry);
      pairs.push(entry);
    }
  }

  const cveIds = [...new Set(pairs.map((x) => x.cve).filter(Boolean))];
  const cvss = new Map(pairs.filter((x) => x.cve && x.cvss).map((x) => [x.cve, x.cvss]));
  // CVEs without a CVSS 3 vector in OSV (often CVSS 4.0 only): take the score from the CVE.org record
  const withScore = cveIds.filter((id) => cvss.has(id));
  const noScore = cveIds.filter((id) => !cvss.has(id)).slice(0, 400);
  const [a, b] = await Promise.all([
    withScore.length ? enrichMany(withScore, { records: false, cvss }) : { facts: new Map(), notes: [] },
    noScore.length ? enrichMany(noScore, { records: true }) : { facts: new Map(), notes: [] },
  ]);
  const facts = new Map([...a.facts, ...b.facts]);
  notes.push(...new Set([...a.notes, ...b.notes]));
  if (cveIds.length > withScore.length + noScore.length) {
    const rest = cveIds.filter((id) => !facts.has(id));
    const c = await enrichMany(rest, { records: false });
    for (const [k, v] of c.facts) facts.set(k, v);
  }

  const list = pairs.map((x) => {
    const base = x.cve ? facts.get(x.cve) : null;
    const f = base
      ? { ...base, exploit: { ...base.exploit } }
      : { id: x.osvId, kev: null, epss: null, exploit: { tool: 0, poc: 0, scanner: false }, actors: 0, cvss: x.cvss, ssvc: null, score: 0 };
    f.id = x.cve || x.osvId;
    f.title = x.summary || f.title;
    f.product = `${x.pkg.name}@${x.pkg.version}`;
    if (!f.cvss && x.cvss) f.cvss = x.cvss;
    if (x.malicious) f.ssvc = { exploitation: "active", automatable: "yes", technicalImpact: "total", source: "OSV: malicious package" };
    if (!x.cve && !x.malicious) f.score = Math.round(((f.cvss?.score ?? { critical: 9, high: 7.5, medium: 5, low: 2 }[x.level] ?? 0) / 10) * 15);
    if (x.malicious) f.score = 100;
    return { f, x };
  });
  applySsvc(list.map((l) => l.f), ctx);
  const rows = list.map(({ f, x }) => Object.assign(toRow(f), {
    level: f.cvss ? levelOf(f.cvss.score) : x.level,
    ecosystem: x.pkg.ecosystem,
    package: x.pkg.name,
    version: x.pkg.version,
    dev: x.pkg.dev,
    fixed: x.fixed,
    osvId: x.osvId,
    aliases: x.aliases,
    malicious: x.malicious,
    url: `https://osv.dev/vulnerability/${encodeURIComponent(x.osvId)}`,
  }));
  sortRows(rows);
  rows.sort((a, b) => Number(b.malicious) - Number(a.malicious));

  // upgrade plan per package
  const plan = new Map();
  for (const r of rows) {
    const k = `${r.ecosystem}|${r.package}|${r.version}`;
    const e = plan.get(k) || { ecosystem: r.ecosystem, name: r.package, version: r.version, dev: r.dev, count: 0, kev: 0, malicious: false, worst: "track", fixes: [], noFix: 0, ids: [] };
    e.count++;
    if (r.kev) e.kev++;
    if (r.malicious) e.malicious = true;
    if (DECISION_ORDER[r.decision] < DECISION_ORDER[e.worst]) e.worst = r.decision;
    if (r.fixed) e.fixes.push(r.fixed);
    else e.noFix++;
    if (e.ids.length < 6) e.ids.push(r.id);
    plan.set(k, e);
  }
  const planList = [...plan.values()]
    .map(({ fixes, ...e }) => ({ ...e, upgradeTo: maxVersion(fixes) }))
    .sort((a, b) => Number(b.malicious) - Number(a.malicious) || DECISION_ORDER[a.worst] - DECISION_ORDER[b.worst] || b.kev - a.kev || b.count - a.count);

  return {
    checked: pkgs.length,
    vulnerablePackages: planList.length,
    advisories: rows.length,
    malicious: rows.filter((r) => r.malicious).length,
    rows,
    plan: planList,
    notes,
  };
}
