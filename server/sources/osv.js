// OSV.dev - open-source vulnerability database (fixed versions per package
// ecosystem). Many CVEs for commercial products are not in OSV: that is
// normal and shown as "no record".

import { fetchJson, postJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createCache } from "../lib/cache.js";
import { chunk, mapLimit } from "../lib/pool.js";

registerSource("osv", "OSV.dev - Open Source Vulnerabilities", "https://osv.dev");

const OSV = "https://api.osv.dev/v1";
const HOUR = 60 * 60 * 1000;
const idMemo = new Map(); // "eco|name|version" -> { ids, until }
const vulnCache = createCache({ ttlMs: 6 * HOUR, max: 6000 });

/** Vulnerability ids for many packages: [{ecosystem, name, version}] -> Map key -> ids[] */
export async function osvIdsForPackages(pkgs) {
  const key = (p) => `${p.ecosystem}|${p.name}|${p.version}`;
  const out = new Map();
  const todo = [];
  const now = Date.now();
  for (const p of pkgs) {
    const hit = idMemo.get(key(p));
    if (hit && hit.until > now) out.set(key(p), hit.ids);
    else todo.push(p);
  }
  await mapLimit(chunk(todo, 500), 2, async (part) => {
    const data = await postJson(`${OSV}/querybatch`, { queries: part.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }, { source: "osv", timeoutMs: 60_000, maxBytes: 60 * 1048576 });
    (data?.results || []).forEach((r, i) => {
      const ids = (r?.vulns || []).map((v) => v.id).filter(Boolean);
      out.set(key(part[i]), ids);
      idMemo.set(key(part[i]), { ids, until: Date.now() + HOUR });
    });
  });
  if (idMemo.size > 40_000) idMemo.clear();
  for (const p of todo) if (!out.has(key(p))) throw new Error("OSV.dev did not answer for every package");
  return out;
}

/** Full OSV record (cached). null when missing. */
export function osvVuln(id) {
  return vulnCache.get(id, () => fetchJson(`${OSV}/vulns/${encodeURIComponent(id)}`, { source: "osv", timeoutMs: 20_000, maxBytes: 8 * 1048576 }));
}

export async function osvById(id) {
  const v = await fetchJson(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
    source: "osv",
    timeoutMs: 15_000,
  });
  if (!v?.id) return null;
  const packages = (v.affected || [])
    .filter((a) => a.package?.name)
    .map((a) => {
      const fixed = [];
      for (const r of a.ranges || []) {
        if (r.type === "GIT") continue; // commit hashes are not useful here
        for (const e of r.events || []) if (e.fixed) fixed.push(e.fixed);
      }
      return { ecosystem: a.package.ecosystem || "", name: a.package.name, fixed: [...new Set(fixed)].slice(0, 8) };
    });
  return {
    id: v.id,
    url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
    aliases: v.aliases || [],
    packages,
  };
}
