// CISA Known Exploited Vulnerabilities (KEV) - the official list of CVEs
// attacked in the wild. Downloaded at most once an hour and held in memory
// only; if a refresh fails, the last good copy is used.

import { fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";

registerSource("kev", "CISA KEV - Known Exploited Vulnerabilities", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog");

const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const TTL_MS = 60 * 60 * 1000;

let current = null;
let loadedAt = 0;
let inflight = null;

export function kevLink(id) {
  return `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${encodeURIComponent(id)}`;
}

export async function loadKev() {
  if (current && Date.now() - loadedAt < TTL_MS) return current;
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const data = await fetchJson(KEV_URL, { source: "kev", timeoutMs: 30_000, maxBytes: 25 * 1048576 });
      const list = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
      if (!list.length) throw new Error("KEV list came back empty");
      const byId = new Map(list.map((v) => [String(v.cveID).toUpperCase(), v]));
      const latestDateAdded = list.reduce((max, v) => (v.dateAdded > max ? v.dateAdded : max), "");
      current = {
        catalogVersion: data.catalogVersion,
        dateReleased: data.dateReleased,
        count: list.length,
        latestDateAdded,
        list,
        byId,
      };
      loadedAt = Date.now();
      return current;
    } catch (err) {
      if (current) return current; // keep the last good copy
      throw err;
    } finally {
      inflight = null;
    }
  })();
  return inflight;
}

export async function kevEntry(id) {
  const kev = await loadKev();
  return kev.byId.get(id) ?? null;
}

const norm = (s) => String(s ?? "").toLowerCase().replace(/[^a-z0-9]/g, "");

function sameName(a, b) {
  const x = norm(a);
  const y = norm(b);
  if (!x || !y) return false;
  if (x === y) return true;
  return Math.min(x.length, y.length) >= 4 && (x.includes(y) || y.includes(x));
}

/** Other exploited CVEs in the same vendor + product, newest first. */
export async function kevSameProduct({ vendor, product }, excludeId, limit = 12) {
  if (!vendor || !product) return [];
  const kev = await loadKev();
  return kev.list
    .filter((v) => v.cveID !== excludeId && sameName(v.vendorProject, vendor) && sameName(v.product, product))
    .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded))
    .slice(0, limit);
}
