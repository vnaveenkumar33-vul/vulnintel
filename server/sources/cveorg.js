// CVE.org (MITRE CVE Program) record - the vendor's own text: affected
// versions, solutions (fix), workarounds, exploit notes, plus CISA's
// "Vulnrichment" (SSVC: is it exploited, automatable, impact).

import { fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createCache } from "../lib/cache.js";

registerSource("cveorg", "CVE.org - CVE Program (MITRE)", "https://www.cve.org");

/** Full CVE JSON 5 record, or null when not found. */
export async function getRecord(id) {
  return fetchJson(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(id)}`, {
    source: "cveorg",
    timeoutMs: 15_000,
  });
}

const cache = createCache({ ttlMs: 6 * 60 * 60 * 1000, max: 4000 });

/** Same as getRecord, kept in memory for 6 hours (for bulk lists). */
export function getRecordCached(id) {
  return cache.get(id, () => getRecord(id));
}
