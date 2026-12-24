// NVD (NIST) CVE API 2.0 - details, CVSS scores, affected products (CPE)
// and tagged references. Free: 5 calls / 30 s without a key, 50 with one.
// Optional key: NVD_API_KEY in VulnIntel's .env (never printed).

import { fetchJson } from "../lib/http.js";
import { createLimiter, sleep } from "../lib/limiter.js";
import { registerSource } from "../lib/health.js";

registerSource("nvd", "NVD - National Vulnerability Database (NIST)", "https://nvd.nist.gov");

const API_KEY = (process.env.NVD_API_KEY || "").trim();
export const nvdHasKey = Boolean(API_KEY);

const schedule = API_KEY
  ? createLimiter({ max: 45, windowMs: 30_000 })
  : createLimiter({ max: 5, windowMs: 31_000 });

const BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CPE_BASE = "https://services.nvd.nist.gov/rest/json/cpes/2.0";

async function nvdGet(query, base = BASE, maxBytes = 8 * 1048576) {
  const url = `${base}?${query}`;
  const headers = API_KEY ? { apiKey: API_KEY } : {};
  const once = () => fetchJson(url, { source: "nvd", headers, timeoutMs: 60_000, maxBytes });
  return schedule(async () => {
    try {
      return await once();
    } catch (err) {
      // NVD sometimes answers 403 / 429 / 503 or is very slow when busy: wait and try once more.
      if ([0, 403, 429, 503].includes(err.status)) {
        await sleep(7_000);
        return once();
      }
      throw err;
    }
  });
}

/** NVD product dictionary search: CPE names matching all the words. */
export async function searchCpes(keyword) {
  const data = await nvdGet(`keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=400`, CPE_BASE, 30 * 1048576);
  return { total: data?.totalResults ?? 0, products: (data?.products || []).map((p) => p.cpe).filter((c) => !c.deprecated) };
}

/** Every CVE that NVD matches to one exact product version (a CPE name). */
export async function cvesForCpe(cpeName, maxPages = 4) {
  const all = [];
  let total = 0;
  for (let page = 0; page < maxPages; page++) {
    const data = await nvdGet(`virtualMatchString=${encodeURIComponent(cpeName)}&noRejected&resultsPerPage=2000&startIndex=${page * 2000}`, BASE, 80 * 1048576);
    total = data?.totalResults ?? 0;
    all.push(...(data?.vulnerabilities || []).map((v) => v.cve));
    if (all.length >= total) break;
  }
  return { total, items: all };
}

/** One CVE, or null when NVD has no record. */
export async function getCve(id) {
  const data = await nvdGet(`cveId=${encodeURIComponent(id)}`);
  return data?.vulnerabilities?.[0]?.cve ?? null;
}

/**
 * Newest CVEs for one product. NVD lists oldest first, so: ask for the
 * total, then read the last page.
 * @param {{cpe?: string|null, keyword?: string|null, exact?: boolean}} match
 *   exact=false: all the words, in any order (name search); default: the exact phrase.
 */
export async function newestFor({ cpe, keyword, exact = true }, count = 12) {
  const filter = cpe
    ? `virtualMatchString=${encodeURIComponent(cpe)}`
    : `keywordSearch=${encodeURIComponent(keyword)}${exact ? "&keywordExactMatch" : ""}`;
  const first = await nvdGet(`${filter}&resultsPerPage=1&noRejected`);
  const total = first?.totalResults ?? 0;
  if (total <= 1) return { total, items: (first?.vulnerabilities ?? []).map((v) => v.cve) };
  const start = Math.max(0, total - count);
  const page = await nvdGet(`${filter}&resultsPerPage=${count}&startIndex=${start}&noRejected`);
  return { total, items: (page?.vulnerabilities ?? []).map((v) => v.cve).reverse() };
}
