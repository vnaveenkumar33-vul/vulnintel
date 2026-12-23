// Shodan InternetDB - free, no key: what Shodan's own scans already saw on a
// public IP (open ports, hostnames, tags, software CPEs, CVEs by version).
// VulnIntel only READS this data - it never scans anything itself.

import { fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createCache } from "../lib/cache.js";

registerSource("internetdb", "Shodan InternetDB", "https://internetdb.shodan.io");

const cache = createCache({ ttlMs: 60 * 60 * 1000, max: 3000 });

/** null = Shodan has no data for this IP. */
export function internetDb(ip) {
  return cache.get(ip, async () => {
    const d = await fetchJson(`https://internetdb.shodan.io/${ip}`, { source: "internetdb", timeoutMs: 15_000, maxBytes: 4 * 1048576 });
    if (!d || !d.ip) return null;
    return {
      ip: d.ip,
      hostnames: (d.hostnames || []).slice(0, 20),
      ports: (d.ports || []).filter(Number.isInteger).sort((a, b) => a - b),
      tags: (d.tags || []).slice(0, 20),
      cpes: (d.cpes || []).slice(0, 40),
      vulns: (d.vulns || []).filter((v) => /^CVE-\d{4}-\d{4,}$/.test(v)),
    };
  });
}
