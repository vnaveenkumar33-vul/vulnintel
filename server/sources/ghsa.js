// GitHub Advisory Database - fixed versions for open-source packages
// (npm, Maven, PyPI, NuGet, Go ...). Free: 60 calls / hour without a token.
// Optional token: GITHUB_TOKEN in VulnIntel's .env (never printed).

import { fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { safeUrl } from "../lib/text.js";

registerSource("ghsa", "GitHub Advisory Database", "https://github.com/advisories");

const TOKEN = (process.env.GITHUB_TOKEN || "").trim();

export async function ghsaByCve(id) {
  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    ...(TOKEN ? { Authorization: `Bearer ${TOKEN}` } : {}),
  };
  const data = await fetchJson(
    `https://api.github.com/advisories?cve_id=${encodeURIComponent(id)}&per_page=10`,
    { source: "ghsa", headers, timeoutMs: 15_000 },
  );
  if (!Array.isArray(data)) return [];
  return data.map((a) => ({
    id: a.ghsa_id,
    url: safeUrl(a.html_url),
    summary: a.summary || "",
    severity: a.severity || null,
    type: a.type || null,
    packages: (a.vulnerabilities || [])
      .filter((v) => v.package?.name)
      .map((v) => ({
        ecosystem: v.package.ecosystem || "",
        name: v.package.name,
        vulnerable: v.vulnerable_version_range || "",
        patched: v.first_patched_version || null,
      })),
  }));
}
