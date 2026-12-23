// Health check: runs one CVE report and one news load against the live
// sources and prints a short summary. Writes nothing.
// Run: npm run selftest

import { buildReport } from "../server/features/cve/report.js";
import { getNews } from "../server/features/news/service.js";
import { loadFeedConfig } from "../server/sources/feeds.js";

const id = process.argv[2] || "CVE-2024-3400";
let failed = 0;
const ok = (cond, label) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${label}`);
  if (!cond) failed++;
};

console.log(`VulnIntel self-test - ${id}\n`);
const t0 = Date.now();
const r = await buildReport(id);
console.log(`Report built in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
ok(r.id === id, "report id");
ok(Boolean(r.description), "description present");
ok(r.severity.score != null, `severity ${r.severity.score} ${r.severity.level} (CVSS ${r.severity.version})`);
ok(Boolean(r.exploitation.verdict), `exploitation: ${r.exploitation.verdictText}`);
ok(r.remediation.plan.length > 0, `action plan: ${r.remediation.plan.length} steps`);
ok(r.advisories.length > 0, `advisories: ${r.advisories.length}`);
ok(r.attack?.chain.length >= 3, `how it's exploited: ${r.attack?.mechanism.label}, ${r.attack?.chain.length} steps, ${r.attack?.techniques.length} ATT&CK techniques`);
ok(r.attack?.maturity && Array.isArray(r.attack.poc), `exploit maturity: ${r.attack?.maturity.level}; ${r.attack?.poc.length} exploit / PoC / check entries`);
ok(["metasploit", "exploitdb", "nuclei"].every((k) => r.sources.find((s) => s.id === k)?.status !== "error"), "exploit databases reachable (Metasploit, Exploit-DB, Nuclei)");
for (const s of r.sources) console.log(`      source ${s.name.padEnd(16)} ${s.status.padEnd(6)} ${s.note}`);

loadFeedConfig();
const t1 = Date.now();
const n = await getNews({ days: 3 });
console.log(`\nNews (3 days) loaded in ${((Date.now() - t1) / 1000).toFixed(1)} s`);
ok(n.items.length + n.kevItems.length > 0, `news items: ${n.items.length} + ${n.kevItems.length} KEV`);
const down = n.sources.filter((s) => !s.ok);
ok(down.length < n.sources.length / 2, `sources OK: ${n.sources.length - down.length}/${n.sources.length}${down.length ? ` (down: ${down.map((d) => d.name).join(", ")})` : ""}`);

// analyst screens: one small live call each
console.log("\nAnalyst screens");
const tryIt = async (label, fn) => {
  const t = Date.now();
  try {
    const msg = await fn();
    ok(true, `${label}: ${msg} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
  } catch (err) {
    ok(false, `${label}: ${err.message}`);
  }
};
const { scoreItems } = await import("../server/intel/rows.js");
const { parseContext } = await import("../server/intel/ssvc.js");
await tryIt("Triage scoring", async () => {
  const { rows } = await scoreItems([{ id: "CVE-2021-44228" }, { id: "CVE-2023-4863" }], parseContext({}));
  return rows.map((x) => `${x.id} ${x.label}`).join(", ");
});
await tryIt("Product search (NVD CPE)", async () => {
  const { searchProducts } = await import("../server/features/product/service.js");
  const s = await searchProducts("tomcat");
  if (!s.products.length) throw new Error("no products");
  return s.products[0].cpe;
});
await tryIt("Patch Tuesday list (Microsoft MSRC)", async () => {
  const { releases } = await import("../server/features/patch/service.js");
  const list = await releases();
  if (!list.length) throw new Error("no releases");
  return `latest ${list.find((x) => x.monthly)?.label}`;
});
await tryIt("KEV trends", async () => {
  const { kevTrends } = await import("../server/features/watch/service.js");
  const k = await kevTrends();
  return `${k.stats.last30} added in 30 days`;
});
await tryIt("SBOM lookup (OSV.dev batch)", async () => {
  const { osvIdsForPackages } = await import("../server/sources/osv.js");
  const m = await osvIdsForPackages([{ ecosystem: "npm", name: "minimist", version: "1.2.0" }]);
  const n = [...m.values()][0].length;
  if (!n) throw new Error("expected advisories for minimist 1.2.0");
  return `${n} advisories for minimist 1.2.0`;
});
await tryIt("Exposure lookup (Shodan InternetDB)", async () => {
  const { internetDb } = await import("../server/sources/internetdb.js");
  const d = await internetDb("1.1.1.1");
  return d ? `${d.ports.length} open ports seen on a public test IP` : "no data (still reachable)";
});

console.log(failed ? `\n${failed} check(s) failed.` : "\nAll checks passed.");
process.exit(failed ? 1 : 0);
