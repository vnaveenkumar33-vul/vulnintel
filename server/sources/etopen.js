// Emerging Threats Open (Proofpoint) Suricata rules - free network
// detection signatures. Only rules that reference a CVE are kept in memory.

import { fetchText } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createDataset } from "../lib/dataset.js";
import { own } from "../lib/text.js";

registerSource("etopen", "Emerging Threats Open rules (Suricata)", "https://rules.emergingthreats.net");

const URL_ = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules";

/** One value from the rule's "metadata: key value, key value;" block. */
function meta(rule, key) {
  const block = (rule.match(/metadata:([^;]+);/) || [])[1] || "";
  for (const pair of block.split(",")) {
    const [k, ...v] = pair.trim().split(/\s+/);
    if (k === key) return v.join(" ").replace(/_/g, k.endsWith("_at") ? "-" : " ") || null;
  }
  return null;
}

const data = createDataset({
  ttlMs: 12 * 60 * 60 * 1000,
  async load() {
    const { text } = await fetchText(URL_, { source: "etopen", timeoutMs: 90_000, maxBytes: 90 * 1048576, accept: "text/plain,*/*" });
    const byCve = new Map();
    for (const line of text.split("\n")) {
      if (!line.startsWith("alert") || !/reference:\s*cve,/i.test(line)) continue;
      // own(): a stand-alone copy, so the 40 MB file is not kept alive by its pieces
      const rule = own(line.trim());
      const cves = [...rule.matchAll(/reference:\s*cve,\s*(?:CVE-)?(\d{4}-\d{4,7})/gi)].map((m) => `CVE-${m[1]}`);
      const entry = {
        sid: (rule.match(/\bsid:\s*(\d+)/) || [])[1] || null,
        rev: (rule.match(/\brev:\s*(\d+)/) || [])[1] || null,
        msg: own((rule.match(/msg:\s*"([^"]*)"/) || [])[1]) || "ET rule",
        classtype: (rule.match(/classtype:\s*([\w-]+)/) || [])[1] || null,
        severity: own(meta(rule, "signature_severity")),
        created: own(meta(rule, "created_at")),
        updated: own(meta(rule, "updated_at")),
        protocol: (rule.match(/^alert\s+(\w+)/) || [])[1] || null,
        rule,
      };
      for (const id of new Set(cves)) {
        const list = byCve.get(id) || [];
        list.push(entry);
        byCve.set(id, list);
      }
    }
    if (!byCve.size) throw new Error("ET Open rules came back empty");
    return byCve;
  },
});

export async function etRulesFor(id) {
  return (await data.get()).get(id) || [];
}

export const warmEtOpen = () => data.get();
