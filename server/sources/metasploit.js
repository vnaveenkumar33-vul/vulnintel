// Metasploit (Rapid7) module list - tells us whether a ready-made attack or
// scanner module exists for a CVE, and how reliable it is (rank). Only the
// public metadata is read: name, type, rank, dates. No module code.

import { fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createDataset } from "../lib/dataset.js";

registerSource("metasploit", "Metasploit module list (Rapid7)", "https://www.rapid7.com/db/");

const URL_ = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json";

const RANK = { 600: "Excellent", 500: "Great", 400: "Good", 300: "Normal", 200: "Average", 100: "Low", 0: "Manual" };

const data = createDataset({
  ttlMs: 12 * 60 * 60 * 1000,
  async load() {
    const json = await fetchJson(URL_, { source: "metasploit", timeoutMs: 60_000, maxBytes: 60 * 1048576 });
    const byCve = new Map();
    for (const m of Object.values(json || {})) {
      for (const ref of m.references || []) {
        if (!/^CVE-\d{4}-\d+$/i.test(ref)) continue;
        const id = ref.toUpperCase();
        const list = byCve.get(id) || [];
        list.push({
          name: m.name,
          fullname: m.fullname,
          type: m.type, // exploit | auxiliary | post ...
          rank: RANK[m.rank] || String(m.rank ?? ""),
          disclosed: m.disclosure_date || null,
          check: Boolean(m.check),
          postAuth: Boolean(m.post_auth),
          platform: String(m.platform || "").replace(/,/g, ", "),
          url: `https://www.rapid7.com/db/modules/${m.fullname}/`,
        });
        byCve.set(id, list);
      }
    }
    if (!byCve.size) throw new Error("Metasploit list came back empty");
    return byCve;
  },
});

export async function metasploitFor(id) {
  return (await data.get()).get(id) || [];
}

export const warmMetasploit = () => data.get();
