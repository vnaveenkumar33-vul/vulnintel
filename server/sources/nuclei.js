// Nuclei templates (ProjectDiscovery) - tells us whether a free scanner check
// exists, so defenders can test their OWN systems for this CVE.

import { fetchText } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createDataset } from "../lib/dataset.js";

registerSource("nuclei", "Nuclei scanner templates (ProjectDiscovery)", "https://github.com/projectdiscovery/nuclei-templates");

const URL_ = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json";

const data = createDataset({
  ttlMs: 12 * 60 * 60 * 1000,
  async load() {
    const { text } = await fetchText(URL_, { source: "nuclei", timeoutMs: 60_000, maxBytes: 30 * 1048576, accept: "application/json,*/*" });
    const byCve = new Map();
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        const id = String(j.ID || "").toUpperCase();
        if (!/^CVE-\d{4}-\d+$/.test(id)) continue;
        const path = String(j.file_path || "");
        byCve.set(id, {
          name: j.Info?.Name || id,
          severity: String(j.Info?.Severity || "").toLowerCase(),
          url: /^[\w./-]+\.yaml$/.test(path) ? `https://github.com/projectdiscovery/nuclei-templates/blob/main/${path}` : "https://github.com/projectdiscovery/nuclei-templates",
        });
      } catch {
        /* skip a bad line */
      }
    }
    if (!byCve.size) throw new Error("Nuclei list came back empty");
    return byCve;
  },
});

export async function nucleiFor(id) {
  return (await data.get()).get(id) || null;
}

export const warmNuclei = () => data.get();
