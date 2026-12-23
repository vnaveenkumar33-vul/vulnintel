// SigmaHQ detection rules (log-based, works with most SIEMs). The release
// ZIP (about 3 MB) is read in memory; only rules tagged with a CVE are kept.

import { fetchBuffer } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createDataset } from "../lib/dataset.js";
import { readZip } from "../lib/zip.js";

registerSource("sigma", "SigmaHQ detection rules", "https://github.com/SigmaHQ/sigma");

const URL_ = "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip";

/** Top-level "key: value" from a Sigma YAML file (enough for display).
 *  Also reads values written over several indented lines, e.g. "description: |". */
function field(yml, key) {
  const m = yml.match(new RegExp(`^${key}:[ \\t]*(.*)$`, "m"));
  if (!m) return null;
  const first = m[1].trim();
  const block = /^[|>][-+0-9]*$/.test(first); // "|" or ">" = the text is on the lines below
  const parts = block ? [] : [first];
  let pos = m.index + m[0].length;
  while (pos < yml.length) {
    const end = yml.indexOf("\n", pos + 1);
    const line = yml.slice(pos + 1, end === -1 ? yml.length : end).replace(/\r$/, "");
    if (line.trim() && !/^[ \t]/.test(line)) break; // next top-level key
    if (line.trim()) parts.push(line.trim());
    pos = end === -1 ? yml.length : end;
  }
  const text = parts.join(" ").trim();
  return (block ? text : text.replace(/^['"]|['"]$/g, "")) || null;
}

function logsource(yml) {
  const block = yml.match(/^logsource:\s*\n((?:[ \t]+.+\n?)+)/m);
  if (!block) return "";
  return [...block[1].matchAll(/^\s+(product|category|service):\s*(.+)$/gm)].map((m) => `${m[1]}: ${m[2].trim()}`).join(", ");
}

const data = createDataset({
  ttlMs: 12 * 60 * 60 * 1000,
  async load() {
    const { status, buf } = await fetchBuffer(URL_, { source: "sigma", timeoutMs: 60_000, maxBytes: 40 * 1048576 });
    if (status === 404) throw new Error("Sigma release not found");
    const byCve = new Map();
    readZip(buf, (name, read) => {
      if (!/\.ya?ml$/i.test(name)) return;
      const yml = read();
      const ids = new Set();
      for (const m of yml.matchAll(/\bcve[.-](\d{4})[.-](\d{4,7})\b/gi)) ids.add(`CVE-${m[1]}-${m[2]}`);
      if (!ids.size) return;
      const entry = {
        title: field(yml, "title") || name.split("/").pop(),
        id: field(yml, "id"),
        status: field(yml, "status"),
        level: field(yml, "level"),
        description: field(yml, "description"),
        logsource: logsource(yml),
        path: name,
        url: `https://github.com/SigmaHQ/sigma/blob/master/${name}`,
        rule: yml.length > 12_000 ? `${yml.slice(0, 12_000)}\n# ... (shortened)` : yml,
      };
      for (const id of ids) {
        const list = byCve.get(id) || [];
        list.push(entry);
        byCve.set(id, list);
      }
    });
    if (!byCve.size) throw new Error("Sigma archive had no CVE rules");
    return byCve;
  },
});

export async function sigmaFor(id) {
  return (await data.get()).get(id) || [];
}

export const warmSigma = () => data.get();
