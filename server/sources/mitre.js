// MITRE ATT&CK (Enterprise) - which threat groups, campaigns and malware
// are documented using a CVE. The 47 MB dataset is downloaded at most every
// 12 hours and reduced to a small CVE -> actors map in memory.

import { fetchText } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { createDataset } from "../lib/dataset.js";
import { clamp } from "../lib/text.js";

registerSource("mitre", "MITRE ATT&CK (threat groups)", "https://attack.mitre.org");

const URL_ = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json";
const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;
const KIND = { "intrusion-set": "Threat group", campaign: "Campaign", malware: "Malware", tool: "Tool" };

const clean = (s) => clamp(String(s || "").replace(/\(Citation:[^)]*\)/g, "").replace(/\[([^\]]+)\]\(https?:[^)]+\)/g, "$1").replace(/\s+/g, " ").trim(), 360);

const data = createDataset({
  ttlMs: 12 * 60 * 60 * 1000,
  async load() {
    const { text } = await fetchText(URL_, { source: "mitre", timeoutMs: 90_000, maxBytes: 90 * 1048576, accept: "application/json" });
    const objects = JSON.parse(text).objects || [];
    const byId = new Map();
    for (const o of objects) if (KIND[o.type] && !o.revoked && !o.x_mitre_deprecated) byId.set(o.id, o);
    const map = new Map();
    const add = (cve, o, how) => {
      const id = cve.toUpperCase();
      const ref = (o.external_references || []).find((r) => r.source_name === "mitre-attack") || {};
      const list = map.get(id) || [];
      const existing = list.find((x) => x.stixId === o.id);
      if (existing) {
        if (!existing.how && how) existing.how = how;
        return;
      }
      list.push({
        stixId: o.id,
        name: o.name,
        kind: KIND[o.type],
        attackId: ref.external_id || null,
        url: ref.url || null,
        aliases: (o.aliases || o.x_mitre_aliases || []).filter((a) => a !== o.name).slice(0, 6),
        allAliases: (o.aliases || o.x_mitre_aliases || []).filter((a) => a !== o.name), // for name search
        how: how || "",
        about: clamp(clean(o.description), 240),
      });
      map.set(id, list);
    };
    for (const o of objects) {
      if (o.type === "relationship" && o.relationship_type === "uses" && !o.revoked && !o.x_mitre_deprecated) {
        const src = byId.get(o.source_ref);
        if (!src) continue;
        for (const m of String(o.description || "").matchAll(CVE_RE)) add(m[0], src, clean(o.description));
      } else if (byId.has(o.id)) {
        for (const m of String(o.description || "").matchAll(CVE_RE)) add(m[0], o, "");
      }
    }
    if (!map.size) throw new Error("ATT&CK data had no CVE links");
    for (const list of map.values()) list.sort((a, b) => Object.keys(KIND).indexOf(a.kind) - Object.keys(KIND).indexOf(b.kind));
    return map;
  },
});

/** Threat groups / campaigns / malware that ATT&CK documents using this CVE. */
export async function actorsFor(id) {
  return ((await data.get()).get(id) || []).map(({ stixId, allAliases, ...rest }) => rest);
}

/** id -> number of documented actors (for bulk lists). */
export async function actorCounts() {
  const map = await data.get();
  return (id) => map.get(id)?.length || 0;
}

/** Every group / campaign / malware with the CVEs it is documented using (for name search). */
let indexFor = null;
let index = [];
export async function actorIndex() {
  const map = await data.get();
  if (indexFor === map) return index;
  const byActor = new Map();
  for (const [cve, list] of map) {
    for (const a of list) {
      let e = byActor.get(a.stixId);
      if (!e) byActor.set(a.stixId, (e = { name: a.name, kind: a.kind, attackId: a.attackId, url: a.url, aliases: a.aliases, allAliases: a.allAliases, about: a.about, cves: [] }));
      e.cves.push(cve);
    }
  }
  index = [...byActor.values()];
  indexFor = map;
  return index;
}

export const warmMitre = () => data.get();
