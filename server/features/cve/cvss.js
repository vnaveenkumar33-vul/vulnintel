// CVSS: gather every score from NVD + CVE.org, pick the main one, and turn
// the vector string into plain words ("Attack from: Network (remote)").

export function levelOf(score) {
  if (score == null || !Number.isFinite(score)) return "none";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "none";
}

function sourceLabel(src) {
  const s = String(src || "");
  if (!s) return "Unknown";
  if (s === "nvd@nist.gov") return "NVD";
  if (s.includes("@")) return s.split("@")[1];
  if (/^[0-9a-f-]{36}$/i.test(s)) return "CNA";
  return s;
}

/** Every CVSS score found, best first (v3.1 > v4.0 > v3.0 > v2; NVD before others). */
export function collectMetrics(nvdCve, cna, adp) {
  const out = [];
  const add = (version, d, source, type) => {
    if (!d) return;
    const score = Number(d.baseScore);
    if (!Number.isFinite(score)) return;
    const level = String(d.baseSeverity || "").toLowerCase() || levelOf(score);
    out.push({ version, score, level, vector: d.vectorString || "", source: sourceLabel(source), type: type || "" });
  };

  const nm = nvdCve?.metrics || {};
  for (const [key, ver] of [["cvssMetricV40", "4.0"], ["cvssMetricV31", "3.1"], ["cvssMetricV30", "3.0"], ["cvssMetricV2", "2.0"]]) {
    for (const m of nm[key] || []) {
      add(ver, { ...m.cvssData, baseSeverity: m.cvssData?.baseSeverity || m.baseSeverity }, m.source, m.type);
    }
  }
  const fromRecord = (list, who, type) => {
    for (const m of list || []) {
      for (const [k, ver] of [["cvssV4_0", "4.0"], ["cvssV3_1", "3.1"], ["cvssV3_0", "3.0"], ["cvssV2_0", "2.0"]]) {
        if (m[k]) add(ver, m[k], who, type);
      }
    }
  };
  fromRecord(cna?.metrics, cna?.providerMetadata?.shortName || "CNA", "CNA");
  for (const a of adp || []) fromRecord(a.metrics, a.providerMetadata?.shortName || "ADP", "ADP");

  const seen = new Set();
  const unique = out.filter((m) => {
    const k = `${m.version}|${m.vector}|${m.score}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const vRank = { "3.1": 0, "4.0": 1, "3.0": 2, "2.0": 3 };
  const tRank = (m) => (m.source === "NVD" ? 0 : m.type === "Secondary" || m.type === "CNA" ? 1 : 2);
  return unique.sort((a, b) => vRank[a.version] - vRank[b.version] || tRank(a) - tRank(b));
}

const HLN = { H: ["High", "high"], L: ["Low", "med"], N: ["None", "low"] };

const V3 = {
  AV: ["Attack from", { N: ["Network (remote)", "high"], A: ["Adjacent network", "med"], L: ["Local access", "low"], P: ["Physical access", "low"] }],
  AC: ["Attack complexity", { L: ["Low (easy)", "high"], H: ["High (hard)", "low"] }],
  PR: ["Privileges needed", { N: ["None", "high"], L: ["Low", "med"], H: ["High", "low"] }],
  UI: ["User action needed", { N: ["None", "high"], R: ["Required", "low"] }],
  S: ["Scope", { U: ["Unchanged", "low"], C: ["Changed (reaches other parts)", "high"] }],
  C: ["Confidentiality impact", HLN],
  I: ["Integrity impact", HLN],
  A: ["Availability impact", HLN],
};

const V4 = {
  AV: V3.AV,
  AC: V3.AC,
  AT: ["Attack requirements", { N: ["None", "high"], P: ["Present", "low"] }],
  PR: V3.PR,
  UI: ["User action needed", { N: ["None", "high"], P: ["Passive", "med"], A: ["Active", "low"] }],
  VC: ["Confidentiality impact", HLN],
  VI: ["Integrity impact", HLN],
  VA: ["Availability impact", HLN],
  SC: ["Impact on other systems (C)", HLN],
  SI: ["Impact on other systems (I)", HLN],
  SA: ["Impact on other systems (A)", HLN],
};

const CPN = { C: ["Complete", "high"], P: ["Partial", "med"], N: ["None", "low"] };
const V2 = {
  AV: ["Attack from", { N: ["Network (remote)", "high"], A: ["Adjacent network", "med"], L: ["Local access", "low"] }],
  AC: ["Attack complexity", { L: ["Low (easy)", "high"], M: ["Medium", "med"], H: ["High (hard)", "low"] }],
  Au: ["Authentication needed", { N: ["None", "high"], S: ["Single", "med"], M: ["Multiple", "low"] }],
  C: ["Confidentiality impact", CPN],
  I: ["Integrity impact", CPN],
  A: ["Availability impact", CPN],
};

/** "CVSS:3.1/AV:N/..." -> [{ label, value, risk }] */
export function decodeVector(vector, version) {
  if (!vector) return [];
  const map = version === "4.0" ? V4 : version === "2.0" ? V2 : V3;
  const parts = [];
  for (const piece of vector.split("/")) {
    const [k, v] = piece.split(":");
    const def = map[k];
    if (!def || !def[1][v]) continue;
    parts.push({ key: k, label: def[0], value: def[1][v][0], risk: def[1][v][1] });
  }
  return parts;
}
