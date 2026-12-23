// Turn a list of CVEs into ranked rows: enrichment + CISA SSVC decision +
// fix-by date. Shared by Triage, Product check, SBOM and Exposure.

import { applySsvc, enrichMany } from "./enrich.js";
import { normalizeCveId } from "../lib/text.js";
import { badRequest } from "../lib/errors.js";

export const DECISION_ORDER = { act: 0, attend: 1, trackstar: 2, track: 3 };

export function toRow(f) {
  return {
    id: f.id,
    title: f.title || null,
    product: f.product || (f.kev ? `${f.kev.vendor} ${f.kev.product}` : null),
    decision: f.ssvcResult?.decision || null,
    label: f.ssvcResult?.label || null,
    tone: f.ssvcResult?.tone || null,
    estimated: f.ssvcResult?.estimated || [],
    inputs: f.ssvcResult ? { exploitation: f.ssvcResult.exploitation, automatable: f.ssvcResult.automatable, technicalImpact: f.ssvcResult.technicalImpact, mwb: f.ssvcResult.mwb } : null,
    score: f.score,
    cvss: f.cvss?.score ?? null,
    level: f.cvss?.level || "none",
    vector: f.cvss?.vector || null,
    epss: f.epss?.score ?? null,
    epssPercentile: f.epss?.percentile ?? null,
    kev: Boolean(f.kev),
    kevDate: f.kev?.dateAdded || null,
    kevDue: f.kev?.dueDate || null,
    ransomware: Boolean(f.kev?.ransomware),
    tool: f.exploit?.tool || 0,
    poc: f.exploit?.poc || 0,
    scanner: Boolean(f.exploit?.scanner),
    actors: f.actors || 0,
    fixBy: f.fixBy || null,
    fixReason: f.fixReason || null,
    why: f.why || "",
  };
}

export function sortRows(rows) {
  return rows.sort((a, b) => (DECISION_ORDER[a.decision] ?? 9) - (DECISION_ORDER[b.decision] ?? 9) || b.score - a.score || a.id.localeCompare(b.id));
}

/** Validate [{ id, cvss?, vector? }] from the screen. */
export function cleanItems(items, max) {
  if (!Array.isArray(items) || !items.length) throw badRequest("No CVEs were sent.");
  if (items.length > max) throw badRequest(`Send at most ${max} CVEs at a time.`);
  const out = [];
  for (const it of items) {
    const id = normalizeCveId(it?.id);
    if (!id) continue;
    const cvss = Number(it.cvss);
    out.push({
      id,
      cvss: Number.isFinite(cvss) && cvss > 0 && cvss <= 10 ? cvss : null,
      vector: typeof it.vector === "string" && /^CVSS:[\d.]+\/[A-Z:/]+$/.test(it.vector) ? it.vector.slice(0, 200) : null,
    });
  }
  if (!out.length) throw badRequest("None of the items was a valid CVE id.");
  return out;
}

/** Score items: enrichment (+ CVE.org records) and the SSVC decision for this environment. */
export async function scoreItems(items, ctx, { records = true } = {}) {
  const cvss = new Map(items.filter((i) => i.cvss != null).map((i) => [i.id, { score: i.cvss, vector: i.vector || "" }]));
  const { facts, notes } = await enrichMany(items.map((i) => i.id), { records, cvss });
  const rows = applySsvc([...facts.values()], ctx).map(toRow);
  return { rows: sortRows(rows), notes };
}

export function countRows(rows) {
  const c = { total: rows.length, act: 0, attend: 0, trackstar: 0, track: 0, kev: 0, ransomware: 0, exploit: 0, critical: 0, high: 0 };
  for (const r of rows) {
    if (r.decision) c[r.decision]++;
    if (r.kev) c.kev++;
    if (r.ransomware) c.ransomware++;
    if (r.tool || r.poc) c.exploit++;
    if (r.level === "critical") c.critical++;
    if (r.level === "high") c.high++;
  }
  return c;
}
