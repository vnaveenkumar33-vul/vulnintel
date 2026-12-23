// Bulk enrichment for lists of CVEs (triage, product check, SBOM, exposure,
// Patch Tuesday, early warning): exploited? ransomware? exploit chance?
// public exploit? threat groups? + a 0-100 priority score + CISA SSVC.
// Only lists already in memory are used, plus EPSS (100 per call) and,
// when asked, CVE.org records (for CVSS and CISA's SSVC values).

import { loadKev } from "../sources/kev.js";
import { epssBatch } from "../sources/epss.js";
import { metasploitFor } from "../sources/metasploit.js";
import { exploitdbFor } from "../sources/exploitdb.js";
import { nucleiFor } from "../sources/nuclei.js";
import { actorCounts } from "../sources/mitre.js";
import { getRecordCached } from "../sources/cveorg.js";
import { collectMetrics, levelOf } from "../features/cve/cvss.js";
import { ssvcOf } from "../features/cve/report.js";
import { mapLimit } from "../lib/pool.js";
import { DECISION_INFO, DEFAULT_SLA, decide, fixByDays, missionWellbeing, ssvcInputs } from "./ssvc.js";

const settle = (p) => p.then((v) => ({ ok: true, v }), () => ({ ok: false, v: null }));

/**
 * @param {string[]} ids
 * @param {{ records?: boolean, cvss?: Map<string, {score:number, vector?:string}> }} opts
 * records: also read CVE.org for CVSS / SSVC / title when no CVSS is given.
 */
export async function enrichMany(ids, { records = false, cvss = new Map() } = {}) {
  const list = [...new Set(ids)];
  const [kevR, epssR, actorsR] = await Promise.all([settle(loadKev()), settle(epssBatch(list)), settle(actorCounts())]);
  const kev = kevR.v;
  const epss = epssR.v || new Map();
  const actorsOf = actorsR.v || (() => 0);
  const notes = [];
  if (!kevR.ok) notes.push("CISA KEV could not be loaded - exploited status unknown.");
  if (!epssR.ok) notes.push("EPSS could not be loaded - exploit chance unknown.");

  const out = new Map();
  let dbFail = false;
  await mapLimit(list, 8, async (id) => {
    const [msf, edb, nuc] = await Promise.all([settle(metasploitFor(id)), settle(exploitdbFor(id)), settle(nucleiFor(id))]);
    if (!msf.ok || !edb.ok) dbFail = true;
    const k = kev?.byId.get(id) || null;
    const f = {
      id,
      kev: k ? { dateAdded: k.dateAdded, dueDate: k.dueDate, ransomware: k.knownRansomwareCampaignUse === "Known", name: k.vulnerabilityName, vendor: k.vendorProject, product: k.product } : null,
      epss: epss.get(id) || null,
      exploit: {
        tool: (msf.v || []).filter((m) => m.type === "exploit").length,
        poc: (edb.v || []).length,
        scanner: Boolean(nuc.v),
      },
      actors: actorsOf(id),
      cvss: cvss.get(id) || null,
      ssvc: null,
      title: k?.vulnerabilityName || null,
    };
    if (records) {
      const rec = await settle(getRecordCached(id));
      const cna = rec.v?.containers?.cna;
      const adp = rec.v?.containers?.adp || [];
      if (cna) {
        if (!f.cvss) {
          const best = collectMetrics(null, cna, adp)[0];
          if (best) f.cvss = { score: best.score, vector: best.vector, version: best.version };
        }
        f.ssvc = ssvcOf(adp);
        f.title = f.title || cna.title || String(cna.descriptions?.find((d) => String(d.lang).startsWith("en"))?.value || "").slice(0, 160) || null;
        const a = (cna.affected || [])[0];
        if (a) f.product = [a.vendor, a.product].filter((x) => x && !/^n\/a$/i.test(x)).join(" ");
      }
    }
    if (f.cvss && f.cvss.score != null) f.cvss.level = levelOf(f.cvss.score);
    f.score = priorityScore(f);
    out.set(id, f);
  });
  if (dbFail) notes.push("An exploit database could not be loaded - public exploit info may be missing.");
  return { facts: out, notes };
}

/** VulnIntel priority score 0-100: real-world threat first, severity second. */
export function priorityScore(f) {
  let s = 0;
  if (f.kev) s += 45;
  else if (f.ssvc?.exploitation === "active") s += 35;
  if (f.kev?.ransomware) s += 10;
  if (f.epss) s += 25 * Math.min(1, Math.sqrt(f.epss.score));
  if (f.exploit?.tool) s += 8;
  else if (f.exploit?.poc || f.ssvc?.exploitation === "poc") s += 5;
  if (f.cvss?.score != null) s += (f.cvss.score / 10) * 15;
  if (f.actors) s += 5;
  return Math.min(100, Math.round(s));
}

/** Add the CISA SSVC decision and a suggested fix-by date to each fact. */
export function applySsvc(facts, ctx = {}) {
  const mwb = missionWellbeing(ctx.mission, ctx.wellbeing);
  const sla = { ...DEFAULT_SLA, ...(ctx.sla || {}) };
  const today = new Date();
  for (const f of facts) {
    const inp = ssvcInputs(f);
    const decision = decide({ ...inp, mwb });
    let days = fixByDays(decision, sla, ctx.internet);
    let fixBy = new Date(today.getTime() + days * 86_400_000).toISOString().slice(0, 10);
    let fixReason = `${DECISION_INFO[decision].label} policy: ${days} days`;
    if (f.kev?.dueDate && f.kev.dueDate > today.toISOString().slice(0, 10) && f.kev.dueDate < fixBy) {
      fixBy = f.kev.dueDate;
      fixReason = "CISA KEV due date";
    }
    f.ssvcResult = { decision, label: DECISION_INFO[decision].label, tone: DECISION_INFO[decision].tone, mwb, ...inp };
    f.fixBy = fixBy;
    f.fixReason = fixReason;
    f.why = whyText(f, inp, mwb);
  }
  return facts;
}

function whyText(f, inp, mwb) {
  const bits = [];
  const src = f.ssvc?.source || "CISA SSVC";
  bits.push(inp.exploitation === "active" ? (f.kev ? "exploited (CISA KEV)" : `exploited (${src})`) : inp.exploitation === "poc" ? (f.ssvc?.pocWhy || "public exploit / PoC") : "no known exploitation");
  bits.push(inp.automatable === "yes" ? "automatable" : "not automatable");
  bits.push(`${inp.technicalImpact} impact`);
  bits.push(`mission & well-being ${mwb}`);
  if (inp.estimated.length) bits.push(`estimated: ${inp.estimated.join(", ")}`);
  return bits.join(" · ");
}

export { DECISION_INFO, DEFAULT_SLA };
