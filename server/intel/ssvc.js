// CISA SSVC (Stakeholder-Specific Vulnerability Categorization) - the
// official CISA decision tree: Track / Track* / Attend / Act.
// Inputs: Exploitation, Automatable, Technical Impact, Mission & Well-being.
// Source: CISA "SSVC Guide" (2022), https://www.cisa.gov/ssvc

export const DECISIONS = ["act", "attend", "trackstar", "track"];
export const DECISION_INFO = {
  act: { label: "Act", tone: "critical", text: "Fix now with top priority, and tell leadership. Apply the fix or mitigation as soon as possible." },
  attend: { label: "Attend", tone: "high", text: "Needs attention from senior staff. Fix sooner than the normal patch cycle." },
  trackstar: { label: "Track*", tone: "medium", text: "Fix in the normal cycle, but watch closely for changes (new exploits, new targets)." },
  track: { label: "Track", tone: "low", text: "No action needed now beyond the normal patch cycle." },
};

// [exploitation][automatable][technicalImpact] -> [low, medium, high] mission & well-being
const TREE = {
  none: {
    no: { partial: ["track", "track", "track"], total: ["track", "track", "trackstar"] },
    yes: { partial: ["track", "track", "attend"], total: ["track", "track", "attend"] },
  },
  poc: {
    no: { partial: ["track", "track", "trackstar"], total: ["track", "trackstar", "attend"] },
    yes: { partial: ["track", "track", "attend"], total: ["track", "trackstar", "attend"] },
  },
  active: {
    no: { partial: ["track", "track", "attend"], total: ["track", "attend", "act"] },
    yes: { partial: ["attend", "attend", "act"], total: ["attend", "act", "act"] },
  },
};

const MWB_INDEX = { low: 0, medium: 1, high: 2 };

/** CISA table: Mission Prevalence x Public Well-being Impact -> low / medium / high. */
export function missionWellbeing(mission = "support", wellbeing = "minimal") {
  if (mission === "essential" || wellbeing === "irreversible") return "high";
  if (mission === "minimal" && wellbeing === "minimal") return "low";
  return "medium";
}

/** The CISA decision for one set of inputs. */
export function decide({ exploitation, automatable, technicalImpact, mwb }) {
  const e = TREE[exploitation] ? exploitation : "none";
  const a = automatable === "yes" ? "yes" : "no";
  const t = technicalImpact === "total" ? "total" : "partial";
  return TREE[e][a][t][MWB_INDEX[mwb] ?? 1];
}

const vec = (vector, key) => (String(vector || "").match(new RegExp(`(?:^|/)${key}:([A-Z])`)) || [])[1] || null;

/**
 * SSVC inputs for one CVE from what we know about it. CISA's own SSVC values
 * (from CVE.org "Vulnrichment") win; otherwise they are estimated from
 * KEV / exploit databases / the CVSS vector, and marked as estimated.
 */
export function ssvcInputs(f) {
  const est = [];
  let exploitation;
  if (f.kev || f.ssvc?.exploitation === "active") exploitation = "active";
  else if (f.ssvc?.exploitation === "poc" || f.exploit?.tool || f.exploit?.poc) exploitation = "poc";
  else exploitation = "none";
  if (!f.ssvc?.exploitation && !f.kev) est.push("exploitation");

  let automatable = f.ssvc?.automatable;
  if (automatable !== "yes" && automatable !== "no") {
    const v = f.cvss?.vector;
    automatable = vec(v, "AV") === "N" && vec(v, "PR") === "N" && vec(v, "UI") === "N" && vec(v, "AC") !== "H" ? "yes" : "no";
    est.push("automatable");
  }

  let technicalImpact = f.ssvc?.technicalImpact;
  if (technicalImpact !== "total" && technicalImpact !== "partial") {
    const v = f.cvss?.vector;
    const high = (k) => ["H", "C"].includes(vec(v, k));
    technicalImpact = (high("C") && high("I")) || (high("VC") && high("VI")) ? "total" : "partial";
    est.push("technical impact");
  }
  return { exploitation, automatable, technicalImpact, estimated: est };
}

/** Suggested fix-by days for a decision (internet-facing systems get half). */
export function fixByDays(decision, sla, internet) {
  const base = sla[decision] ?? 180;
  return internet === "yes" && (decision === "act" || decision === "attend") ? Math.max(1, Math.ceil(base / 2)) : base;
}

export const DEFAULT_SLA = { act: 7, attend: 30, trackstar: 90, track: 180 };

const pick = (v, allowed, dflt) => (allowed.includes(v) ? v : dflt);

/** Clean the "your environment" answers sent by the screen. */
export function parseContext(c = {}) {
  const sla = { ...DEFAULT_SLA };
  for (const k of Object.keys(DEFAULT_SLA)) {
    const n = Number(c?.sla?.[k]);
    if (Number.isInteger(n) && n >= 1 && n <= 365) sla[k] = n;
  }
  return {
    mission: pick(c?.mission, ["minimal", "support", "essential"], "support"),
    wellbeing: pick(c?.wellbeing, ["minimal", "material", "irreversible"], "minimal"),
    internet: pick(c?.internet, ["yes", "no", "mixed"], "mixed"),
    sla,
  };
}

export const CONTEXT_TEXT = {
  mission: { minimal: "Minimal - nice to have", support: "Supports the business", essential: "Essential - business stops without it" },
  wellbeing: { minimal: "Minimal harm", material: "Material harm (money, privacy, safety)", irreversible: "Irreversible harm (lives, major loss)" },
  internet: { yes: "Internet-facing", no: "Internal only", mixed: "Mixed / not sure" },
};
