// Sort each news item into categories by its words. One item can be in
// several (e.g. "zero-day exploited in ransomware attacks").

export const TAGS = {
  zeroday: { label: "Zero-day", tone: "critical" },
  exploited: { label: "Exploited", tone: "critical" },
  ransomware: { label: "Ransomware", tone: "high" },
  breach: { label: "Breach / leak", tone: "high" },
  advisory: { label: "Patches & advisories", tone: "info" },
  general: { label: "General", tone: "none" },
};

const ORDER = Object.keys(TAGS);

const RULES = [
  { tag: "zeroday", re: /\bzero[- ]?days?\b|\b0-?days?\b/i },
  {
    tag: "exploited",
    re: /\b(actively|being|widely|mass(ively)?)[ -]exploit|exploited in the wild|\bin[- ]the[- ]wild\b|under (active )?exploitation|known exploited|exploitation (attempts|activity)|\bexploited\b/i,
  },
  { tag: "ransomware", re: /ransomware|extortion|\blockbit\b|\bakira\b|black ?basta|\bclop\b|\bqilin\b|\bscattered spider\b/i },
  {
    tag: "breach",
    re: /data breach|\bbreach(ed|es)?\b|(?<!memory )\bleak(ed|s)?\b|exposed (the )?(personal|data|records|information)|stolen data|data theft|hackers? stole|steal(s|ing)? (customer|user|personal) data|compromised (accounts|data|customer)|stolen credentials|credential (theft|abuse)|unauthori[sz]ed access/i,
  },
  { tag: "advisory", re: /\bpatch(es|ed)?\b|security update|\badvisor(y|ies)\b|\bfix(es|ed)?\b|vulnerabilit(y|ies)|CVE-\d{4}-\d+/i },
];

export function classify(item, source) {
  const text = `${item.title}\n${item.summary || ""}`;
  const tags = RULES.filter((r) => r.re.test(text)).map((r) => r.tag);
  if ((source?.type === "vendor" || source?.type === "research") && !tags.includes("advisory")) tags.push("advisory");
  return tags.length ? tags : ["general"];
}

export function orderTags(tags) {
  return [...new Set(tags)].sort((a, b) => ORDER.indexOf(a) - ORDER.indexOf(b));
}
