// Related CVEs: (1) other EXPLOITED CVEs in the same product (CISA KEV),
// (2) the newest CVEs for the same product (NVD).

import { kevSameProduct, loadKev } from "../../sources/kev.js";
import { newestFor } from "../../sources/nvd.js";
import { clamp } from "../../lib/text.js";
import { collectMetrics } from "./cvss.js";

function en(list) {
  const d = (list || []).find((x) => String(x.lang || "").startsWith("en")) || (list || [])[0];
  return String(d?.value || "").replace(/\s+/g, " ").trim(); // one line for cards and tables
}

export async function buildRelated(report) {
  const key = report.relatedKey;
  const label = key ? [key.vendor, key.product].filter(Boolean).join(" ") : null;
  if (!key) return { product: null, kev: [], nvd: [], nvdTotal: 0, note: "No product information to match on." };

  const kevP = loadKev().catch(() => null);
  const [kevR, nvdR] = await Promise.allSettled([
    kevSameProduct({ vendor: key.vendor, product: key.product }, report.id, 12),
    key.cpe || key.product ? newestFor({ cpe: key.cpe, keyword: key.cpe ? null : key.product }, 16) : Promise.resolve({ total: 0, items: [] }),
  ]);
  const kev = await kevP;

  const kevList = kevR.status === "fulfilled"
    ? kevR.value.map((v) => ({
        id: v.cveID,
        name: v.vulnerabilityName,
        dateAdded: v.dateAdded,
        dueDate: v.dueDate,
        ransomware: v.knownRansomwareCampaignUse === "Known",
        summary: clamp(v.shortDescription, 240),
      }))
    : [];

  let nvdList = [];
  let nvdTotal = 0;
  if (nvdR.status === "fulfilled") {
    nvdTotal = nvdR.value.total;
    nvdList = nvdR.value.items
      .filter((c) => c?.id && c.id !== report.id)
      .slice(0, 12)
      .map((c) => {
        const m = collectMetrics(c, null, null)[0];
        return {
          id: c.id,
          published: c.published,
          score: m?.score ?? null,
          level: m?.level ?? "none",
          inKev: Boolean(kev?.byId.has(c.id)),
          summary: clamp(en(c.descriptions), 240),
        };
      });
  }

  return {
    product: label,
    matchedBy: key.cpe ? `NVD product id ${key.cpe}` : key.product ? `product name "${key.product}"` : null,
    kev: kevList,
    nvd: nvdList,
    nvdTotal,
    errors: {
      kev: kevR.status === "rejected" ? "CISA KEV unreachable" : null,
      nvd: nvdR.status === "rejected" ? "NVD unreachable or busy - try again in a minute" : null,
    },
  };
}
