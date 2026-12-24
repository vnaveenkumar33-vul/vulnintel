// Feature: CVE Lookup. Type a CVE -> full report, related CVEs, PDF.
// Type a name instead (Log4Shell, an official name, a product, a hacker group) -> matching CVEs.

import { createCache } from "../../lib/cache.js";
import { badRequest } from "../../lib/errors.js";
import { normalizeCveId } from "../../lib/text.js";
import { buildReport } from "./report.js";
import { buildRelated } from "./related.js";
import { writeCvePdf } from "./pdf.js";
import { searchCves } from "./search.js";

// Memory only (nothing saved): repeat looks within 30 min are instant and
// stay inside the NVD free limit.
const reports = createCache({ ttlMs: 30 * 60 * 1000, max: 200 });
const relateds = createCache({ ttlMs: 60 * 60 * 1000, max: 200 });
const searches = createCache({ ttlMs: 30 * 60 * 1000, max: 200 });

function idFrom(req) {
  const id = normalizeCveId(req.params.id);
  if (!id) throw badRequest("That doesn't look like a CVE number. Example: CVE-2024-3400");
  return id;
}

function getReport(id, fresh = false) {
  if (fresh) {
    reports.delete(id);
    relateds.delete(id);
  }
  return reports.get(id, () => buildReport(id));
}

async function getRelated(id) {
  const report = await getReport(id);
  return relateds.get(id, () => buildRelated(report));
}

export default {
  id: "cve",
  title: "CVE Lookup",
  icon: "search",
  order: 1,
  description: "Details, exploitation, remediation, vendor advisories and related CVEs for one CVE.",

  register(app) {
    // before /api/cve/:id, so "search" is not read as a CVE number
    app.get("/api/cve/search", async (req, res) => {
      const q = String(req.query.q ?? "").replace(/\s+/g, " ").trim();
      if (q.length > 120) throw badRequest("Please use 120 characters or fewer.");
      const key = q.toLowerCase();
      const result = await searches.get(key, () => searchCves(q));
      if (Object.keys(result.errors).length) searches.delete(key); // a source failed: ask again next time
      res.json(result);
    });

    app.get("/api/cve/:id", async (req, res) => {
      res.json(await getReport(idFrom(req), req.query.fresh === "1"));
    });

    app.get("/api/cve/:id/related", async (req, res) => {
      res.json(await getRelated(idFrom(req)));
    });

    app.get("/api/cve/:id/pdf", async (req, res) => {
      const id = idFrom(req);
      const report = await getReport(id);
      // related CVEs are a bonus in the PDF: wait at most 40 s for them
      const related = await Promise.race([
        getRelated(id).catch(() => null),
        new Promise((resolve) => setTimeout(() => resolve(null), 40_000)),
      ]);
      writeCvePdf(res, report, related);
    });
  },
};
