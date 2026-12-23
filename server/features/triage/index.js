// Feature: Bulk triage - paste CVEs or upload a scanner file (Nessus,
// OpenVAS, Qualys / any CSV), answer three questions about the environment,
// and get every CVE ranked with CISA's SSVC decision and a fix-by date.
// Nothing is stored: the file is read in memory and forgotten.

import { badRequest } from "../../lib/errors.js";
import { parseContext } from "../../intel/ssvc.js";
import { cleanItems, scoreItems } from "../../intel/rows.js";
import { parseFindings } from "./parse.js";
import { writeTriagePdf } from "./pdf.js";
import { fileName as nameOf, fileText as readUpload } from "../../lib/upload.js";

const fileText = (req) => readUpload(req, "Please export the scan as .nessus, .xml or .csv.");

export default {
  id: "triage",
  title: "Triage",
  icon: "filter",
  order: 3,
  description: "Rank many CVEs or a whole scan file with CISA's SSVC decision and fix-by dates.",

  register(app) {
    // a scanner file / text file -> CVEs with hosts
    app.post("/api/triage/parse", (req, res) => {
      res.json(parseFindings(fileText(req), nameOf(req)));
    });

    // pasted text -> CVEs
    app.post("/api/triage/parse-text", (req, res) => {
      const text = String(req.body?.text || "");
      if (!text.trim()) throw badRequest("Paste some CVE ids first.");
      if (text.length > 2_000_000) throw badRequest("That is too much text (2 MB limit).");
      res.json(parseFindings(text, ""));
    });

    // score up to 100 CVEs (the screen sends batches and shows progress)
    app.post("/api/triage/score", async (req, res) => {
      const items = cleanItems(req.body?.items, 100);
      res.json(await scoreItems(items, parseContext(req.body?.context)));
    });

    // PDF report: the screen sends the CVE list again; scores are recomputed here
    app.post("/api/triage/pdf", async (req, res) => {
      const raw = Array.isArray(req.body?.items) ? req.body.items : [];
      const items = cleanItems(raw, 1500);
      const hosts = new Map(raw.map((x) => [String(x?.id || "").toUpperCase(), { hostCount: Number(x?.hostCount) || 0, hosts: Array.isArray(x?.hosts) ? x.hosts.slice(0, 6).map((h) => String(h).slice(0, 60)) : [] }]));
      const ctx = parseContext(req.body?.context);
      const { rows, notes } = await scoreItems(items, ctx);
      for (const r of rows) Object.assign(r, hosts.get(r.id) || { hostCount: 0, hosts: [] });
      writeTriagePdf(res, { rows, notes, ctx, source: String(req.body?.source || "").slice(0, 120) });
    });
  },
};
