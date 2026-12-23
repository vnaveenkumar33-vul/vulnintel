// Feature: SBOM / dependency scan - upload a lock file or SBOM and see which
// open-source packages have known vulnerabilities, which are exploited, and
// the version to upgrade each one to. Nothing is stored.

import { badRequest } from "../../lib/errors.js";
import { parseContext } from "../../intel/ssvc.js";
import { fileName, fileText } from "../../lib/upload.js";
import { parseManifest } from "./parse.js";
import { cleanPackages, scanPackages } from "./service.js";
import { writeSbomPdf } from "./pdf.js";

export default {
  id: "sbom",
  title: "SBOM scan",
  icon: "package",
  order: 7,
  description: "Upload a lock file or SBOM: vulnerable open-source packages, exploited ones first, and what to upgrade to.",

  register(app) {
    app.post("/api/sbom/parse", (req, res) => {
      res.json(parseManifest(fileText(req, "Upload the lock file or SBOM itself, not a ZIP."), fileName(req)));
    });

    app.post("/api/sbom/parse-text", (req, res) => {
      const text = String(req.body?.text || "");
      if (!text.trim()) throw badRequest("Paste the file contents first.");
      if (text.length > 3_000_000) throw badRequest("That is too much text (3 MB limit).");
      res.json(parseManifest(text, String(req.body?.name || "")));
    });

    app.post("/api/sbom/scan", async (req, res) => {
      res.json(await scanPackages(cleanPackages(req.body?.packages), parseContext(req.body?.context)));
    });

    app.post("/api/sbom/pdf", async (req, res) => {
      const ctx = parseContext(req.body?.context);
      const result = await scanPackages(cleanPackages(req.body?.packages), ctx);
      writeSbomPdf(res, result, ctx, { source: String(req.body?.source || "").slice(0, 120), format: String(req.body?.format || "").slice(0, 60) });
    });
  },
};
