// Feature: Patch Tuesday - Microsoft's monthly security updates ranked by
// real-world threat, with zero-days, KB list, charts and a PDF.

import { parseContext } from "../../intel/ssvc.js";
import { patchMonth, releases } from "./service.js";
import { writePatchPdf } from "./pdf.js";

export default {
  id: "patch",
  title: "Patch Tuesday",
  icon: "calendar",
  order: 5,
  description: "Microsoft's monthly updates: zero-days first, what to patch first, which KBs to install.",

  register(app) {
    app.get("/api/patch/releases", async (_req, res) => {
      res.json({ releases: await releases() });
    });

    app.post("/api/patch/month", async (req, res) => {
      res.json(await patchMonth(req.body?.id, parseContext(req.body?.context)));
    });

    app.post("/api/patch/pdf", async (req, res) => {
      const ctx = parseContext(req.body?.context);
      writePatchPdf(res, await patchMonth(req.body?.id, ctx), ctx);
    });
  },
};
