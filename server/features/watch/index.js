// Feature: Early warning - EPSS movers + CISA KEV trends.

import { epssMovers, kevTrends } from "./service.js";
import { writeWatchPdf } from "./pdf.js";

export default {
  id: "watch",
  title: "Early warning",
  icon: "trend",
  order: 6,
  description: "CVEs whose exploit chance jumped this week, and CISA KEV trends - spot trouble early.",

  register(app) {
    app.get("/api/watch/epss", async (_req, res) => {
      res.json(await epssMovers());
    });

    app.get("/api/watch/kev", async (_req, res) => {
      res.json(await kevTrends());
    });

    app.get("/api/watch/pdf", async (_req, res) => {
      const [epss, kev] = await Promise.allSettled([epssMovers(), kevTrends()]);
      if (kev.status === "rejected" && epss.status === "rejected") throw kev.reason;
      writeWatchPdf(res, { epss: epss.value || null, epssError: epss.reason?.message || null, kev: kev.value || null });
    });
  },
};
