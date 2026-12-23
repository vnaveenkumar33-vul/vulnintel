// Feature: Today's News - zero-days, exploited CVEs (CISA KEV), ransomware,
// breaches and vendor advisories from free feeds. PDF briefing.

import { badRequest } from "../../lib/errors.js";
import { createCache } from "../../lib/cache.js";
import { TAGS } from "./classify.js";
import { WINDOWS, getNews } from "./service.js";
import { writeNewsPdf } from "./pdf.js";

const results = createCache({ ttlMs: 10 * 60 * 1000, max: 10 });

function daysFrom(req) {
  const d = Number(req.query.days ?? 1);
  if (!WINDOWS.includes(d)) throw badRequest(`days must be one of ${WINDOWS.join(", ")}`);
  return d;
}

function load(days, fresh) {
  if (fresh) results.clear();
  return results.get(String(days), () => getNews({ days, fresh }));
}

export default {
  id: "news",
  title: "Today's News",
  icon: "radar",
  order: 2,
  description: "Zero-days, newly exploited CVEs, ransomware, breaches and vendor advisories.",

  register(app) {
    app.get("/api/news", async (req, res) => {
      res.json(await load(daysFrom(req), req.query.fresh === "1"));
    });

    app.get("/api/news/pdf", async (req, res) => {
      const days = daysFrom(req);
      const tag = String(req.query.tag || "all");
      if (tag !== "all" && !TAGS[tag]) throw badRequest("Unknown category.");
      const source = String(req.query.source || "all").slice(0, 40);
      const q = String(req.query.q || "").slice(0, 80);
      writeNewsPdf(res, await load(days, false), { tag, q, source });
    });
  },
};
