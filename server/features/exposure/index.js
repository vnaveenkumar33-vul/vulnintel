// Feature: Internet exposure check - what attackers can already see on your
// public IPs / domains (Shodan InternetDB), with exploited CVEs first.

import { parseContext } from "../../intel/ssvc.js";
import { AppError, badRequest } from "../../lib/errors.js";
import { LIMITS, PUBLIC } from "../../lib/config.js";
import { checkExposure } from "./service.js";
import { writeExposurePdf } from "./pdf.js";

const targetsOf = (req) => {
  if (LIMITS.exposure === "off") throw new AppError(403, "EXPOSURE_OFF", "Exposure check is turned off on this public website. Download VulnIntel and run it on your own computer to use it.");
  // on the public website the visitor must confirm they may check these addresses
  if (PUBLIC && req.body?.authorised !== true) throw badRequest("Please confirm that you own these addresses or are authorised to check them.");
  const t = String(req.body?.targets || "");
  if (t.length > 20_000) throw badRequest("Too much text - paste at most a few hundred addresses.");
  return t;
};

export default {
  id: "exposure",
  title: "Exposure check",
  icon: "globe",
  order: 8,
  description: "Your public IPs or domains: open ports, risky services and exploitable CVEs that attackers can already see.",

  register(app) {
    app.post("/api/exposure/check", async (req, res) => {
      res.json(await checkExposure(targetsOf(req), parseContext(req.body?.context)));
    });

    app.post("/api/exposure/pdf", async (req, res) => {
      const ctx = parseContext(req.body?.context);
      writeExposurePdf(res, await checkExposure(targetsOf(req), ctx), { ...ctx, internet: "yes" });
    });
  },
};
