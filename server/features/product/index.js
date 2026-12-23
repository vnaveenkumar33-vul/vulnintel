// Feature: Product / version check - "is Apache Tomcat 9.0.80 affected?"
// Every CVE NVD matches to that version, exploited ones first, the version
// to upgrade to, CISA SSVC decisions and a PDF.

import { parseContext } from "../../intel/ssvc.js";
import { checkProduct, searchProducts } from "./service.js";
import { writeProductPdf } from "./pdf.js";

export default {
  id: "product",
  title: "Product check",
  icon: "box",
  order: 4,
  description: "Type a product and version - see every CVE that affects it and the version to upgrade to.",

  register(app) {
    app.get("/api/product/search", async (req, res) => {
      res.json(await searchProducts(req.query.q));
    });

    app.post("/api/product/check", async (req, res) => {
      res.json(await checkProduct(req.body?.cpe, req.body?.version, parseContext(req.body?.context)));
    });

    app.post("/api/product/pdf", async (req, res) => {
      const ctx = parseContext(req.body?.context);
      writeProductPdf(res, await checkProduct(req.body?.cpe, req.body?.version, ctx), ctx);
    });
  },
};
