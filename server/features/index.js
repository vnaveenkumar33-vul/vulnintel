// The feature list. Each feature = one folder here (server) + one file in
// public/js/features/ (screen). The menu is built from this list.
//
// ➕ To add a feature later (e.g. "watchlist", "kev-explorer", "epss-top"):
//    1. server/features/<id>/index.js  - export { id, title, icon, order, description, register(app) }
//    2. public/js/features/<id>.js     - export mount(el, ctx, route), optional update(route), unmount()
//    3. import it below and add it to the list.

import cve from "./cve/index.js";
import news from "./news/index.js";
import triage from "./triage/index.js";
import product from "./product/index.js";
import patch from "./patch/index.js";
import watch from "./watch/index.js";
import sbom from "./sbom/index.js";
import exposure from "./exposure/index.js";

export const features = [cve, news, triage, product, patch, watch, sbom, exposure].sort((a, b) => a.order - b.order);
