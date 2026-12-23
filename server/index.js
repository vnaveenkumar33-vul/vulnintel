// VulnIntel server. Serves the screen (public/) and the /api/* routes of
// every feature. Nothing is written to disk. Locally it answers only on
// 127.0.0.1; with PUBLIC_MODE=1 (Render) it is a public website with
// fair-use limits - see lib/config.js.

import express from "express";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { features } from "./features/index.js";
import { healthSnapshot } from "./lib/health.js";
import { isoDaysAgo } from "./lib/text.js";
import { loadKev } from "./sources/kev.js";
import { nvdHasKey } from "./sources/nvd.js";
import { loadFeedConfig } from "./sources/feeds.js";
import { warmMetasploit } from "./sources/metasploit.js";
import { warmExploitdb } from "./sources/exploitdb.js";
import { warmNuclei } from "./sources/nuclei.js";
import { warmMitre } from "./sources/mitre.js";
import { warmEtOpen } from "./sources/etopen.js";
import { warmSigma } from "./sources/sigma.js";
import { HOST, LIMITS, PORT, PUBLIC, PUBLIC_HOSTS, RATE } from "./lib/config.js";
import { clientIp, createGate, createRateLimit } from "./lib/ratelimit.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const PUBLIC_DIR = fileURLToPath(new URL("../public", import.meta.url));

const app = express();
app.disable("x-powered-by");

// Only answer to our own address (blocks DNS-rebinding tricks): this
// computer locally, or the website's own address in public mode.
const allowedHosts = new Set(PUBLIC ? PUBLIC_HOSTS : [`localhost:${PORT}`, `127.0.0.1:${PORT}`]);
app.get("/healthz", (req, res) => res.type("text/plain").send("ok")); // for the host's health check
app.use((req, res, next) => {
  if (!allowedHosts.has(String(req.headers.host || "").toLowerCase())) {
    res.status(421).type("text/plain").send(PUBLIC ? "Unknown address." : "VulnIntel only answers on localhost.");
    return;
  }
  next();
});

// Security headers: the page may load only its own files.
app.use((req, res, next) => {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (PUBLIC) res.setHeader("Strict-Transport-Security", "max-age=31536000");
  next();
});

// POSTs only from VulnIntel's own page: a custom header (other sites can't
// add it without permission) and, when the browser sends one, our own Origin.
const allowedOrigins = new Set(PUBLIC ? PUBLIC_HOSTS.map((h) => `https://${h}`) : [`http://localhost:${PORT}`, `http://127.0.0.1:${PORT}`]);
app.use((req, res, next) => {
  if (req.method === "GET" || req.method === "HEAD") return next();
  const origin = req.headers.origin;
  if (req.headers["x-vulnintel"] !== "1" || (origin && !allowedOrigins.has(String(origin).toLowerCase()))) {
    res.status(403).json({ error: "FORBIDDEN", message: "Requests must come from the VulnIntel page." });
    return;
  }
  next();
});
// Fair use on the public website: per-visitor limits, and only a few heavy
// jobs (reports, scans, PDFs) at once so the server never runs out of memory.
if (PUBLIC) {
  const all = createRateLimit(RATE.all);
  const heavyLimit = createRateLimit(RATE.heavy);
  const exposureLimit = createRateLimit(RATE.exposure);
  const gate = createGate(RATE);
  // path = the full path, e.g. /api/cve/CVE-2024-3400 (req.path is cut short under app.use("/api"))
  const isHeavy = (req, path) =>
    req.method === "POST" ||
    /^\/api\/cve\/[^/]+(\/pdf)?$/.test(path) ||
    path.endsWith("/pdf") ||
    path === "/api/product/search" ||
    path === "/api/watch/epss" ||
    (path === "/api/news" && req.query.fresh);
  const tooMany = (res, wait, what) => {
    res.setHeader("Retry-After", String(wait));
    const mins = Math.ceil(wait / 60);
    res.status(429).json({ error: "RATE_LIMIT", message: `You have reached the fair-use limit for ${what}. Please try again in ${mins} minute${mins === 1 ? "" : "s"}.` });
  };
  app.use("/api", (req, res, next) => {
    const ip = clientIp(req);
    let wait = all(ip);
    if (wait) return tooMany(res, wait, "this website");
    const path = req.originalUrl.split("?")[0];
    if (path.startsWith("/api/exposure/") && (wait = exposureLimit(ip))) return tooMany(res, wait, "exposure checks");
    if (!isHeavy(req, path)) return next();
    if ((wait = heavyLimit(ip))) return tooMany(res, wait, "reports and scans");
    gate(req, res, next);
  });
}
app.use("/api", express.json({ limit: `${LIMITS.jsonMb}mb` }));
app.use("/api", express.raw({ type: "application/octet-stream", limit: `${LIMITS.uploadMb}mb` }));

app.get("/api/features", (req, res) => {
  res.json(features.map(({ id, title, icon, order, description }) => ({ id, title, icon, order, description })));
});

app.get("/api/status", async (req, res) => {
  let kev = null;
  try {
    const k = await loadKev();
    const since7 = isoDaysAgo(7);
    kev = {
      count: k.count,
      catalogVersion: k.catalogVersion,
      latestDateAdded: k.latestDateAdded,
      addedLast7: k.list.filter((v) => v.dateAdded >= since7).length,
      latest: [...k.list]
        .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || b.cveID.localeCompare(a.cveID))
        .slice(0, 8)
        .map((v) => ({
          id: v.cveID,
          vendor: v.vendorProject,
          product: v.product,
          name: v.vulnerabilityName,
          dateAdded: v.dateAdded,
          ransomware: v.knownRansomwareCampaignUse === "Known",
        })),
    };
  } catch {
    kev = null;
  }
  res.json({ app: { name: "VulnIntel", version: pkg.version }, mode: { public: PUBLIC, limits: LIMITS }, nvdKey: nvdHasKey, kev, sources: healthSnapshot() });
});

for (const f of features) f.register(app);

app.use("/api", (req, res) => res.status(404).json({ error: "NOT_FOUND", message: "No such API." }));
app.use(express.static(PUBLIC_DIR, { index: "index.html", maxAge: 0 }));

// Errors: a plain message for the screen; details only in this console.
app.use((err, req, res, _next) => {
  if (err.type === "entity.too.large") err = Object.assign(new Error(`That file is too big (the limit is ${LIMITS.uploadMb} MB).`), { status: 413, code: "TOO_LARGE" });
  else if (err.type === "entity.parse.failed") err = Object.assign(new Error("The request was not valid JSON."), { status: 400, code: "BAD_JSON" });
  const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  if (status >= 500) console.error(`[${new Date().toISOString()}] ${req.method} ${req.path} -> ${err.code || err.name}: ${err.message}`);
  if (res.headersSent) {
    res.end();
    return;
  }
  res.status(status).json({
    error: err.code || (status === 500 ? "INTERNAL" : "ERROR"),
    message: err.code ? err.message : status === 500 ? "Something went wrong inside VulnIntel. Please try again." : err.message,
  });
});

loadFeedConfig();
app.listen(PORT, HOST, (err) => {
  if (err) {
    console.error(err.code === "EADDRINUSE"
      ? `Port ${PORT} is already in use - VulnIntel is probably already running in another window (open http://localhost:${PORT}). Close that window first, or set another PORT in .env.`
      : `VulnIntel could not start: ${err.message}`);
    process.exitCode = 1;
    return;
  }
  if (PUBLIC) {
    console.log(`VulnIntel ${pkg.version} running as a PUBLIC website on port ${PORT} for: ${PUBLIC_HOSTS.join(", ") || "(no address set!)"}`);
    if (!PUBLIC_HOSTS.length) console.log("WARNING: no public address known - set PUBLIC_HOSTS, or every visitor is refused.");
    console.log(`Exposure check: ${LIMITS.exposure}. Uploads up to ${LIMITS.uploadMb} MB. Fair-use limits are on.`);
  } else {
    console.log(`VulnIntel ${pkg.version} running at http://localhost:${PORT}  (local only; press Ctrl+C to stop)`);
  }
  console.log(nvdHasKey ? "NVD API key: found (fast lookups)." : "NVD API key: none (free limit - 5 NVD calls per 30 s; still fine).");
  loadKev().catch(() => console.log("CISA KEV list could not be loaded yet - will retry on first use."));
  // exploit, threat-actor and detection lists - loaded in the background, kept in memory only.
  // One after another, not all at once: each big download briefly needs a lot of
  // memory while it is read, and loading them together would add those peaks up.
  (async () => {
    for (const [name, warm] of [["Metasploit", warmMetasploit], ["Exploit-DB", warmExploitdb], ["Nuclei", warmNuclei], ["MITRE ATT&CK", warmMitre], ["ET Open", warmEtOpen], ["Sigma", warmSigma]]) {
      await warm().catch(() => console.log(`${name} list could not be loaded yet - will retry on first use.`));
    }
  })();
});
