// Run mode. On your own computer VulnIntel is "local": it answers only on
// localhost, with generous limits. On a public server (Render) set
// PUBLIC_MODE=1: it then answers on the server's web address, limits how
// much each visitor can do, and keeps uploads and Exposure check small.

const on = (v) => /^(1|true|yes|on)$/i.test(String(v || "").trim());

export const PUBLIC = on(process.env.PUBLIC_MODE);
export const PORT = Number(process.env.PORT) || 4000;
// Public servers must listen on every network card; locally only on this computer.
// (BIND_HOST overrides it, e.g. to try public mode safely on your own computer.)
export const HOST = process.env.BIND_HOST || (PUBLIC ? "0.0.0.0" : "127.0.0.1");

// The web addresses VulnIntel answers to in public mode. Render sets
// RENDER_EXTERNAL_HOSTNAME by itself; PUBLIC_HOSTS adds more (comma-separated),
// for example your own domain.
export const PUBLIC_HOSTS = [process.env.RENDER_EXTERNAL_HOSTNAME, ...String(process.env.PUBLIC_HOSTS || "").split(",")]
  .map((h) => String(h || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
  .filter(Boolean);

// Exposure check in public mode: "limited" (default) or "off".
const exposureMode = String(process.env.EXPOSURE_CHECK || "").trim().toLowerCase();

export const LIMITS = PUBLIC
  ? {
      uploadMb: 5,
      jsonMb: 2,
      exposure: exposureMode === "off" ? "off" : "limited",
      exposureMaxIps: 16, // a /28 range
      exposureMaxDomains: 3,
    }
  : {
      uploadMb: 60,
      jsonMb: 4,
      exposure: "on",
      exposureMaxIps: 256, // a /24 range
      exposureMaxDomains: 30,
    };

// What one visitor may do (public mode only).
export const RATE = {
  all: { max: 300, windowMs: 10 * 60 * 1000 }, // any API call: 300 per 10 minutes
  heavy: { max: 150, windowMs: 60 * 60 * 1000 }, // reports, scans, PDFs: 150 per hour
  exposure: { max: 10, windowMs: 60 * 60 * 1000 }, // exposure checks: 10 per hour
  running: 4, // heavy jobs running at the same time, for everyone together
  waiting: 30, // more wait in line, up to this many
  waitMs: 60_000, // ...for at most a minute
};
