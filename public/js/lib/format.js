// Dates, numbers, severity words.

const nf = new Intl.NumberFormat("en-IN");
export const num = (n) => (n == null ? "-" : nf.format(n));

function toDate(iso) {
  if (!iso) return null;
  const d = new Date(String(iso).length === 10 ? `${iso}T00:00:00Z` : iso);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function fmtDate(iso) {
  const d = toDate(iso);
  if (!d) return "-";
  const opts = { day: "2-digit", month: "short", year: "numeric" };
  if (String(iso).length === 10) opts.timeZone = "UTC";
  return d.toLocaleDateString("en-IN", opts);
}

export function fmtDateTime(iso) {
  const d = toDate(iso);
  return d ? d.toLocaleString("en-IN", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "-";
}

export function timeAgo(iso) {
  const d = toDate(iso);
  if (!d) return "";
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  if (s < 0) return "just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const days = Math.round(s / 86400);
  return days === 1 ? "yesterday" : `${days} days ago`;
}

export function daysFromNow(iso) {
  const d = toDate(iso);
  return d ? Math.round((d.getTime() - Date.now()) / 86400000) : null;
}

export const pct = (x, digits = 1) => (x == null || !Number.isFinite(x) ? "-" : `${(x * 100).toFixed(digits)}%`);

/** EPSS score as a percent; never shows a misleading "100.00%". */
export const epssPct = (x) => (x == null ? "-" : x >= 0.99995 ? ">99.99%" : pct(x, x < 0.1 ? 2 : 1));

/** EPSS percentile in words: "top 0.1% of all CVEs" / "higher than 62% of CVEs". */
export const rankText = (p) => (p >= 0.9 ? `top ${Math.max(0.1, (1 - p) * 100).toFixed(1)}% of all CVEs` : `higher than ${pct(p, 1)} of CVEs`);

export const LEVEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", none: "Not scored" };
export const SEV_COLOR = { critical: "#fb3b5e", high: "#fb923c", medium: "#facc15", low: "#4ade80", none: "#94a3b8" };

/** Client-side copy of the server's CVE normaliser (for instant feedback). */
export function normalizeCveId(input) {
  const s = String(input ?? "").trim().toUpperCase().replace(/[\s_–—]+/g, "-");
  const m = s.match(/^(?:CVE-?)?(\d{4})-?(\d{4,7})$/);
  return m ? `CVE-${m[1]}-${m[2]}` : null;
}
