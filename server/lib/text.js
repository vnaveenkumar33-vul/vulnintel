// Text helpers: HTML -> plain text, CVE ids, safe links, dates.

const NAMED = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ndash: "–", mdash: "—",
  hellip: "…", rsquo: "’", lsquo: "‘", rdquo: "”", ldquo: "“", copy: "©", reg: "®",
  trade: "™", bull: "•", middot: "·", laquo: "«", raquo: "»",
};

export function decodeEntities(input) {
  return String(input ?? "").replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, ent) => {
    if (ent[0] === "#") {
      const n = ent[1].toLowerCase() === "x" ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : "";
    }
    return NAMED[ent.toLowerCase()] ?? match;
  });
}

/** HTML (or text with tags) -> readable plain text. Never returns markup. */
export function htmlToText(html) {
  if (!html) return "";
  let s = String(html);
  s = s
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|h\d|tr|ul|ol)>/gi, "\n")
    .replace(/<li[^>]*>/gi, "• ")
    .replace(/<[^>]+>/g, " ");
  s = decodeEntities(s);
  // a second pass for feeds that encode their HTML twice
  if (/<[a-z/][^>]*>/i.test(s)) s = decodeEntities(s.replace(/<[^>]+>/g, " "));
  return s
    .replace(/[ \t\f\v ]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function clamp(text, max) {
  const s = String(text ?? "").trim();
  return s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s;
}

const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;

export function extractCves(text) {
  return [...new Set((String(text ?? "").match(CVE_RE) || []).map((x) => x.toUpperCase()))];
}

/** "cve 2024 3400", "2024-3400", "CVE-2024-3400" -> "CVE-2024-3400"; else null. */
export function normalizeCveId(input) {
  const s = String(input ?? "").trim().toUpperCase().replace(/[\s_–—]+/g, "-");
  const m = s.match(/^(?:CVE-?)?(\d{4})-?(\d{4,7})$/);
  if (!m) return null;
  const year = Number(m[1]);
  if (year < 1999 || year > new Date().getFullYear() + 1) return null;
  return `CVE-${m[1]}-${m[2]}`;
}

/** Only http(s) links survive; anything else -> null. */
export function safeUrl(url) {
  try {
    const u = new URL(String(url ?? "").trim());
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

export function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

export function isoDaysAgo(days) {
  return new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * A stand-alone copy of a piece of a big text. A piece cut with slice() or
 * split() can keep the whole downloaded file alive in memory; a copy cannot.
 */
export function own(s) {
  return s == null || s.length < 13 ? s : Buffer.from(s, "utf8").toString("utf8");
}
