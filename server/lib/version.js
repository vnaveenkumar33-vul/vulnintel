// Loose version comparison for product / package versions
// ("9.0.80" < "9.0.100", "1.2.3-rc1" < "1.2.3", "2.14.1" < "2.15.0").

function parts(v) {
  return String(v ?? "")
    .trim()
    .replace(/^v(?=\d)/i, "")
    .split(/[.\-_+:~ ]/)
    .filter(Boolean)
    .map((p) => (/^\d+$/.test(p) ? Number(p) : p.toLowerCase()));
}

const PRE = /^(a|alpha|b|beta|rc|pre|preview|dev|snapshot|m)\d*$/;

/** -1 when a < b, 0 when equal, 1 when a > b. */
export function compareVersions(a, b) {
  const x = parts(a);
  const y = parts(b);
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const p = x[i];
    const q = y[i];
    if (p === undefined || q === undefined) {
      // "1.2" vs "1.2.0" are equal; "1.2.3" vs "1.2.3-rc1": the pre-release is lower
      const rest = p === undefined ? q : p;
      if (typeof rest === "string" && PRE.test(rest)) return p === undefined ? 1 : -1;
      if (rest === 0) continue;
      return p === undefined ? -1 : 1;
    }
    if (p === q) continue;
    if (typeof p === "number" && typeof q === "number") return p < q ? -1 : 1;
    // a number part ranks above a word part ("1.2.3" > "1.2.rc1")
    if (typeof p === "number") return 1;
    if (typeof q === "number") return -1;
    return p < q ? -1 : 1;
  }
  return 0;
}

export const versionLt = (a, b) => compareVersions(a, b) < 0;

/** Highest version in a list (or null). */
export function maxVersion(list) {
  return (list || []).filter(Boolean).reduce((m, v) => (m === null || compareVersions(v, m) > 0 ? v : m), null);
}

/** True when `v` is a concrete version (not *, -, empty). */
export const isConcrete = (v) => Boolean(v) && !/^[*-]$/.test(String(v).trim());
