// FIRST EPSS - the chance (0-1) that a CVE is exploited in the next 30 days,
// with a 30-day history for the trend line.

import zlib from "node:zlib";
import { fetchBuffer, fetchJson } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { chunk, mapLimit } from "../lib/pool.js";

registerSource("epss", "FIRST EPSS - Exploit Prediction Scoring", "https://www.first.org/epss/");

// id -> { value: {score, percentile, date} | null, until }
const batchMemo = new Map();
const BATCH_TTL = 6 * 60 * 60 * 1000;

/** Current EPSS for many CVEs (100 per call). Returns Map id -> { score, percentile, date }. */
export async function epssBatch(ids) {
  const out = new Map();
  const missing = [];
  const now = Date.now();
  for (const id of new Set(ids)) {
    const hit = batchMemo.get(id);
    if (hit && hit.until > now) {
      if (hit.value) out.set(id, hit.value);
    } else missing.push(id);
  }
  await mapLimit(chunk(missing, 100), 3, async (part) => {
    const data = await fetchJson(`https://api.first.org/data/v1/epss?cve=${part.join(",")}&limit=100`, { source: "epss", timeoutMs: 20_000 });
    const until = Date.now() + BATCH_TTL;
    for (const id of part) batchMemo.set(id, { value: null, until });
    for (const row of data?.data || []) {
      const value = { score: Number(row.epss), percentile: Number(row.percentile), date: row.date };
      batchMemo.set(row.cve, { value, until });
      out.set(row.cve, value);
    }
  });
  if (batchMemo.size > 60_000) batchMemo.clear(); // keep memory small
  return out;
}

/**
 * The full EPSS file for one day (about 430 000 CVEs) as CSV text. Not kept
 * in memory: the caller reads it once with eachEpssRow() and drops it.
 * Throws if the day is not published (yet).
 */
export async function epssDayText(date) {
  for (const host of ["https://epss.empiricalsecurity.com", "https://epss.cyentia.com"]) {
    let res;
    try {
      res = await fetchBuffer(`${host}/epss_scores-${date}.csv.gz`, { source: "epss", timeoutMs: 60_000, maxBytes: 40 * 1048576 });
    } catch {
      continue;
    }
    if (res.status === 404) continue;
    const text = zlib.gunzipSync(res.buf, { maxOutputLength: 200 * 1048576 }).toString("utf8");
    if (text.indexOf("\nCVE-") !== -1) return text;
  }
  throw new Error(`EPSS file for ${date} is not published yet`);
}

/** fn(cve, score, percentile) for every CVE line of a day's EPSS text - no big arrays are built. */
export function eachEpssRow(text, fn) {
  const n = text.length;
  let i = 0;
  while (i < n) {
    let end = text.indexOf("\n", i);
    if (end === -1) end = n;
    if (text.startsWith("CVE-", i)) {
      const a = text.indexOf(",", i);
      const b = a === -1 ? -1 : text.indexOf(",", a + 1);
      if (a !== -1 && b !== -1 && b < end) fn(text.slice(i, a), Number(text.slice(a + 1, b)), Number(text.slice(b + 1, end)));
    }
    i = end + 1;
  }
}

export async function getEpss(id) {
  const data = await fetchJson(
    `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}&scope=time-series`,
    { source: "epss", timeoutMs: 15_000 },
  );
  const row = data?.data?.[0];
  if (!row) return null;
  const byDate = new Map();
  for (const p of [{ date: row.date, epss: row.epss }, ...(row["time-series"] || [])]) {
    const score = Number(p.epss);
    if (p.date && Number.isFinite(score)) byDate.set(p.date, score);
  }
  const series = [...byDate.entries()]
    .map(([date, score]) => ({ date, score }))
    .sort((a, b) => a.date.localeCompare(b.date));
  return {
    score: Number(row.epss),
    percentile: Number(row.percentile),
    date: row.date,
    series,
  };
}
