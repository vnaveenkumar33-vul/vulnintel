// Gather today's security news from every feed + newly exploited CVEs from
// CISA KEV, tag each item, remove duplicates, newest first.

import { createHash } from "node:crypto";
import { fetchFeed, loadFeedConfig } from "../../sources/feeds.js";
import { kevLink, loadKev } from "../../sources/kev.js";
import { createCache } from "../../lib/cache.js";
import { clamp, extractCves } from "../../lib/text.js";
import { TAGS, classify, orderTags } from "./classify.js";

const DAY = 86_400_000;
export const WINDOWS = [1, 3, 7];

const feedCache = createCache({ ttlMs: 15 * 60 * 1000, max: 100 });

const idOf = (s) => createHash("sha1").update(String(s)).digest("hex").slice(0, 12);
const dedupeKey = (it) => String(it.title).toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().slice(0, 90);

export async function getNews({ days = 1, fresh = false } = {}) {
  const sources = loadFeedConfig().filter((s) => s.enabled);
  if (fresh) feedCache.clear();

  const now = Date.now();
  const since = now - days * DAY;
  const sinceDate = new Date(since).toISOString().slice(0, 10);

  const kevPromise = loadKev().catch(() => null);
  const results = await Promise.all(
    sources.map(async (s) => {
      try {
        const items = await feedCache.get(`${s.id}|${s.url}`, () => fetchFeed(s));
        return { s, items, ok: true, error: null };
      } catch (err) {
        return { s, items: [], ok: false, error: err.message || "failed" };
      }
    }),
  );
  const kev = await kevPromise;

  const items = [];
  const seen = new Set();
  const sourceStatus = [];

  for (const { s, items: raw, ok, error } of results) {
    let exclude = null;
    if (s.excludeTitle) {
      try {
        exclude = new RegExp(s.excludeTitle, "i");
      } catch {
        exclude = null;
      }
    }
    const recent = raw
      .filter((it) => it.title && it.date && it.date >= since && it.date <= now + DAY && !(exclude && exclude.test(it.title)))
      .sort((a, b) => b.date - a.date)
      .slice(0, s.maxItems);

    let count = 0;
    for (const it of recent) {
      const key = dedupeKey(it);
      if (seen.has(key)) continue;
      seen.add(key);
      const cves = extractCves(`${it.title} ${it.summary}`).slice(0, 12);
      const kevCves = kev ? cves.filter((c) => kev.byId.has(c)) : [];
      const tags = classify(it, s);
      if (kevCves.length) tags.push("exploited");
      items.push({
        id: idOf(it.link || it.title),
        title: clamp(it.title, 240),
        link: it.link,
        date: new Date(it.date).toISOString(),
        summary: clamp(String(it.summary || "").replace(/\s+/g, " "), 420),
        source: { id: s.id, name: s.name, type: s.type },
        tags: orderTags(tags.filter((t) => t !== "general" || tags.length === 1)),
        cves,
        kevCves,
      });
      count++;
    }
    sourceStatus.push({ id: s.id, name: s.name, type: s.type, ok, count, error: ok ? null : error });
  }

  const kevItems = kev
    ? kev.list
        .filter((v) => v.dateAdded >= sinceDate)
        .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || b.cveID.localeCompare(a.cveID))
        .map((v) => {
          const ransomware = v.knownRansomwareCampaignUse === "Known";
          return {
            id: `kev-${v.cveID}`,
            title: `${v.cveID} - ${v.vulnerabilityName}`,
            link: kevLink(v.cveID),
            date: `${v.dateAdded}T00:00:00.000Z`,
            summary: clamp(v.shortDescription, 420),
            source: { id: "cisa-kev", name: "CISA KEV", type: "government" },
            tags: ransomware ? ["exploited", "ransomware"] : ["exploited"],
            cves: [v.cveID],
            kevCves: [v.cveID],
            kev: { vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName, dueDate: v.dueDate, requiredAction: v.requiredAction, ransomware },
          };
        })
    : [];
  sourceStatus.unshift({ id: "cisa-kev", name: "CISA KEV", type: "government", ok: Boolean(kev), count: kevItems.length, error: kev ? null : "unreachable" });

  items.sort((a, b) => b.date.localeCompare(a.date));
  const all = [...kevItems, ...items];
  const counts = { all: all.length, kev: kevItems.length };
  for (const t of Object.keys(TAGS)) counts[t] = all.filter((i) => i.tags.includes(t)).length;

  return {
    generatedAt: new Date().toISOString(),
    days,
    since: new Date(since).toISOString(),
    kevMeta: kev ? { count: kev.count, catalogVersion: kev.catalogVersion, latestDateAdded: kev.latestDateAdded } : null,
    counts,
    tags: TAGS,
    sources: sourceStatus,
    kevItems,
    items,
  };
}

/** Same filter as the screen (category, words, source) - used by the PDF. */
export function filterNews(news, { tag = "all", q = "", source = "all" } = {}) {
  const words = String(q).toLowerCase().trim();
  const keep = (it) =>
    (tag === "all" || it.tags.includes(tag)) &&
    (source === "all" || it.source.id === source) &&
    (!words || `${it.title} ${it.summary} ${it.source.name} ${it.cves.join(" ")}`.toLowerCase().includes(words));
  return { kevItems: news.kevItems.filter(keep), items: news.items.filter(keep) };
}
