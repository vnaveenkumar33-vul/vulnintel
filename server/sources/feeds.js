// News / advisory feeds (RSS 2.0 and Atom). The list lives in
// config/news-sources.json - add or switch off a feed there, no code change.
// The file is re-read on every news load; a broken file keeps the last good list.

import { readFileSync } from "node:fs";
import { XMLParser } from "fast-xml-parser";
import { fetchText } from "../lib/http.js";
import { registerSource } from "../lib/health.js";
import { htmlToText, safeUrl } from "../lib/text.js";

const CONFIG_URL = new URL("../../config/news-sources.json", import.meta.url);
const TYPES = new Set(["news", "vendor", "government", "research"]);

let lastGood = [];

function validate(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((s) => s && /^[a-z0-9-]{2,40}$/.test(s.id) && typeof s.name === "string" && /^https:\/\//i.test(s.url))
    .map((s) => ({
      id: s.id,
      name: s.name.slice(0, 60),
      url: s.url,
      type: TYPES.has(s.type) ? s.type : "news",
      enabled: s.enabled !== false,
      maxItems: Math.min(Math.max(Number(s.maxItems) || 30, 1), 100),
      excludeTitle: typeof s.excludeTitle === "string" ? s.excludeTitle.slice(0, 120) : null,
    }));
}

export function loadFeedConfig() {
  try {
    const raw = JSON.parse(readFileSync(CONFIG_URL, "utf8"));
    const list = validate(raw.sources);
    for (const s of list) registerSource(`feed:${s.id}`, s.name, s.url);
    lastGood = list;
  } catch (err) {
    console.error(`[feeds] config/news-sources.json could not be read (${err.message}); using the last good list.`);
  }
  return lastGood;
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  textNodeName: "#text",
  processEntities: true,
  htmlEntities: true,
  parseTagValue: false,
  trimValues: true,
});

const toArray = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

function textOf(v) {
  if (v == null) return "";
  if (typeof v === "string" || typeof v === "number") return String(v);
  if (Array.isArray(v)) return textOf(v[0]);
  if (typeof v === "object") return String(v["#text"] ?? "");
  return "";
}

function linkOf(link, guid) {
  for (const l of toArray(link)) {
    if (typeof l === "string" && safeUrl(l)) return safeUrl(l);
    if (l && typeof l === "object") {
      const rel = l["@_rel"];
      const href = l["@_href"] || l["#text"];
      if ((!rel || rel === "alternate") && safeUrl(href)) return safeUrl(href);
    }
  }
  return safeUrl(textOf(guid));
}

/** RSS / Atom XML -> [{ title, link, date (ms), summary }] */
export function parseFeed(xml) {
  const clean = String(xml).replace(/<!DOCTYPE[\s\S]*?>/i, ""); // no DTD tricks
  const doc = parser.parse(clean);
  const raw = toArray(doc?.rss?.channel?.item ?? doc?.["rdf:RDF"]?.item ?? doc?.feed?.entry);
  return raw.map((it) => {
    const dateText = textOf(it.pubDate ?? it.published ?? it.updated ?? it["dc:date"]);
    const date = Date.parse(dateText);
    return {
      title: htmlToText(textOf(it.title)),
      link: linkOf(it.link, it.guid ?? it.id),
      date: Number.isFinite(date) ? date : null,
      summary: htmlToText(textOf(it.description ?? it.summary ?? it.content ?? it["content:encoded"])),
    };
  });
}

export async function fetchFeed(src) {
  const { status, text } = await fetchText(src.url, {
    source: `feed:${src.id}`,
    timeoutMs: 20_000,
    maxBytes: 12 * 1048576,
    accept: "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.9, */*;q=0.5",
  });
  if (status === 404) throw new Error("feed address not found (404)");
  return parseFeed(text);
}
