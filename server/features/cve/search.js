// Name search for the CVE Lookup box: a famous nickname (Log4Shell), an
// exact or partial official name (CISA KEV), a hacker group (MITRE ATT&CK)
// or any keywords (NVD). Returns the matching CVEs, exploited ones first.

import { loadKev } from "../../sources/kev.js";
import { newestFor } from "../../sources/nvd.js";
import { actorIndex } from "../../sources/mitre.js";
import { NICKNAMES } from "../../intel/nicknames.js";
import { badRequest } from "../../lib/errors.js";
import { clamp } from "../../lib/text.js";
import { collectMetrics } from "./cvss.js";

const STOP = new Set(["vulnerability", "vulnerabilities", "vuln", "the", "and", "for", "of", "in", "a", "an", "on", "to", "cve", "bug", "flaw"]);
const norm = (s) => String(s ?? "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
const squash = (s) => norm(s).replace(/ /g, "");
const wordsOf = (s) => norm(s).split(" ").filter((w) => w && !STOP.has(w));

// every query word must start one of the words in the text ("forti vpn" finds "Fortinet ... SSL-VPN")
function allWords(qWords, text) {
  const hay = norm(text).split(" ");
  return qWords.length > 0 && qWords.every((w) => hay.some((x) => x.startsWith(w)));
}

const en = (list) => String(((list || []).find((d) => String(d.lang || "").startsWith("en")) || (list || [])[0])?.value || "").replace(/\s+/g, " ").trim();

const NVD_COUNT = 20;
const MAX_RESULTS = 60;

export async function searchCves(input) {
  const q = String(input ?? "").replace(/\s+/g, " ").trim().slice(0, 120);
  if (squash(q).length < 2) throw badRequest("Type at least 2 letters or numbers - a CVE number, a name like Log4Shell, a product or a hacker group.");
  const sq = squash(q);
  const qWords = wordsOf(q);

  const found = new Map();
  const add = (id, info) => {
    const cur = found.get(id);
    if (!cur) {
      found.set(id, { id, why: [info.why], exact: Boolean(info.exact), rank: info.rank, name: info.name || null, summary: info.summary || null, score: info.score ?? null, level: info.level || null, published: info.published || null });
      return;
    }
    if (!cur.why.includes(info.why)) cur.why.push(info.why);
    cur.exact ||= Boolean(info.exact);
    cur.rank = Math.min(cur.rank, info.rank);
    for (const k of ["name", "summary", "published", "level"]) cur[k] ||= info[k] || null;
    cur.score ??= info.score ?? null;
  };

  // 1. famous nicknames: exact name or alias; close ones are offered as suggestions
  const names = (n) => [n.name, ...n.aliases];
  const nickname = NICKNAMES.find((n) => names(n).some((a) => squash(a) === sq)) || null;
  const nickSuggest = nickname ? [] : NICKNAMES.filter((n) => sq.length >= 3 && names(n).some((a) => squash(a).includes(sq) || (sq.length >= 6 && sq.includes(squash(a))))).slice(0, 5).map((n) => ({ name: n.name, cves: n.cves }));
  if (nickname) nickname.cves.forEach((id, i) => add(id, { why: `Known as ${nickname.name}`, exact: true, rank: i, summary: i === 0 ? nickname.about : null }));

  const errors = {};

  // 2. CISA KEV official names: exact name first, then all words in name / vendor / product
  const kev = await loadKev().catch(() => null);
  if (!kev) errors.kev = "CISA KEV list unreachable - exploited names not searched.";
  let kevExact = 0;
  if (kev) {
    const partial = [];
    for (const v of kev.list) {
      const id = String(v.cveID).toUpperCase();
      const info = { name: v.vulnerabilityName, summary: clamp(v.shortDescription, 240), published: v.dateAdded };
      if (squash(v.vulnerabilityName) === sq) {
        kevExact++;
        add(id, { ...info, why: "Exact CISA KEV name", exact: true, rank: 10 });
      } else if (allWords(qWords, `${v.vulnerabilityName} ${v.vendorProject} ${v.product}`)) {
        partial.push([id, info, v.dateAdded]);
      }
    }
    partial.sort((a, b) => b[2].localeCompare(a[2]));
    for (const [id, info] of partial.slice(0, 40)) add(id, { ...info, why: "CISA KEV name matches", rank: 30 });
  }

  // 3. hacker groups, campaigns and malware (MITRE ATT&CK): exact name or alias, or the ATT&CK id (G0016)
  let groups = [];
  try {
    const idx = await actorIndex();
    groups = idx.filter((a) => [a.name, ...a.allAliases, a.attackId].some((x) => x && squash(x) === sq));
    if (!groups.length && sq.length >= 5) groups = idx.filter((a) => [a.name, ...a.allAliases].some((x) => squash(x).startsWith(sq))).slice(0, 3);
    for (const g of groups) for (const id of g.cves) add(id, { why: `Used by ${g.name}`, rank: 20 });
  } catch {
    errors.mitre = "MITRE ATT&CK unreachable - hacker groups not searched.";
  }

  // 4. NVD keyword search (all words, newest first) - skipped when the name already matched exactly
  let nvdTotal = null;
  if (!nickname && !kevExact && !groups.length) {
    try {
      const r = await newestFor({ keyword: q, exact: false }, NVD_COUNT);
      nvdTotal = r.total;
      for (const c of r.items) {
        if (!c?.id) continue;
        const m = collectMetrics(c, null, null)[0];
        add(c.id, { why: "NVD description matches", rank: 40, summary: clamp(en(c.descriptions), 240), score: m?.score ?? null, level: m?.level ?? null, published: c.published });
      }
    } catch {
      errors.nvd = "NVD is busy or unreachable - keyword results are missing. Try again in a minute.";
    }
  }

  const list = [...found.values()];
  for (const r of list) {
    const k = kev?.byId.get(r.id);
    r.inKev = Boolean(k);
    r.ransomware = k?.knownRansomwareCampaignUse === "Known";
    if (k) {
      r.name ||= k.vulnerabilityName;
      r.summary ||= clamp(k.shortDescription, 240);
      r.vendor = k.vendorProject;
      r.product = k.product;
    }
  }
  // exact matches first (in their own order), then exploited, then the closest kind of match, newest first
  list.sort((a, b) => (b.exact - a.exact) || (a.exact && b.exact ? a.rank - b.rank : 0) || (b.inKev - a.inKev) || (a.rank - b.rank) || String(b.published || b.id).localeCompare(String(a.published || a.id)));

  return {
    query: q,
    exact: list.some((r) => r.exact),
    nickname: nickname ? { name: nickname.name, about: nickname.about, cves: nickname.cves } : null,
    suggestions: nickSuggest,
    groups: groups.map((g) => ({ name: g.name, kind: g.kind, attackId: g.attackId, url: g.url, aliases: g.allAliases.slice(0, 8), about: g.about, count: g.cves.length })),
    total: list.length,
    results: list.slice(0, MAX_RESULTS),
    nvdTotal,
    nvdShown: nvdTotal == null ? 0 : Math.min(nvdTotal, NVD_COUNT),
    errors,
  };
}
