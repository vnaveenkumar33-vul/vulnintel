// Read scanner results or any text and pull out CVEs, with hosts / ports /
// finding names / scanner CVSS where the format has them. In memory only.
// Formats: Nessus (.nessus XML), OpenVAS / Greenbone XML, CSV exports
// (Qualys, Nessus / Tenable, Rapid7, Defender ...), JSON, plain text.

import { decodeEntities, extractCves } from "../../lib/text.js";
import { parseCsv } from "../../lib/csv.js";

const MAX_CVES = 1500;

function collector() {
  const cves = new Map();
  const hosts = new Set();
  let rows = 0;
  return {
    add(id, { host, port, title, cvss, vector, severity } = {}) {
      const e = cves.get(id) || { id, hosts: new Set(), ports: new Set(), titles: new Set(), cvss: null, vector: null, severity: null, count: 0 };
      e.count++;
      if (host) {
        e.hosts.add(host);
        hosts.add(host);
      }
      if (port && port !== "0") e.ports.add(port);
      if (title && e.titles.size < 4) e.titles.add(title.slice(0, 160));
      const n = Number(cvss);
      if (Number.isFinite(n) && n > 0 && (e.cvss == null || n > e.cvss)) {
        e.cvss = n;
        if (vector) e.vector = vector;
      }
      if (severity && !e.severity) e.severity = severity;
      cves.set(id, e);
    },
    row() {
      rows++;
    },
    done(format) {
      const list = [...cves.values()]
        .map((e) => ({ id: e.id, hosts: [...e.hosts].slice(0, 500), hostCount: e.hosts.size, ports: [...e.ports].slice(0, 20), titles: [...e.titles], cvss: e.cvss, vector: e.vector, severity: e.severity, count: e.count }))
        .sort((a, b) => b.hostCount - a.hostCount || a.id.localeCompare(b.id));
      return {
        format,
        rows,
        hostCount: hosts.size,
        cveCount: list.length,
        truncated: list.length > MAX_CVES,
        cves: list.slice(0, MAX_CVES),
      };
    },
  };
}

const tag = (xml, name) => {
  const m = xml.match(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`));
  return m ? decodeEntities(m[1]).trim() : null;
};
const attr = (attrs, name) => {
  const m = attrs.match(new RegExp(`\\b${name}="([^"]*)"`));
  return m ? decodeEntities(m[1]) : null;
};

function parseNessus(text) {
  const c = collector();
  const NESSUS_SEV = { 0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical" };
  for (const hm of text.matchAll(/<ReportHost\s+name="([^"]*)"[^>]*>([\s\S]*?)<\/ReportHost>/g)) {
    const body = hm[2];
    const ip = (body.match(/<tag name="host-ip">([^<]+)<\/tag>/) || [])[1];
    const host = decodeEntities(ip || hm[1]);
    for (const im of body.matchAll(/<ReportItem\s+([^>]*)>([\s\S]*?)<\/ReportItem>/g)) {
      const item = im[2];
      const cves = [...item.matchAll(/<cve>\s*(CVE-\d{4}-\d{4,7})\s*<\/cve>/gi)].map((m) => m[1].toUpperCase());
      if (!cves.length) continue;
      c.row();
      const port = attr(im[1], "port");
      const proto = attr(im[1], "protocol");
      const info = {
        host,
        port: port && port !== "0" ? `${port}/${proto || "tcp"}` : null,
        title: attr(im[1], "pluginName"),
        cvss: tag(item, "cvss3_base_score") || tag(item, "cvss_base_score"),
        vector: tag(item, "cvss3_vector"),
        severity: NESSUS_SEV[attr(im[1], "severity")] || null,
      };
      for (const id of new Set(cves)) c.add(id, info);
    }
  }
  return c.done("Nessus (.nessus)");
}

function parseOpenVas(text) {
  const c = collector();
  for (const rm of text.matchAll(/<result\s[^>]*>([\s\S]*?)<\/result>/g)) {
    const r = rm[1];
    const cves = extractCves(r);
    if (!cves.length) continue;
    c.row();
    const host = (r.match(/<host>\s*([^<\s]+)/) || [])[1] || null;
    const nvt = (r.match(/<nvt[^>]*>([\s\S]*?)<\/nvt>/) || [])[1] || "";
    const info = { host, port: tag(r, "port"), title: tag(nvt, "name") || tag(r, "name"), cvss: tag(r, "severity") };
    for (const id of cves) c.add(id, info);
  }
  return c.done("OpenVAS / Greenbone (XML)");
}

function findCol(head, exact, loose) {
  let i = head.findIndex((h) => exact.test(h));
  if (i < 0 && loose) i = head.findIndex((h) => loose.test(h));
  return i;
}

function parseCsvFindings(text) {
  const rows = parseCsv(text);
  // Qualys and others put a few report lines before the real header row.
  let hi = rows.slice(0, 40).findIndex((r) => r.some((x) => /^\s*cves?(\s*id)?s?\s*$|^\s*cve\s*(list|ids?|references?)\s*$/i.test(x)));
  if (hi < 0) hi = rows.slice(0, 40).findIndex((r) => r.filter((x) => /ip|host|title|name|severity|plugin|qid|port|cvss/i.test(x)).length >= 2);
  if (hi < 0) hi = 0;
  const head = rows[hi].map((x) => String(x).trim().toLowerCase());
  const col = {
    host: findCol(head, /^(ip|ip address|host|host ?name|hostname|asset|asset name|dns|dns name|netbios|fqdn|target|computer name|device name)$/, /ip address|host|asset|device/),
    cve: findCol(head, /^(cve|cves|cve id|cve ids|cve list|cve-id)$/, /cve/),
    title: findCol(head, /^(title|name|plugin name|vulnerability|vulnerability name|vulnerability title|finding|check name)$/, /title|vulnerab|plugin name/),
    port: findCol(head, /^(port|port\/protocol)$/),
    severity: findCol(head, /^(severity|risk|risk factor|severity level)$/),
    cvss: findCol(head, /^(cvss3\.1 base|cvss3 base|cvss v3 base score|cvss3_base_score|cvss v3\.0 base score|cvss3)$/, /cvss.*3|cvss/),
  };
  const c = collector();
  for (const r of rows.slice(hi + 1)) {
    const cves = extractCves(col.cve >= 0 ? r[col.cve] : r.join(" "));
    if (!cves.length) continue;
    c.row();
    const cv = col.cvss >= 0 ? String(r[col.cvss] || "").match(/\d+(\.\d)?/)?.[0] : null;
    const info = {
      host: col.host >= 0 ? String(r[col.host] || "").trim() || null : null,
      port: col.port >= 0 ? String(r[col.port] || "").trim() || null : null,
      title: col.title >= 0 ? String(r[col.title] || "").trim() || null : null,
      cvss: cv,
      severity: col.severity >= 0 ? String(r[col.severity] || "").trim() || null : null,
    };
    for (const id of cves) c.add(id, info);
  }
  const out = c.done("CSV export");
  out.columns = Object.fromEntries(Object.entries(col).map(([k, i]) => [k, i >= 0 ? rows[hi][i] : null]));
  return out;
}

function parseText(text, format) {
  const c = collector();
  for (const id of extractCves(text)) {
    c.row();
    c.add(id);
  }
  return c.done(format);
}

/** @param {string} text  @param {string} filename */
export function parseFindings(text, filename = "") {
  const name = filename.toLowerCase();
  const head = text.slice(0, 4000);
  if (/<NessusClientData_v2/i.test(head) || name.endsWith(".nessus")) return parseNessus(text);
  if (/<report[\s>]/i.test(head) && /<result[\s>]/i.test(text.slice(0, 2_000_000))) return parseOpenVas(text);
  if (name.endsWith(".csv") || name.endsWith(".tsv")) return parseCsvFindings(text);
  if (/^\s*[[{]/.test(head)) return parseText(text, "JSON (CVEs found anywhere in the file)");
  if (/^[^\n]*[,;\t][^\n]*[,;\t][^\n]*\n/.test(head) && /cve/i.test(head)) return parseCsvFindings(text);
  return parseText(text, filename ? "Text file" : "Pasted text");
}
