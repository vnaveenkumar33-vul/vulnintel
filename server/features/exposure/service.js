// Internet exposure check: IPs / CIDR ranges / domains -> what Shodan has
// already seen (ports, software, CVEs by version) -> risky services,
// exploited CVEs, SSVC decisions. Public addresses only.

import dns from "node:dns/promises";
import net from "node:net";
import { internetDb } from "../../sources/internetdb.js";
import { applySsvc, enrichMany } from "../../intel/enrich.js";
import { DECISION_ORDER, sortRows, toRow } from "../../intel/rows.js";
import { mapLimit } from "../../lib/pool.js";
import { badRequest } from "../../lib/errors.js";
import { LIMITS } from "../../lib/config.js";

// 256 addresses (/24) and 30 domains locally; smaller on the public website (lib/config.js)
const MAX_IPS = LIMITS.exposureMaxIps;
const MAX_DOMAINS = LIMITS.exposureMaxDomains;
const MIN_BITS = 32 - Math.log2(MAX_IPS); // 24 locally, 28 on the public website

export const RISKY_PORTS = {
  21: ["FTP", "Unencrypted file transfer - passwords travel in clear text."],
  22: ["SSH", "Remote shell - fine if keys only and patched; a common brute-force target."],
  23: ["Telnet", "Unencrypted remote shell - should never face the internet."],
  135: ["MS RPC", "Windows RPC - should not face the internet."],
  139: ["NetBIOS", "Windows file sharing - should not face the internet."],
  445: ["SMB", "Windows file sharing - used by WannaCry and many ransomware groups."],
  1433: ["MS SQL", "Database open to the internet."],
  1521: ["Oracle DB", "Database open to the internet."],
  2375: ["Docker API", "Unauthenticated Docker API = full control of the host."],
  3306: ["MySQL", "Database open to the internet."],
  3389: ["RDP", "Remote Desktop - top ransomware entry point."],
  5432: ["PostgreSQL", "Database open to the internet."],
  5900: ["VNC", "Remote desktop, often weakly protected."],
  5985: ["WinRM", "Windows remote management - should not face the internet."],
  5986: ["WinRM (TLS)", "Windows remote management - should not face the internet."],
  6379: ["Redis", "Often has no password - data theft and remote code execution."],
  9200: ["Elasticsearch", "Often has no password - large data leaks."],
  11211: ["Memcached", "Data leaks and DDoS amplification."],
  27017: ["MongoDB", "Often has no password - large data leaks."],
  502: ["Modbus", "Industrial control system protocol - should never face the internet."],
  102: ["Siemens S7", "Industrial control system protocol - should never face the internet."],
  47808: ["BACnet", "Building automation protocol - should never face the internet."],
};

export const TAG_INFO = {
  compromised: ["critical", "Shodan thinks this device is compromised."],
  malware: ["critical", "Shodan saw malware activity on this IP."],
  c2: ["critical", "Looks like a malware command-and-control server."],
  doublepulsar: ["critical", "DoublePulsar backdoor detected (NSA tool leaked in 2017)."],
  "eol-os": ["high", "End-of-life operating system - no more security fixes."],
  "eol-product": ["high", "End-of-life software - no more security fixes."],
  ics: ["high", "Industrial control system exposed to the internet."],
  "self-signed": ["medium", "Self-signed TLS certificate."],
  database: ["medium", "Database service exposed."],
  vpn: ["info", "VPN gateway - keep it patched: a favourite target."],
  honeypot: ["info", "Probably a honeypot (a decoy)."],
  cloud: ["info", "Hosted in a public cloud."],
  cdn: ["info", "Behind a CDN - the real server may be elsewhere."],
  tor: ["info", "Tor node."],
  scanner: ["info", "This IP scans the internet."],
};

function ipv4ToInt(ip) {
  return ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);
}
const intToIpv4 = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");

/** Private, loopback, link-local, carrier-grade NAT, test and multicast ranges are refused. */
export function isPublicIpv4(ip) {
  if (net.isIPv4(ip) !== true) return false;
  const n = ipv4ToInt(ip);
  const inRange = (base, bits) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(ipv4ToInt(base) / 2 ** (32 - bits));
  return ![["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]].some(([b, bits]) => inRange(b, bits));
}

export async function resolveTargets(text) {
  // "https://host:443/path" -> "host"; "1.2.3.0/24" stays; IPv6 stays (to be reported as unsupported)
  const clean = (raw) => {
    const t = raw.trim().replace(/^https?:\/\//i, "");
    if (net.isIPv6(t)) return t;
    const m = t.match(/^([^/:]+)(\/\d{1,2}(?=$))?/);
    return m ? m[1] + (m[2] && /^\d/.test(m[1]) ? m[2] : "") : "";
  };
  const tokens = [...new Set(String(text || "").split(/[\s,;]+/).map(clean).filter(Boolean))];
  if (!tokens.length) throw badRequest("Type at least one IP address or domain.");
  const ips = new Map(); // ip -> source
  const skipped = [];
  let domains = 0;
  const add = (ip, from) => {
    if (ips.size >= MAX_IPS) return;
    if (!isPublicIpv4(ip)) skipped.push(`${ip}${from !== ip ? ` (${from})` : ""}: private or reserved address`);
    else if (!ips.has(ip)) ips.set(ip, from);
  };
  for (const t of tokens.slice(0, 400)) {
    const cidr = t.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (cidr && net.isIPv4(cidr[1])) {
      const bits = Number(cidr[2]);
      if (bits < MIN_BITS || bits > 32) {
        skipped.push(`${t}: ranges must be /${MIN_BITS} or smaller (${MAX_IPS} addresses)`);
        continue;
      }
      const start = Math.floor(ipv4ToInt(cidr[1]) / 2 ** (32 - bits)) * 2 ** (32 - bits);
      for (let i = 0; i < 2 ** (32 - bits); i++) add(intToIpv4(start + i), t);
    } else if (net.isIPv4(t)) {
      add(t, t);
    } else if (net.isIPv6(t)) {
      skipped.push(`${t}: IPv6 is not supported by InternetDB`);
    } else if (/^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(t)) {
      if (++domains > MAX_DOMAINS) {
        skipped.push(`${t}: at most ${MAX_DOMAINS} domains per check`);
        continue;
      }
      try {
        const found = await dns.resolve4(t);
        found.slice(0, 4).forEach((ip) => add(ip, t.toLowerCase()));
        if (!found.length) skipped.push(`${t}: no IPv4 address`);
      } catch {
        skipped.push(`${t}: domain not found`);
      }
    } else {
      skipped.push(`${t.slice(0, 60)}: not an IP address, /24 range or domain`);
    }
  }
  if (ips.size >= MAX_IPS) skipped.push(`Only the first ${MAX_IPS} addresses are checked.`);
  return { ips: [...ips.entries()].map(([ip, from]) => ({ ip, from })), skipped: skipped.slice(0, 50) };
}

export async function checkExposure(text, ctxIn) {
  const ctx = { ...ctxIn, internet: "yes" };
  const { ips, skipped } = await resolveTargets(text);
  if (!ips.length) throw badRequest(skipped[0] ? `Nothing to check - ${skipped[0]}` : "Nothing to check.");
  const notes = [];
  let failed = 0;
  const hosts = [];
  await mapLimit(ips, 4, async ({ ip, from }) => {
    try {
      const d = await internetDb(ip);
      hosts.push(d ? { ...d, from, seen: true } : { ip, from, seen: false, hostnames: [], ports: [], tags: [], cpes: [], vulns: [] });
    } catch {
      failed++;
      hosts.push({ ip, from, seen: false, failed: true, hostnames: [], ports: [], tags: [], cpes: [], vulns: [] });
    }
  });
  if (failed) notes.push(`${failed} address${failed === 1 ? "" : "es"} could not be checked (Shodan InternetDB did not answer) - try again.`);

  // CVEs: first quick facts for all, then full CVE.org records for the most important 300
  const allCves = [...new Set(hosts.flatMap((h) => h.vulns))];
  if (allCves.length > 2000) notes.push(`${allCves.length} CVEs were listed; the first 2,000 were checked.`);
  const list = allCves.slice(0, 2000);
  const quick = list.length ? await enrichMany(list, { records: false }) : { facts: new Map(), notes: [] };
  notes.push(...quick.notes);
  const important = [...quick.facts.values()].sort((a, b) => b.score - a.score).slice(0, 300).map((f) => f.id);
  const full = important.length ? await enrichMany(important, { records: true }) : { facts: new Map() };
  const facts = list.map((id) => ({ ...(full.facts.get(id) || quick.facts.get(id)) }));
  applySsvc(facts, ctx);
  const hostsOf = new Map();
  for (const h of hosts) for (const v of h.vulns) (hostsOf.get(v) || hostsOf.set(v, []).get(v)).push(h.ip);
  const rows = facts.map((f) => Object.assign(toRow(f), { hosts: (hostsOf.get(f.id) || []).slice(0, 50), hostCount: (hostsOf.get(f.id) || []).length }));
  sortRows(rows);
  const byId = new Map(rows.map((r) => [r.id, r]));

  const hostRows = hosts.map((h) => {
    const mine = h.vulns.map((v) => byId.get(v)).filter(Boolean);
    const worst = mine.reduce((w, r) => (DECISION_ORDER[r.decision] < DECISION_ORDER[w] ? r.decision : w), "track");
    const risky = h.ports.filter((p) => RISKY_PORTS[p]).map((p) => ({ port: p, name: RISKY_PORTS[p][0], why: RISKY_PORTS[p][1] }));
    const flags = h.tags.filter((t) => TAG_INFO[t]).map((t) => ({ tag: t, tone: TAG_INFO[t][0], why: TAG_INFO[t][1] }));
    return {
      ...h,
      vulns: undefined,
      cveCount: h.vulns.length,
      kev: mine.filter((r) => r.kev).length,
      worst: mine.length ? worst : null,
      risky,
      flags,
      software: h.cpes.map((c) => c.replace(/^cpe:\/[aoh]:/, "").replace(/:/g, " ").trim()).slice(0, 12),
    };
  }).sort((a, b) => (b.flags.some((f) => f.tone === "critical") - a.flags.some((f) => f.tone === "critical")) || b.kev - a.kev || (DECISION_ORDER[a.worst] ?? 9) - (DECISION_ORDER[b.worst] ?? 9) || b.risky.length - a.risky.length || b.cveCount - a.cveCount || a.ip.localeCompare(b.ip, "en", { numeric: true }));

  return {
    checked: hosts.length,
    seen: hosts.filter((h) => h.seen).length,
    openPorts: hosts.reduce((s, h) => s + h.ports.length, 0),
    risky: hostRows.reduce((s, h) => s + h.risky.length, 0),
    compromised: hostRows.filter((h) => h.flags.some((f) => f.tone === "critical")).length,
    hosts: hostRows,
    rows,
    skipped,
    notes,
  };
}
