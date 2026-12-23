// Build one CVE report from all free sources at once. Each source may be
// missing or down; the report says which, and uses whatever arrived.

import * as nvd from "../../sources/nvd.js";
import { getRecord } from "../../sources/cveorg.js";
import { kevEntry, kevLink } from "../../sources/kev.js";
import { getEpss } from "../../sources/epss.js";
import { ghsaByCve } from "../../sources/ghsa.js";
import { osvById } from "../../sources/osv.js";
import { metasploitFor } from "../../sources/metasploit.js";
import { exploitdbFor } from "../../sources/exploitdb.js";
import { nucleiFor } from "../../sources/nuclei.js";
import { buildAttack } from "./attack.js";
import { actorsFor } from "../../sources/mitre.js";
import { etRulesFor } from "../../sources/etopen.js";
import { sigmaFor } from "../../sources/sigma.js";
import { AppError } from "../../lib/errors.js";
import { cweInfo } from "../../lib/cwe.js";
import { hostOf, safeUrl } from "../../lib/text.js";
import { collectMetrics, decodeVector, levelOf } from "./cvss.js";

const NVD_BACKLOG = new Set(["Received", "Awaiting Analysis", "Undergoing Analysis"]);
const isNA = (s) => !s || /^(n\/a|unknown|-|\*)$/i.test(String(s).trim());

const norm = (s) => String(s ?? "").toLowerCase().replace(/[^a-z0-9]/g, "");
function sameName(a, b) {
  const x = norm(a);
  const y = norm(b);
  if (!x || !y) return false;
  return x === y || (Math.min(x.length, y.length) >= 4 && (x.includes(y) || y.includes(x)));
}

function en(list) {
  if (!Array.isArray(list) || !list.length) return "";
  const d = list.find((x) => String(x.lang || "").toLowerCase().startsWith("en")) || list[0];
  return String(d?.value || "").trim();
}

const enAll = (list) =>
  (Array.isArray(list) ? list : [])
    .filter((x) => !x.lang || String(x.lang).toLowerCase().startsWith("en"))
    .map((x) => String(x.value || "").trim())
    .filter(Boolean);

function prettyTag(tag) {
  const t = String(tag || "");
  if (!t || t.startsWith("x_")) return null;
  if (/[A-Z ]/.test(t)) return t; // NVD tags are already readable
  return t.split("-").map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

/* ----------------------------------------------------------- references */

function mergeReferences(nvdCve, cna, adp) {
  const refs = new Map();
  const add = (url, tags = [], name = "") => {
    const u = safeUrl(url);
    if (!u) return;
    const ref = refs.get(u) || { url: u, host: hostOf(u), name: "", tags: new Set() };
    for (const t of tags) {
      const p = prettyTag(t);
      if (p) ref.tags.add(p);
    }
    if (name && !ref.name && name !== u) ref.name = String(name).slice(0, 160);
    refs.set(u, ref);
  };
  for (const r of nvdCve?.references || []) add(r.url, r.tags);
  for (const r of cna?.references || []) add(r.url, r.tags, r.name);
  for (const a of adp || []) for (const r of a.references || []) add(r.url, r.tags, r.name);
  return [...refs.values()].map((r) => ({ ...r, tags: [...r.tags] }));
}

/* ------------------------------------------------------------- affected */

function versionLine(v) {
  const fixedAt = (v.changes || []).filter((c) => c.status === "unaffected" && c.at).map((c) => c.at);
  const from = !isNA(v.version) && v.version !== "0" ? v.version : null;
  // some vendors put a wildcard ("log4j-core*") instead of a real upper bound
  const upper = v.lessThan && !/\*/.test(v.lessThan) ? v.lessThan : null;
  let text;
  if (v.lessThan && !upper) text = from ? `${from} and later, until a fixed version` : "all versions until a fixed version";
  else if (upper) text = from ? `${from} to before ${upper}` : `before ${upper}`;
  else if (v.lessThanOrEqual) text = from ? `${from} up to ${v.lessThanOrEqual} (included)` : `${v.lessThanOrEqual} and earlier`;
  else text = from || "all versions";
  let fixed = fixedAt;
  if (!fixed.length && v.status === "affected" && upper && !isNA(upper)) fixed = [upper];
  return { text, status: v.status || "unknown", fixed };
}

function parseCpe(criteria) {
  const p = String(criteria || "").split(":");
  if (p.length < 6 || p[0] !== "cpe") return null;
  return { part: p[2], vendor: p[3], product: p[4], version: p[5], update: p[6] };
}

function cpeProducts(nvdCve) {
  const byKey = new Map();
  const walk = (nodes) => {
    for (const node of nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable) continue;
        const c = parseCpe(m.criteria);
        if (!c) continue;
        const key = `${c.part}:${c.vendor}:${c.product}`;
        const e = byKey.get(key) || { ...c, count: 0, versions: [], ranges: [], fixed: new Set() };
        e.count++;
        const range = [];
        if (m.versionStartIncluding) range.push(`from ${m.versionStartIncluding}`);
        if (m.versionStartExcluding) range.push(`after ${m.versionStartExcluding}`);
        if (m.versionEndExcluding) {
          range.push(`before ${m.versionEndExcluding}`);
          e.fixed.add(m.versionEndExcluding);
        }
        if (m.versionEndIncluding) range.push(`up to ${m.versionEndIncluding} (included)`);
        if (range.length) e.ranges.push(range.join(" "));
        else if (!isNA(c.version)) e.versions.push(c.update && !isNA(c.update) ? `${c.version} ${c.update}` : c.version);
        byKey.set(key, e);
      }
      walk(node.children);
    }
  };
  for (const cfg of nvdCve?.configurations || []) walk(cfg.nodes);
  const pretty = (s) => String(s).replace(/_/g, " ");
  const PART = { a: "Application", o: "Operating system / firmware", h: "Hardware" };
  return [...byKey.values()]
    .sort((a, b) => b.count - a.count)
    .map((e) => ({
      part: e.part,
      kind: PART[e.part] || "Product",
      vendor: e.vendor,
      product: e.product,
      label: `${pretty(e.vendor)} ${pretty(e.product)}`,
      ranges: [...new Set(e.ranges)].slice(0, 12),
      versions: [...new Set(e.versions)].slice(0, 16),
      moreVersions: Math.max(0, new Set(e.versions).size - 16),
      fixed: [...e.fixed],
      count: e.count,
    }));
}

/* ---------------------------------------------------------- exploitation */

export function ssvcOf(adp) {
  for (const a of adp || []) {
    for (const m of a.metrics || []) {
      if (m?.other?.type !== "ssvc") continue;
      const c = m.other.content || {};
      const opts = Object.assign({}, ...(c.options || []));
      return {
        exploitation: String(opts.Exploitation || "").toLowerCase() || null,
        automatable: String(opts.Automatable || "").toLowerCase() || null,
        technicalImpact: String(opts["Technical Impact"] || "").toLowerCase() || null,
        source: a.providerMetadata?.shortName || "CISA",
        date: c.timestamp || null,
      };
    }
  }
  return null;
}

function kevFromAdp(adp) {
  for (const a of adp || []) {
    for (const m of a.metrics || []) if (m?.other?.type === "kev") return m.other.content || null;
  }
  return null;
}

/* ------------------------------------------------------------ the plan */

function buildPlan({ severity, kev, verdict, fixedVersions, packages, solutions, workarounds, vectorParts, advisories }) {
  const plan = [];
  const level = severity.level;
  const sla = { critical: "within 15 days", high: "within 30 days", medium: "within 90 days", low: "in the next normal patch cycle" };

  if (kev) {
    plan.push({
      tone: "critical",
      title: "Treat it as an emergency",
      detail: `CISA lists this CVE as actively exploited (added ${kev.dateAdded}${kev.dueDate ? `; US federal agencies had to fix it by ${kev.dueDate}` : ""}). Fix exposed systems first, today if possible.${kev.ransomware ? " Ransomware groups are known to use it." : ""}`,
    });
  } else if (verdict === "active" || verdict === "poc") {
    plan.push({
      tone: verdict === "active" ? "critical" : "high",
      title: verdict === "active" ? "Fix urgently" : "Fix soon - public exploit code exists",
      detail: verdict === "active"
        ? "CISA reports active exploitation. Patch internet-facing systems first."
        : "Attack code is public, so attacks get easier. Patch within days, not weeks.",
    });
  } else if (level !== "none") {
    plan.push({
      tone: level,
      title: `Plan the fix ${sla[level] || ""}`.trim(),
      detail: `Common patch target for a ${level.toUpperCase()} issue with no known exploitation. Adjust for how important and how exposed the system is.`,
    });
  }

  const network = vectorParts.find((p) => p.key === "AV")?.value?.startsWith("Network");
  const noPriv = ["None"].includes(vectorParts.find((p) => p.key === "PR" || p.key === "Au")?.value);
  if (network && noPriv) {
    plan.push({
      tone: "high",
      title: "Reduce exposure until it is fixed",
      detail: "It can be attacked over the network without a login. Limit access to the affected service (firewall, VPN only, allow-list) until the patch is in.",
    });
  }

  const fixedList = [...new Set(fixedVersions.flatMap((f) => f.fixed))];
  if (fixedList.length) {
    plan.push({ tone: "info", title: "Upgrade to a fixed version", detail: `Fixed in: ${fixedList.slice(0, 10).join(", ")}${fixedList.length > 10 ? " and more" : ""} (or any later version).` });
  } else if (packages.some((p) => p.patched || p.fixed?.length)) {
    const names = packages.filter((p) => p.patched || p.fixed?.length).slice(0, 6).map((p) => `${p.name} → ${p.patched || p.fixed.join(" / ")}`);
    plan.push({ tone: "info", title: "Upgrade the affected package", detail: names.join("; ") });
  } else if (solutions.length) {
    plan.push({ tone: "info", title: "Apply the vendor's fix", detail: "Follow the vendor solution shown below and in the vendor advisory." });
  } else {
    plan.push({ tone: "medium", title: "No fixed version listed yet", detail: `Watch the vendor advisory${advisories.length ? "" : " (none linked yet)"} and check again - fixes are often added later.` });
  }

  if (workarounds.length) {
    plan.push({ tone: "info", title: "If you can't patch now, use the workaround", detail: "The vendor gives a workaround / mitigation (shown below). It lowers risk but is not a full fix." });
  }

  if (kev || verdict === "active") {
    plan.push({
      tone: "high",
      title: "Check for signs of compromise",
      detail: "Patching does not remove an attacker who is already inside. Check the vendor advisory and CISA alert for indicators of compromise (IoCs) and review logs from before the patch.",
    });
  }

  plan.push({ tone: "ok", title: "Verify the fix", detail: "Confirm the new version on every affected system and re-scan. Record the date for your report." });
  return plan;
}

/* ---------------------------------------------------------------- main */

export async function buildReport(id) {
  const [nvdR, orgR, kevR, epssR, ghsaR, osvR, msfR, edbR, nucR, actR, etR, sigR] = await Promise.allSettled([
    nvd.getCve(id),
    getRecord(id),
    kevEntry(id),
    getEpss(id),
    ghsaByCve(id),
    osvById(id),
    metasploitFor(id),
    exploitdbFor(id),
    nucleiFor(id),
    actorsFor(id),
    etRulesFor(id),
    sigmaFor(id),
  ]);
  const val = (r) => (r.status === "fulfilled" ? r.value : null);
  const nvdCve = val(nvdR);
  const org = val(orgR);
  const kevRaw = val(kevR);
  const epss = val(epssR);
  const ghsa = val(ghsaR) || [];
  const osv = val(osvR);
  const msf = val(msfR) || [];
  const edb = val(edbR) || [];
  const nuclei = val(nucR);

  if (!nvdCve && !org) {
    if (nvdR.status === "rejected" && orgR.status === "rejected") {
      throw new AppError(503, "SOURCES_DOWN", "Couldn't reach NVD or CVE.org right now. Check the internet connection and try again in a minute.");
    }
    throw new AppError(404, "CVE_NOT_FOUND", `${id} was not found in NVD or CVE.org. Check the number - a brand-new CVE can take a few days to appear.`);
  }

  const cna = org?.containers?.cna || {};
  const adp = org?.containers?.adp || [];
  const meta = org?.cveMetadata || {};
  const rejected = meta.state === "REJECTED" || nvdCve?.vulnStatus === "Rejected";

  /* severity */
  const metrics = collectMetrics(nvdCve, cna, adp);
  const best = metrics[0] || null;
  const vectorParts = best ? decodeVector(best.vector, best.version) : [];
  const severity = best
    ? { score: best.score, level: best.level || levelOf(best.score), version: best.version, vector: best.vector, source: best.source }
    : { score: null, level: "none", version: null, vector: "", source: null };

  /* weakness */
  const cweIds = new Set();
  for (const w of nvdCve?.weaknesses || []) for (const d of w.description || []) cweIds.add(d.value);
  for (const p of cna.problemTypes || []) for (const d of p.descriptions || []) if (d.cweId) cweIds.add(d.cweId);
  for (const c of kevRaw?.cwes || []) cweIds.add(c);
  const cwes = [...cweIds].map(cweInfo).filter(Boolean);

  /* references + advisories */
  const references = mergeReferences(nvdCve, cna, adp);
  const advisories = [];
  const seenAdv = new Set();
  const addAdv = (url, kind, label) => {
    const u = safeUrl(url);
    if (!u || seenAdv.has(u)) return;
    seenAdv.add(u);
    advisories.push({ url: u, kind, label: label || hostOf(u), host: hostOf(u) });
  };
  for (const r of references) {
    if (r.tags.includes("Vendor Advisory")) addAdv(r.url, "vendor", r.name || r.host);
  }
  if (kevRaw) {
    addAdv(kevLink(id), "government", "CISA KEV catalog entry");
    for (const u of String(kevRaw.notes || "").split(/\s*;\s*|\s+/)) {
      const s = safeUrl(u);
      if (!s) continue;
      const h = hostOf(s);
      addAdv(s, /cisa\.gov|nist\.gov|cert/.test(h) ? "government" : "vendor", h === "nvd.nist.gov" ? "NVD detail page" : h);
    }
  }
  for (const r of references) {
    if (r.tags.includes("US Government Resource") || /(^|\.)cisa\.gov$|(^|\.)cert\.|ncsc\./.test(r.host)) addAdv(r.url, "government", r.name || r.host);
  }
  for (const g of ghsa) if (g.url) addAdv(g.url, "github", `GitHub advisory ${g.id}`);
  addAdv(`https://nvd.nist.gov/vuln/detail/${id}`, "database", "NVD detail page");
  addAdv(`https://www.cve.org/CVERecord?id=${id}`, "database", "CVE.org record");
  const kindOrder = { vendor: 0, government: 1, github: 2, database: 3 };
  advisories.sort((a, b) => kindOrder[a.kind] - kindOrder[b.kind]);

  /* exploitation */
  const ssvc = ssvcOf(adp);
  const adpKev = kevFromAdp(adp);
  let kev = null;
  if (kevRaw) {
    kev = {
      name: kevRaw.vulnerabilityName,
      vendor: kevRaw.vendorProject,
      product: kevRaw.product,
      dateAdded: kevRaw.dateAdded,
      dueDate: kevRaw.dueDate,
      requiredAction: kevRaw.requiredAction,
      shortDescription: kevRaw.shortDescription,
      ransomware: kevRaw.knownRansomwareCampaignUse === "Known",
      url: kevLink(id),
    };
  } else if (nvdCve?.cisaExploitAdd || adpKev?.dateAdded) {
    kev = {
      name: nvdCve?.cisaVulnerabilityName || null,
      dateAdded: nvdCve?.cisaExploitAdd || adpKev?.dateAdded,
      dueDate: nvdCve?.cisaActionDue || null,
      requiredAction: nvdCve?.cisaRequiredAction || null,
      ransomware: false,
      url: kevLink(id),
    };
  }
  const exploitRefs = references.filter((r) => r.tags.includes("Exploit"));
  const publicExploit = exploitRefs.length > 0 || edb.length > 0 || msf.some((m) => m.type === "exploit");
  let verdict = "unknown";
  if (kev || ssvc?.exploitation === "active") verdict = "active";
  else if (ssvc?.exploitation === "poc" || publicExploit) verdict = "poc";
  else if (ssvc?.exploitation === "none") verdict = "none";
  const VERDICT_TEXT = {
    active: "Actively exploited in the wild",
    poc: "Public exploit / proof-of-concept exists",
    none: "No known exploitation (CISA review)",
    unknown: "No exploitation reported in the free sources",
  };

  /* remediation */
  const fixedVersions = [];
  const products = (cna.affected || []).map((a) => {
    const versions = (a.versions || []).map(versionLine);
    const fixed = [...new Set(versions.filter((v) => v.status === "affected").flatMap((v) => v.fixed))];
    const name = [a.vendor, a.product].filter((x) => !isNA(x)).join(" ") || a.packageName || "Product";
    if (fixed.length || versions.some((v) => v.status === "affected")) {
      fixedVersions.push({ product: name, affected: versions.filter((v) => v.status === "affected").map((v) => v.text), fixed });
    }
    return { vendor: isNA(a.vendor) ? "" : a.vendor, product: isNA(a.product) ? "" : a.product, name, defaultStatus: a.defaultStatus || null, platforms: a.platforms || [], versions };
  });
  const cpes = cpeProducts(nvdCve);
  if (!fixedVersions.some((f) => f.fixed.length)) {
    for (const c of cpes) if (c.fixed.length) fixedVersions.push({ product: c.label, affected: c.ranges, fixed: c.fixed });
  }
  const packages = [];
  for (const g of ghsa) for (const p of g.packages) packages.push({ ...p, source: "GitHub Advisory" });
  for (const p of osv?.packages || []) {
    if (!packages.some((x) => x.name === p.name && x.ecosystem === p.ecosystem)) packages.push({ ecosystem: p.ecosystem, name: p.name, vulnerable: "", patched: null, fixed: p.fixed, source: "OSV.dev" });
  }
  const solutions = enAll(cna.solutions);
  const workarounds = enAll(cna.workarounds);
  const patchRefs = references.filter((r) => r.tags.some((t) => ["Patch", "Mitigation", "Release Notes"].includes(t)));
  const plan = buildPlan({ severity, kev, verdict, fixedVersions, packages, solutions, workarounds, vectorParts, advisories });

  /* key for related CVEs: the product the CVE is ABOUT (KEV / vendor record),
     not the product NVD lists most often (Log4j -> many products embed it) */
  const cnaMain = products.find((p) => p.vendor && p.product) || null;
  const nameVendor = kev?.vendor || cnaMain?.vendor || null;
  const nameProduct = kev?.product || cnaMain?.product || null;
  const mainCpe = (nameProduct && cpes.find((c) => sameName(c.product, nameProduct) && (!nameVendor || sameName(c.vendor, nameVendor) || sameName(c.vendor, nameProduct))))
    || (nameProduct ? null : cpes[0]) || null;
  const vendor = nameVendor || mainCpe?.vendor?.replace(/_/g, " ") || null;
  const product = nameProduct || mainCpe?.product?.replace(/_/g, " ") || null;
  const relatedKey = vendor || product || mainCpe
    ? { vendor, product, cpe: mainCpe ? `cpe:2.3:${mainCpe.part}:${mainCpe.vendor}:${mainCpe.product}` : null }
    : null;

  const nvdStatus = nvdCve?.vulnStatus || null;
  const report = {
    id,
    generatedAt: new Date().toISOString(),
    title: cna.title || kev?.name || nvdCve?.cisaVulnerabilityName || "",
    description: en(nvdCve?.descriptions) || en(cna.descriptions) || en(cna.rejectedReasons) || kev?.shortDescription || "",
    rejected,
    state: meta.state || (rejected ? "REJECTED" : "PUBLISHED"),
    assigner: meta.assignerShortName || null,
    nvdStatus,
    nvdBacklog: Boolean(nvdStatus && NVD_BACKLOG.has(nvdStatus)),
    dates: {
      reserved: meta.dateReserved || null,
      published: meta.datePublished || nvdCve?.published || null,
      updated: meta.dateUpdated || nvdCve?.lastModified || null,
      nvdPublished: nvdCve?.published || null,
      nvdModified: nvdCve?.lastModified || null,
    },
    severity,
    vectorParts,
    metrics,
    cwes,
    exploitation: {
      verdict,
      verdictText: VERDICT_TEXT[verdict],
      kev,
      ssvc,
      epss,
      exploitRefs: exploitRefs.slice(0, 20),
      vendorNote: enAll(cna.exploits).join("\n\n"),
    },
    remediation: {
      plan,
      fixedVersions,
      packages,
      solutions,
      workarounds,
      requiredAction: kev?.requiredAction || null,
      patchRefs: patchRefs.slice(0, 20),
    },
    affected: { products, cpes: cpes.slice(0, 20) },
    advisories,
    references,
    relatedKey,
    sources: [
      sourceRow("nvd", "NVD", nvdR, nvdCve ? `NVD status: ${nvdStatus || "listed"}` : "No NVD record yet"),
      sourceRow("cveorg", "CVE.org", orgR, org ? `Record ${meta.state || "found"}` : "No CVE.org record"),
      sourceRow("kev", "CISA KEV", kevR, kevRaw ? "Listed as exploited" : "Not in the KEV list", true),
      sourceRow("epss", "FIRST EPSS", epssR, epss ? `Scored on ${epss.date}` : "No EPSS score yet"),
      sourceRow("ghsa", "GitHub Advisory", ghsaR, ghsa.length ? `${ghsa.length} advisor${ghsa.length === 1 ? "y" : "ies"}` : "No GitHub advisory (normal for non open-source products)"),
      sourceRow("osv", "OSV.dev", osvR, osv ? `Record ${osv.id}` : "No OSV record (normal for non open-source products)"),
      sourceRow("metasploit", "Metasploit", msfR, msf.length ? `${msf.length} module${msf.length === 1 ? "" : "s"}` : "No module", true),
      sourceRow("exploitdb", "Exploit-DB", edbR, edb.length ? `${edb.length} public exploit${edb.length === 1 ? "" : "s"}` : "No entry", true),
      sourceRow("nuclei", "Nuclei", nucR, nuclei ? "Detection template available" : "No template", true),
      sourceRow("mitre", "MITRE ATT&CK", actR, val(actR)?.length ? `${val(actR).length} group / campaign / malware link${val(actR).length === 1 ? "" : "s"}` : "No group documented", true),
      sourceRow("etopen", "ET Open (Suricata)", etR, val(etR)?.length ? `${val(etR).length} rule${val(etR).length === 1 ? "" : "s"}` : "No rule", true),
      sourceRow("sigma", "SigmaHQ", sigR, val(sigR)?.length ? `${val(sigR).length} rule${val(sigR).length === 1 ? "" : "s"}` : "No rule", true),
    ],
  };
  report.threat = {
    actors: val(actR) || [],
    ransomware: Boolean(kev?.ransomware),
    available: actR.status === "fulfilled",
  };
  report.detection = {
    suricata: (val(etR) || []).slice(0, 25).map((x) => ({ ...x })),
    suricataTotal: (val(etR) || []).length,
    sigma: (val(sigR) || []).slice(0, 25),
    sigmaTotal: (val(sigR) || []).length,
    nuclei: nuclei || null,
    available: { suricata: etR.status === "fulfilled", sigma: sigR.status === "fulfilled" },
  };
  report.exploitation.publicExploit = publicExploit;
  report.attack = buildAttack(report, { msf, edb, nuclei });
  if (nuclei) {
    const last = report.remediation.plan.at(-1);
    if (last) last.detail += " A free Nuclei scanner check exists for this CVE - use it on your own systems.";
  }
  return report;
}

function sourceRow(id, name, settled, note, alwaysOk = false) {
  if (settled.status === "rejected") return { id, name, status: "error", note: "Unreachable right now - try Refresh later" };
  const has = settled.value && (!Array.isArray(settled.value) || settled.value.length);
  return { id, name, status: has || alwaysOk ? "ok" : "none", note };
}
