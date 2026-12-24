// Screen: CVE Lookup (#/cve/CVE-2024-3400) and name search (#/cve?q=Log4Shell)

import { ext, factGrid, h, icon, toast } from "../lib/dom.js";
import { download, getJson } from "../lib/api.js";
import { LEVEL, SEV_COLOR, daysFromNow, epssPct, fmtDate, fmtDateTime, normalizeCveId, num, pct, rankText } from "../lib/format.js";
import { meter, scoreRing, sparkline } from "../lib/charts.js";

const NAME_EXAMPLES = ["Log4Shell", "Citrix Bleed", "Fortinet SSL VPN", "APT29"];

const EXAMPLES = [
  ["CVE-2024-3400", "Palo Alto PAN-OS"],
  ["CVE-2021-44228", "Log4Shell"],
  ["CVE-2023-4966", "Citrix Bleed"],
  ["CVE-2024-6387", "OpenSSH regreSSHion"],
];

let S = null;

export function mount(root, ctx, route) {
  S = { root, ctx, id: null, abort: null, report: null };
  S.hero = h("div");
  S.results = h("div");
  root.append(S.hero, S.results);
  update(route);
}

export function update(route) {
  if (!S) return;
  const raw = route.parts[0];
  const fresh = route.query.get("fresh") === "1";
  if (!raw) {
    S.abort?.abort();
    S.id = null;
    const q = (route.query.get("q") || "").trim();
    if (q) {
      renderHero(true, q);
      search(q);
      return;
    }
    renderHero(false, "");
    renderWelcome();
    document.title = "CVE Lookup · VulnIntel";
    return;
  }
  const id = normalizeCveId(raw);
  if (!id) {
    // not a CVE number: treat it as a name search
    S.id = null;
    S.ctx.replace(`#/cve?q=${encodeURIComponent(raw)}`);
    renderHero(true, raw);
    search(raw);
    return;
  }
  if (id === S.id && !fresh) return;
  renderHero(true, id);
  load(id, fresh);
}

export function unmount() {
  S?.abort?.abort();
  S = null;
}

/* ---------------------------------------------------------------- hero */

function renderHero(compact, value) {
  const input = h("input", {
    type: "text", value, maxlength: 120, autocomplete: "off", spellcheck: "false",
    placeholder: "CVE number or name - e.g. CVE-2024-3400, Log4Shell, Fortinet VPN, APT29", "aria-label": "CVE number or vulnerability name", "data-autofocus": true,
  });
  const err = h("div", { class: "search-error", role: "alert" });
  const form = h("form", {
    class: "search",
    onSubmit: (e) => {
      e.preventDefault();
      const v = input.value.replace(/\s+/g, " ").trim();
      if (!v) {
        err.textContent = "Type a CVE number (CVE-2024-3400) or a name (Log4Shell, a product, a hacker group).";
        input.focus();
        return;
      }
      err.textContent = "";
      const id = normalizeCveId(v);
      S.ctx.navigate(id ? `#/cve/${id}` : `#/cve?q=${encodeURIComponent(v)}`);
    },
  }, icon("search", 20), input, h("kbd", { title: "Press / to search" }, "/"), h("button", { class: "btn primary", type: "submit" }, icon("zap", 16), "Analyze"));

  if (compact) {
    S.hero.replaceChildren(h("div", { class: "hero compact" }, form, err));
    return;
  }
  S.hero.replaceChildren(
    h("div", { class: "hero" },
      h("span", { class: "eyebrow" }, icon("shield", 14), "Vulnerability intelligence · free public data"),
      h("h1", {}, "Know any CVE ", h("span", { class: "grad" }, "in seconds")),
      h("p", { class: "lead" }, "Severity, live exploitation status, the vendor's fix, official advisories and related CVEs - from NVD, CVE.org, CISA, FIRST and GitHub in one view. Download it as a PDF. Don't know the number? Type the name."),
      form,
      err,
      h("div", { class: "examples" },
        h("span", { class: "lbl" }, "Try:"),
        EXAMPLES.map(([id, name]) => h("button", { class: "example", type: "button", onClick: () => S.ctx.navigate(`#/cve/${id}`) }, h("b", {}, id), name)),
      ),
      h("div", { class: "examples" },
        h("span", { class: "lbl" }, "Or search by name:"),
        NAME_EXAMPLES.map((n) => h("button", { class: "example", type: "button", onClick: () => S.ctx.navigate(`#/cve?q=${encodeURIComponent(n)}`) }, n)),
      ),
    ),
  );
  setTimeout(() => input.focus(), 30);
}

async function renderWelcome() {
  const tiles = h("div", { class: "tiles" },
    tile("flame", "Exploited in the wild?", "CISA KEV status, ransomware use, CISA SSVC and the EPSS attack chance with a 30-day trend."),
    tile("wrench", "Fix it", "A step-by-step action plan, fixed versions, the vendor's solution and workarounds."),
    tile("building", "Official advisories", "Vendor security notices, CISA and CERT pages, GitHub advisories - every link in one place."),
    tile("layers", "Related CVEs + PDF", "Other exploited and recent CVEs in the same product, and a clean PDF report to share."),
  );
  const kevBox = h("div");
  S.results.replaceChildren(tiles, kevBox);

  try {
    const st = S.ctx.status || (await getJson("/api/status"));
    if (!S || S.id || !st.kev) return;
    kevBox.replaceChildren(
      h("div", { class: "card kev-latest" },
        h("h2", { class: "card-title" }, icon("flame"), "Latest additions to CISA's exploited list",
          h("span", { class: "count" }, `catalog ${st.kev.catalogVersion} · ${num(st.kev.count)} CVEs`)),
        st.kev.latest.map((k) =>
          h("button", { class: "kev-row", type: "button", onClick: () => S.ctx.navigate(`#/cve/${k.id}`) },
            h("span", { class: "cve-chip kev" }, k.id),
            h("span", {}, h("div", {}, k.name), h("div", { class: "faint" }, `${k.vendor} · ${k.product}`)),
            h("span", { class: "row" }, k.ransomware ? chip("Ransomware", "critical") : null, h("span", { class: "faint" }, fmtDate(k.dateAdded))),
          ),
        ),
      ),
    );
  } catch {
    /* the welcome page works without it */
  }
}

/* --------------------------------------------------------- name search */

async function search(q) {
  S.abort?.abort();
  const ac = new AbortController();
  S.abort = ac;
  S.report = null;
  document.title = `${q} · VulnIntel`;
  S.results.replaceChildren(h("div", { class: "stack" },
    h("div", { class: "row faint" }, h("span", { class: "spinner" }), `Searching for "${q}" in famous names, CISA KEV, MITRE ATT&CK and NVD… (NVD can take up to a minute when busy)`),
    h("div", { class: "skel", style: { height: "240px" } }),
  ));
  try {
    const d = await getJson(`/api/cve/search?q=${encodeURIComponent(q)}`, { signal: ac.signal });
    if (!S || ac.signal.aborted) return;
    renderSearch(d);
  } catch (err) {
    if (err.name === "AbortError" || !S || ac.signal.aborted) return;
    const title = err.status === 429 ? "Fair-use limit reached" : err.status === 400 ? "Please check the search" : "Search failed";
    S.results.replaceChildren(problem(title, err.message, ![400, 429].includes(err.status)));
  }
}

const nameLink = (name) => h("button", { class: "example", type: "button", onClick: () => S.ctx.navigate(`#/cve?q=${encodeURIComponent(name)}`) }, name);

function resultRow(r) {
  const sub = [r.why.join(" · "), r.vendor && r.product ? `${r.vendor} · ${r.product}` : null].filter(Boolean).join("  ·  ");
  return h("button", { class: "kev-row", type: "button", onClick: () => S.ctx.navigate(`#/cve/${r.id}`) },
    h("span", { class: `cve-chip ${r.inKev ? "kev" : ""}` }, r.id),
    h("span", {},
      h("div", {}, r.name || r.summary || "No description yet"),
      r.name && r.summary ? h("div", { class: "faint search-sum" }, r.summary) : null,
      h("div", { class: "faint" }, sub)),
    h("span", { class: "row" },
      r.ransomware ? chip("Ransomware", "critical") : null,
      r.inKev ? chip("Exploited", "critical", "flame") : null,
      r.score != null ? chip(`${r.score.toFixed(1)} ${LEVEL[r.level] || ""}`.trim(), r.level || "") : null,
      r.published ? h("span", { class: "faint" }, fmtDate(r.published)) : null),
  );
}

function renderSearch(d) {
  const out = [];
  for (const msg of Object.values(d.errors || {})) out.push(h("div", { class: "notice warn" }, icon("alert"), msg));

  if (d.nickname) {
    out.push(h("div", { class: "card" },
      h("h2", { class: "card-title" }, icon("zap"), d.nickname.name,
        h("span", { class: "count" }, `${d.nickname.cves.length} assigned CVE${d.nickname.cves.length === 1 ? "" : "s"}`)),
      h("p", { class: "muted", style: { margin: "0" } }, d.nickname.about)));
  }

  for (const g of d.groups || []) {
    out.push(h("div", { class: "card" },
      h("h2", { class: "card-title" }, icon("users"), `${g.kind}: ${g.name}`,
        h("span", { class: "count" }, `${g.count} CVE${g.count === 1 ? "" : "s"} documented`)),
      g.aliases?.length ? h("p", { class: "faint", style: { margin: "0 0 6px" } }, `Also called: ${g.aliases.join(", ")}`) : null,
      h("p", { class: "muted", style: { margin: "0 0 8px" } }, g.about),
      g.url ? ext(g.url, `MITRE ATT&CK ${g.attackId || ""}`.trim()) : null));
  }

  if (d.results.length) {
    const more = d.total > d.results.length ? ` · showing the first ${d.results.length}` : "";
    out.push(h("div", { class: "card" },
      h("h2", { class: "card-title" }, icon("list"), d.exact ? "Assigned CVEs" : "Matching CVEs",
        h("span", { class: "count" }, `${d.total} found${more} · exploited first`)),
      d.nvdTotal != null && d.nvdTotal > d.nvdShown
        ? h("p", { class: "faint", style: { margin: "0 0 8px" } }, `NVD has ${num(d.nvdTotal)} CVEs with these words - showing the newest ${d.nvdShown}. Add more words to narrow it down, or use Product check for an exact product and version.`)
        : null,
      d.results.map(resultRow)));
  } else {
    out.push(h("div", { class: "card empty" },
      icon("search", 34),
      h("h2", { class: "card-title", style: { "justify-content": "center" } }, `No CVEs found for "${d.query}"`),
      h("p", { class: "muted" }, "Check the spelling, use fewer words, or try the product name (for example \"Fortinet\" or \"Exchange\").")));
  }

  if (d.suggestions?.length) {
    out.push(h("div", { class: "examples" }, h("span", { class: "lbl" }, "Did you mean:"), d.suggestions.map((s) => nameLink(s.name))));
  }
  S.results.replaceChildren(h("div", { class: "stack" }, ...out));
}

/* ---------------------------------------------------------------- load */

async function load(id, fresh) {
  S.abort?.abort();
  const ac = new AbortController();
  S.abort = ac;
  S.id = id;
  S.report = null;
  S.results.replaceChildren(skeleton(id));
  document.title = `${id} · VulnIntel`;
  try {
    const r = await getJson(`/api/cve/${encodeURIComponent(id)}${fresh ? "?fresh=1" : ""}`, { signal: ac.signal });
    if (!S || ac.signal.aborted) return;
    if (fresh) S.ctx.replace(`#/cve/${id}`);
    S.report = r;
    renderReport(r);
    loadRelated(r, ac.signal);
  } catch (err) {
    if (err.name === "AbortError" || !S || ac.signal.aborted) return;
    S.id = null;
    const title = err.status === 404 ? "CVE not found" : err.status === 503 ? "Sources not reachable" : "Something went wrong";
    S.results.replaceChildren(problem(title, err.message, err.status !== 404));
  }
}

function skeleton(id) {
  return h("div", { class: "stack" },
    h("div", { class: "row faint" }, h("span", { class: "spinner" }), `Checking ${id} across NVD, CVE.org, CISA KEV, EPSS, GitHub and OSV…`),
    h("div", { class: "skel", style: { height: "170px" } }),
    h("div", { class: "skel", style: { height: "76px" } }),
    h("div", { class: "skel", style: { height: "320px" } }),
  );
}

function problem(title, message, retry = false) {
  return h("div", { class: "card empty" },
    icon("alert", 34),
    h("h2", { class: "card-title", style: { "justify-content": "center" } }, title),
    h("p", { class: "muted" }, message),
    retry ? h("button", { class: "btn", type: "button", onClick: () => location.reload() }, icon("refresh", 16), "Try again") : null,
  );
}

/* -------------------------------------------------------------- report */

function renderReport(r) {
  const sections = [
    { id: "overview", title: "Overview", ico: "info", body: overview(r) },
    { id: "exploitation", title: "Exploitation", ico: "flame", body: exploitation(r) },
    r.attack ? { id: "how", title: "How it's exploited", ico: "target", body: howExploited(r), n: `${r.attack.chain.length} steps` } : null,
    r.attack ? { id: "poc", title: "Exploit & proof-of-concept", ico: "bug", body: pocSection(r), n: r.attack.poc.length || "" } : null,
    r.threat ? { id: "actors", title: "Threat actors", ico: "users", body: actorsSection(r), n: r.threat.actors.length || "" } : null,
    r.detection ? { id: "detect", title: "Detection rules", ico: "radar", body: detectionSection(r), n: (r.detection.suricataTotal + r.detection.sigmaTotal + (r.detection.nuclei ? 1 : 0)) || "" } : null,
    { id: "remediation", title: "Remediation", ico: "wrench", body: remediation(r), n: r.remediation.plan.length ? `${r.remediation.plan.length} steps` : "" },
    { id: "advisories", title: "Vendor & official advisories", ico: "building", body: advisories(r), n: r.advisories.length },
    { id: "affected", title: "Affected products", ico: "package", body: affected(r) },
    { id: "related", title: "Related CVEs", ico: "layers", body: (S.relatedBody = h("div", {}, h("div", { class: "row faint" }, h("span", { class: "spinner" }), "Finding related CVEs… (NVD's free limit can make this take up to 30 seconds)"))) },
    { id: "references", title: "All references", ico: "link", body: references(r), n: r.references.length },
    { id: "sources", title: "Sources checked", ico: "database", body: sourcesTable(r) },
  ].filter((s) => s?.body);

  const toc =h("nav", { class: "toc", "aria-label": "Report sections" },
    h("div", { class: "toc-title" }, "On this report"),
    sections.map((s) => h("button", { type: "button", onClick: () => document.getElementById(`sec-${s.id}`)?.scrollIntoView({ block: "start" }) }, icon(s.ico, 15), s.title, s.n ? h("span", { class: "n" }, String(s.n)) : null)),
  );

  S.results.replaceChildren(
    h("div", { class: "report" },
      toolbar(r),
      headCard(r),
      verdict(r),
      notices(r),
      h("div", { class: "layout" },
        h("div", {}, sections.map((s) =>
          h("section", { class: "card", id: `sec-${s.id}`, "aria-labelledby": `h-${s.id}` },
            h("h2", { class: "card-title", id: `h-${s.id}` }, icon(s.ico), s.title, s.n ? h("span", { class: "count" }, String(s.n)) : null),
            s.body))),
        toc,
      ),
    ),
  );
}

function toolbar(r) {
  const pdfBtn = h("button", { class: "btn primary", type: "button" }, icon("download", 16), "Download PDF");
  pdfBtn.addEventListener("click", async () => {
    pdfBtn.disabled = true;
    pdfBtn.replaceChildren(h("span", { class: "spinner" }), "Preparing PDF…");
    try {
      const name = await download(`/api/cve/${encodeURIComponent(r.id)}/pdf`, `VulnIntel-${r.id}.pdf`);
      toast(`Saved ${name} to your Downloads folder`);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      pdfBtn.disabled = false;
      pdfBtn.replaceChildren(icon("download", 16), "Download PDF");
    }
  });
  return h("div", { class: "toolbar" },
    pdfBtn,
    h("button", { class: "btn", type: "button", title: "Copy a ready-to-paste summary for a ticket or email", onClick: () => copy(ticketText(r), "Ticket text copied") }, icon("copy", 16), "Copy ticket text"),
    h("button", { class: "btn", type: "button", title: "Fetch everything again from the sources", onClick: () => S.ctx.navigate(`#/cve/${r.id}?fresh=1`) }, icon("refresh", 16), "Refresh data"),
    h("span", { class: "grow" }),
    h("span", { class: "faint" }, `Checked ${fmtDateTime(r.generatedAt)}`),
    ext(`https://nvd.nist.gov/vuln/detail/${r.id}`, h("span", { class: "btn small ghost" }, icon("external", 14), "NVD"), ""),
    ext(`https://www.cve.org/CVERecord?id=${r.id}`, h("span", { class: "btn small ghost" }, icon("external", 14), "CVE.org"), ""),
  );
}

function headCard(r) {
  const sev = r.severity;
  const ex = r.exploitation;
  const ep = ex.epss;
  const epColor = !ep ? "var(--faint)" : ep.score >= 0.5 ? "var(--crit)" : ep.score >= 0.1 ? "var(--high)" : ep.score >= 0.01 ? "var(--med)" : "var(--low)";
  return h("div", { class: "card head-card", style: { "--sev-color": SEV_COLOR[sev.level] || SEV_COLOR.none } },
    h("div", {},
      h("div", { class: "cve-id" }, r.id,
        h("button", { class: "btn small ghost", type: "button", title: "Copy CVE id", "aria-label": "Copy CVE id", onClick: () => copy(r.id, `${r.id} copied`) }, icon("copy", 15))),
      r.title ? h("div", { class: "cve-title" }, r.title) : null,
      h("div", { class: "row" },
        chip(`${LEVEL[sev.level] || "Unknown"}${sev.score != null ? ` ${sev.score.toFixed(1)}` : ""}`, sev.level),
        ex.kev ? chip("CISA KEV", "critical", "flame") : null,
        ex.kev?.ransomware ? chip("Used by ransomware", "critical", "lock") : null,
        ex.verdict === "poc" ? chip("Public exploit", "high", "bug") : null,
        r.rejected ? chip("Rejected", "medium") : null,
        r.cwes.slice(0, 3).map((c) => chip(c.name ? `${c.id} · ${c.name}` : c.id, "")),
      ),
      h("div", { class: "dates" },
        h("span", {}, h("b", {}, "Published "), fmtDate(r.dates.published)),
        h("span", {}, h("b", {}, "Updated "), fmtDate(r.dates.updated)),
        r.assigner ? h("span", {}, h("b", {}, "Assigned by "), r.assigner) : null,
        r.nvdStatus ? h("span", {}, h("b", {}, "NVD "), r.nvdStatus) : null,
      ),
    ),
    h("div", { class: "gauges" },
      h("div", { class: "gauge" },
        h("div", { class: "gauge-label" }, "Severity"),
        scoreRing(sev.score, sev.level, sev.version ? `CVSS ${sev.version}` : "NO SCORE"),
        h("div", { class: "gauge-sub" }, sev.source ? `scored by ${sev.source}` : "not scored yet")),
      h("div", { class: "gauge" },
        h("div", { class: "gauge-label" }, "Exploit chance · 30 days"),
        h("div", { class: "epss-big", style: { color: epColor } }, ep ? epssPct(ep.score) : "N/A"),
        ep ? meter(ep.score) : null,
        ep ? sparkline(ep.series, { width: 130, height: 30 }) : null,
        h("div", { class: "gauge-sub" }, ep ? rankText(ep.percentile) : "no EPSS score yet")),
    ),
  );
}

function verdict(r) {
  const ex = r.exploitation;
  const ico = { active: "flame", poc: "bug", none: "check", unknown: "info" }[ex.verdict];
  let detail;
  if (ex.kev) {
    const left = daysFromNow(ex.kev.dueDate);
    detail = `On CISA's Known Exploited Vulnerabilities list since ${fmtDate(ex.kev.dateAdded)}. US federal fix deadline ${fmtDate(ex.kev.dueDate)}${left != null && left >= 0 ? ` (${left} day${left === 1 ? "" : "s"} left)` : ""}.${ex.kev.ransomware ? " Ransomware groups are known to use it." : ""}`;
  } else if (ex.verdict === "active") detail = "CISA's SSVC review marks exploitation as active.";
  else if (ex.verdict === "poc") detail = `Exploit code or a proof-of-concept is public${ex.exploitRefs.length ? ` (${ex.exploitRefs.length} reference${ex.exploitRefs.length === 1 ? "" : "s"})` : ""}. Attacks get easier from here.`;
  else if (ex.verdict === "none") detail = "CISA's review found no exploitation. Not on the KEV list.";
  else detail = "Not on CISA's KEV list and no exploit references found. This can change - check again later.";
  return h("div", { class: `verdict ${ex.verdict}` },
    h("div", { class: "v-icon" }, icon(ico, 22)),
    h("div", {}, h("h2", {}, ex.verdictText), h("p", {}, detail)),
  );
}

function notices(r) {
  const list = [];
  if (r.rejected) list.push(h("div", { class: "notice warn" }, icon("alert"), h("div", {}, h("b", {}, "This CVE was rejected. "), "The CVE Program withdrew this id (duplicate, not a real vulnerability, or reserved by mistake). Nothing to fix.")));
  if (!("attack" in r)) list.push(h("div", { class: "notice warn" }, icon("refresh"), h("div", {}, h("b", {}, "VulnIntel was updated, but an older copy is still running. "), "Close the VulnIntel window and double-click start-vulnintel.cmd again to see every section.")));
  if (r.nvdBacklog) list.push(h("div", { class: "notice info" }, icon("clock"), h("div", {}, h("b", {}, `NVD status: ${r.nvdStatus}. `), "NVD hasn't finished analysing this CVE. Scores and product lists may come from the vendor instead and can still change.")));
  return list.length ? h("div", { style: { "margin-top": "14px" } }, list) : null;
}

/* ------------------------------------------------------------ sections */

function overview(r) {
  const sev = r.severity;
  return h("div", {},
    h("p", { class: "prose", style: { "margin-top": 0 } }, r.description || "No description available yet."),
    r.cwes.length
      ? h("div", {}, h("div", { class: "sub-title" }, "Weakness type"),
          h("div", { class: "row" }, r.cwes.map((c) => ext(c.url, h("span", { class: "chip info" }, c.name ? `${c.id} · ${c.name}` : c.id), ""))))
      : null,
    r.vectorParts.length
      ? h("div", {},
          h("div", { class: "sub-title" }, `Attack profile · CVSS ${sev.version}`),
          h("div", { class: "vector" }, r.vectorParts.map((p) => h("div", { class: `vec ${p.risk}` }, h("div", { class: "vec-l" }, p.label), h("div", { class: "vec-v" }, p.value)))),
          h("p", { class: "faint mono", style: { "margin-bottom": 0 } }, sev.vector))
      : null,
    r.metrics.length > 1
      ? h("div", {},
          h("div", { class: "sub-title" }, "All severity scores"),
          table(["CVSS", "Score", "Scored by", "Vector"], r.metrics.map((m) => [
            m.version,
            chip(`${m.score.toFixed(1)} ${LEVEL[m.level] || m.level}`, m.level),
            m.source,
            h("span", { class: "mono faint" }, m.vector || "-"),
          ])))
      : null,
  );
}

function exploitation(r) {
  const ex = r.exploitation;
  const parts = [];
  if (ex.kev) {
    parts.push(factGrid([
      ["Added to CISA KEV", fmtDate(ex.kev.dateAdded), "critical"],
      ["US federal fix deadline", fmtDate(ex.kev.dueDate)],
      ["Ransomware campaigns", ex.kev.ransomware ? "Known" : "Not known", ex.kev.ransomware ? "critical" : ""],
      ex.kev.name ? ["CISA name", ex.kev.name] : null,
    ]));
    if (ex.kev.requiredAction) parts.push(h("div", { class: "notice danger", style: { "margin-top": "12px" } }, icon("alert"), h("div", {}, h("b", {}, "CISA required action: "), ex.kev.requiredAction)));
  }
  if (ex.ssvc) {
    parts.push(h("div", { class: "sub-title" }, "CISA SSVC decision points"));
    parts.push(factGrid([
      ["Exploitation", cap(ex.ssvc.exploitation), ex.ssvc.exploitation === "active" ? "critical" : ex.ssvc.exploitation === "poc" ? "high" : "ok"],
      ["Automatable", cap(ex.ssvc.automatable), ex.ssvc.automatable === "yes" ? "high" : ""],
      ["Technical impact", cap(ex.ssvc.technicalImpact), ex.ssvc.technicalImpact === "total" ? "high" : ""],
    ]));
  }
  if (ex.epss) {
    const first = ex.epss.series[0];
    parts.push(h("div", { class: "sub-title" }, "EPSS - chance of exploitation attempts in the next 30 days"));
    parts.push(h("div", { class: "row", style: { gap: "20px" } },
      h("div", {}, h("div", { class: "epss-big" }, epssPct(ex.epss.score)), h("div", { class: "faint" }, `${rankText(ex.epss.percentile)} · ${fmtDate(ex.epss.date)}`)),
      sparkline(ex.epss.series, { width: 300, height: 60 }),
      first && first.date !== ex.epss.date ? h("div", { class: "faint" }, `${fmtDate(first.date)}: ${epssPct(first.score)}`, h("br"), `${fmtDate(ex.epss.date)}: ${epssPct(ex.epss.score)}`) : null,
    ));
  }
  if (ex.vendorNote) {
    parts.push(h("div", { class: "sub-title" }, "Vendor's note on exploitation"));
    parts.push(h("p", { class: "prose" }, ex.vendorNote));
  }
  if (ex.exploitRefs.length) {
    parts.push(h("div", { class: "sub-title" }, "References tagged exploit / proof-of-concept"));
    parts.push(linkList(ex.exploitRefs.map((x) => ({ url: x.url, label: x.name || x.url, meta: x.host }))));
  }
  if (!parts.length) parts.push(h("p", { class: "muted" }, "No exploitation data in the free sources for this CVE."));
  return h("div", {}, parts);
}

/* ------------------------------------------------ how it's exploited */

function howExploited(r) {
  const a = r.attack;
  return h("div", {},
    h("div", { class: "atk-head" },
      chip(a.mechanism.label, "info", "zap"),
      a.mechanism.others.map((o) => chip(`also: ${o}`, "")),
      a.zeroDay ? chip("Zero-day", "critical", "flame") : null,
    ),
    a.speed ? h("p", { class: "atk-speed" }, icon("clock", 14), " ", a.speed) : null,

    h("div", { class: "sub-title" }, "The attack, step by step"),
    h("ol", { class: "chain" }, a.chain.map((s, i) =>
      h("li", { class: `chain-step ${s.tone}` },
        h("div", { class: "chain-num" }, String(i + 1)),
        h("div", { class: "chain-body" },
          h("h4", {}, s.title),
          h("div", { class: "chain-cols" },
            h("div", { class: "chain-col atk" }, h("div", { class: "chain-lbl" }, icon("target", 14), "What the attacker does"), h("p", {}, s.what)),
            h("div", { class: "chain-col def" }, h("div", { class: "chain-lbl" }, icon("shield", 14), "How to stop it"), h("p", {}, s.stop)),
          ))))),

    a.techniques.length
      ? h("div", {},
          h("div", { class: "sub-title" }, "MITRE ATT&CK techniques (likely)"),
          h("div", { class: "ttp-grid" }, a.techniques.map((t) =>
            ext(t.url, [h("span", { class: "tid" }, t.id), h("span", { class: "tname" }, t.name), h("span", { class: "ttac" }, t.tactic), h("span", { class: "twhy" }, t.why)], "ttp"))))
      : null,

    a.timeline.length > 1
      ? h("div", {},
          h("div", { class: "sub-title" }, "Timeline"),
          h("ol", { class: "timeline" }, a.timeline.map((e) =>
            h("li", { class: e.tone }, h("div", { class: "tl-date" }, fmtDate(e.date)), h("div", { class: "tl-label" }, e.label)))))
      : null,

    h("div", { class: "sub-title" }, "Read how it was exploited - researcher write-ups"),
    linkList(a.readMore.map((x) => ({ url: x.url, label: x.label, meta: `${x.host}${x.tags.length ? ` · ${x.tags.join(", ")}` : ""}` }))),
    h("p", { class: "faint", style: { "margin-bottom": 0 } }, a.note),
  );
}

const XP_KIND = {
  tool: ["xp tool", "Ready-made attack tool", "critical"],
  poc: ["xp poc-code", "Proof-of-concept", "high"],
  scanner: ["xp scanner", "Scanner", "medium"],
  detect: ["xp detect", "Detection", "ok"],
};
const RUNG = { details: "r1", poc: "r2", tool: "r3", wild: "r4", ransom: "r5" };

function pocSection(r) {
  const a = r.attack;
  const m = a.maturity;
  return h("div", {},
    h("div", { class: "sub-title", style: { "margin-top": 0 } }, "Exploit maturity"),
    h("div", { class: "ladder", role: "list" }, m.steps.map((s) =>
      h("div", { class: `rung ${RUNG[s.key]} ${s.on ? "on" : ""}`, role: "listitem", "aria-label": `${s.label}: ${s.on ? "yes" : "no"}` },
        h("span", { class: "rung-dot" }), s.label))),
    h("p", { class: "ladder-sum" }, m.summary),

    h("div", { class: "sub-title" }, `Known exploits, PoCs and checks (${a.poc.length})`),
    a.poc.length
      ? h("div", { class: "poc-list" }, a.poc.map((p) => {
          const k = XP_KIND[p.kind] || XP_KIND.poc;
          return h("div", { class: k[0] },
            h("div", { class: "poc-top" }, chip(k[1], k[2]), h("span", { class: "faint" }, p.type), h("span", { class: "grow" }), h("b", {}, p.source)),
            h("div", { class: "poc-title" }, ext(p.url, p.title)),
            h("div", { class: "poc-det" }, p.date ? h("span", {}, `Published ${fmtDate(p.date)}`) : null, p.details.map((d) => h("span", {}, d))),
          );
        }))
      : h("p", { class: "muted" }, "No public exploit, proof-of-concept or scanner check found in Metasploit, Exploit-DB, Nuclei or the CVE references."),

    h("div", { class: "notice info", style: { "margin-top": "14px" } }, icon("shield"),
      h("div", {}, h("b", {}, "Safety: "), "VulnIntel only shows where exploits are listed - it never downloads or shows exploit code. Public PoC code often hides malware: only run it in an isolated lab, on systems you own or are allowed to test. To check your own systems, prefer the vendor's check or a detection template.")),
  );
}

/* -------------------------------------------- threat actors + detection */

function actorsSection(r) {
  const t = r.threat;
  const parts = [];
  if (t.ransomware) {
    parts.push(h("div", { class: "notice danger", style: { "margin-top": 0 } }, icon("lock"),
      h("div", {}, h("b", {}, "Ransomware: "), "CISA reports this CVE is used in ransomware campaigns.")));
  }
  if (t.actors.length) {
    parts.push(h("div", { class: "actor-grid" }, t.actors.map((a) =>
      h("div", { class: `actor ${a.kind === "Threat group" ? "group" : a.kind === "Campaign" ? "campaign" : "soft"}` },
        h("div", { class: "actor-top" },
          chip(a.kind, a.kind === "Threat group" ? "critical" : a.kind === "Campaign" ? "high" : "info"),
          a.attackId ? h("span", { class: "mono faint" }, a.attackId) : null),
        h("h4", {}, a.url ? ext(a.url, a.name) : a.name),
        a.aliases.length ? h("div", { class: "faint small" }, `Also known as: ${a.aliases.join(", ")}`) : null,
        a.how ? h("p", {}, a.how) : a.about ? h("p", {}, a.about) : null,
      ))));
    parts.push(h("p", { class: "faint", style: { "margin-bottom": 0 } }, "From MITRE ATT&CK - the public knowledge base of real attacker groups and their methods. Click a name for the group's full profile."));
  } else {
    parts.push(h("p", { class: "muted", style: { "margin-top": 0 } }, t.available
      ? "No threat group is linked to this CVE in MITRE ATT&CK. ATT&CK only records well-researched cases, so this does not mean nobody uses it."
      : "MITRE ATT&CK could not be loaded right now - try Refresh data later."));
  }
  return h("div", {}, parts);
}

function ruleBox(text, label) {
  const pre = h("pre", { class: "code" }, text);
  return h("details", { class: "rule-text" },
    h("summary", {}, label),
    h("div", { class: "code-wrap" },
      h("button", { class: "btn small ghost copy-btn", type: "button", onClick: () => copy(text, "Rule copied") }, icon("copy", 14), "Copy"),
      pre));
}

function detectionSection(r) {
  const d = r.detection;
  const parts = [];

  parts.push(h("div", { class: "sub-title", style: { "margin-top": 0 } }, `Network - Suricata / Snort rules (ET Open)${d.suricataTotal ? ` · ${d.suricataTotal}` : ""}`));
  if (d.suricata.length) {
    parts.push(h("div", { class: "rule-list" }, d.suricata.map((x) =>
      h("div", { class: "rule" },
        h("div", { class: "rule-top" },
          h("b", {}, x.msg),
          h("span", { class: "grow" }),
          x.severity ? chip(x.severity, /major|critical/i.test(x.severity) ? "high" : "") : null),
        h("div", { class: "poc-det" },
          h("span", { class: "mono" }, `SID ${x.sid}${x.rev ? ` rev ${x.rev}` : ""}`),
          x.protocol ? h("span", {}, `Protocol: ${x.protocol}`) : null,
          x.classtype ? h("span", {}, x.classtype) : null,
          x.created ? h("span", {}, `Created ${x.created}`) : null,
          x.updated ? h("span", {}, `Updated ${x.updated}`) : null),
        ruleBox(x.rule, "Show rule")))));
    if (d.suricataTotal > d.suricata.length) parts.push(h("p", { class: "faint" }, `Showing ${d.suricata.length} of ${d.suricataTotal} rules.`));
  } else parts.push(h("p", { class: "muted" }, d.available.suricata ? "No ET Open rule references this CVE." : "ET Open rules could not be loaded right now."));

  parts.push(h("div", { class: "sub-title" }, `Logs / SIEM - Sigma rules${d.sigmaTotal ? ` · ${d.sigmaTotal}` : ""}`));
  if (d.sigma.length) {
    parts.push(h("div", { class: "rule-list" }, d.sigma.map((x) =>
      h("div", { class: "rule" },
        h("div", { class: "rule-top" },
          h("b", {}, ext(x.url, x.title)),
          h("span", { class: "grow" }),
          x.level ? chip(`Level: ${x.level}`, { critical: "critical", high: "high", medium: "medium" }[x.level] || "") : null),
        x.description ? h("p", { class: "rule-desc" }, x.description) : null,
        h("div", { class: "poc-det" }, x.logsource ? h("span", {}, `Log source: ${x.logsource}`) : null, x.status ? h("span", {}, `Status: ${x.status}`) : null),
        ruleBox(x.rule, "Show rule")))));
    parts.push(h("p", { class: "faint" }, "Sigma rules work with most SIEMs: convert them with sigma-cli / pySigma for Splunk, Microsoft Sentinel, Elastic, QRadar and others."));
  } else parts.push(h("p", { class: "muted" }, d.available.sigma ? "No Sigma rule is tagged with this CVE." : "Sigma rules could not be loaded right now."));

  parts.push(h("div", { class: "sub-title" }, "Vulnerability scanner check"));
  parts.push(d.nuclei
    ? linkList([{ url: d.nuclei.url, label: `Nuclei template: ${d.nuclei.name}`, meta: "Free open-source scanner - test your own systems for this CVE" }])
    : h("p", { class: "muted" }, "No Nuclei template for this CVE."));

  parts.push(h("div", { class: "notice info", style: { "margin-top": "14px" } }, icon("info"),
    h("div", {}, "Test every rule in a lab or in alert-only mode before turning on blocking in production. Rules detect attack attempts - they don't fix the vulnerability.")));
  return h("div", {}, parts);
}

function remediation(r) {
  const rem = r.remediation;
  return h("div", {},
    h("ol", { class: "plan" }, rem.plan.map((s) => h("li", { class: s.tone }, h("div", {}, h("h4", {}, s.title), h("p", {}, s.detail))))),
    rem.fixedVersions.length
      ? h("div", {}, h("div", { class: "sub-title" }, "Affected and fixed versions"),
          table(["Product", "Affected", "Fixed in"], rem.fixedVersions.map((f) => [
            h("b", {}, f.product),
            f.affected.length ? f.affected.join("; ") : "-",
            f.fixed.length ? h("span", { class: "fixed" }, f.fixed.join(", ")) : h("span", { class: "faint" }, "not listed"),
          ])))
      : null,
    rem.packages.length
      ? h("div", {}, h("div", { class: "sub-title" }, "Open-source packages"),
          table(["Package", "Vulnerable", "Fixed in", "Source"], rem.packages.map((p) => [
            h("span", { class: "mono" }, `${p.ecosystem ? `${p.ecosystem}: ` : ""}${p.name}`),
            p.vulnerable || "-",
            p.patched || p.fixed?.length ? h("span", { class: "fixed" }, p.patched || p.fixed.join(", ")) : "-",
            h("span", { class: "faint" }, p.source),
          ])))
      : null,
    rem.solutions.length ? h("div", {}, h("div", { class: "sub-title" }, "Vendor solution"), rem.solutions.map((s) => h("p", { class: "prose" }, s))) : null,
    rem.workarounds.length ? h("div", {}, h("div", { class: "sub-title" }, "Workaround / mitigation"), rem.workarounds.map((s) => h("p", { class: "prose" }, s))) : null,
    rem.patchRefs.length
      ? h("div", {}, h("div", { class: "sub-title" }, "Patch, mitigation and release-note links"),
          linkList(rem.patchRefs.map((x) => ({ url: x.url, label: x.name || x.url, meta: x.tags.join(", ") }))))
      : null,
  );
}

const KIND = { vendor: ["Vendor", "info"], government: ["Government", "high"], github: ["GitHub", ""], database: ["Database", ""] };

function advisories(r) {
  if (!r.advisories.length) return h("p", { class: "muted" }, "No advisories linked yet.");
  return linkList(r.advisories.map((a) => ({
    url: a.url,
    label: a.label && a.label !== a.host ? a.label : a.url,
    meta: a.label && a.label !== a.host ? a.url : a.host,
    kind: KIND[a.kind],
  })));
}

function affected(r) {
  const prods = r.affected.products.filter((p) => p.versions.length);
  if (!prods.length && !r.affected.cpes.length) return h("p", { class: "muted" }, "No product details published yet.");
  const out = [];
  for (const p of prods.slice(0, 20)) {
    out.push(h("div", { class: "sub-title" }, p.name));
    out.push(table(["Status", "Versions", "Fixed in"], p.versions.slice(0, 40).map((v) => [
      chip(v.status === "affected" ? "Affected" : v.status === "unaffected" ? "Not affected" : v.status, v.status === "affected" ? "critical" : v.status === "unaffected" ? "ok" : ""),
      v.text,
      v.fixed.length ? h("span", { class: "fixed" }, v.fixed.join(", ")) : "-",
    ])));
  }
  if (r.affected.cpes.length) {
    const box = h("div", {},
      h("div", { class: "sub-title" }, "Products listed by NVD"),
      table(["Product", "Type", "Versions"], r.affected.cpes.map((c) => [
        h("b", {}, c.label),
        h("span", { class: "faint" }, c.kind),
        [...c.ranges, ...(c.versions.length ? [`${c.versions.join(", ")}${c.moreVersions ? ` +${c.moreVersions} more` : ""}`] : [])].join("; ") || "all versions",
      ])));
    out.push(prods.length ? h("details", { class: "more" }, h("summary", {}, `Also listed by NVD (${r.affected.cpes.length} product${r.affected.cpes.length === 1 ? "" : "s"})`), box) : box);
  }
  return h("div", {}, out);
}

function references(r) {
  if (!r.references.length) return null;
  const items = r.references.map((x) => ({ url: x.url, label: x.name || x.url, meta: x.tags.length ? `${x.tags.join(", ")} · ${x.host}` : x.host }));
  if (items.length <= 12) return linkList(items);
  return h("div", {}, linkList(items.slice(0, 12)), h("details", { class: "more" }, h("summary", {}, `Show ${items.length - 12} more`), h("div", { style: { "margin-top": "10px" } }, linkList(items.slice(12)))));
}

function sourcesTable(r) {
  return table(["", "Source", "Result"], r.sources.map((s) => [
    h("span", { class: `status-dot ${s.status === "ok" ? "ok" : s.status === "error" ? "bad" : ""}` }),
    h("b", {}, s.name),
    h("span", { class: "faint" }, s.note),
  ]));
}

/* ------------------------------------------------------------ related */

async function loadRelated(r, signal) {
  const box = S.relatedBody;
  try {
    const rel = await getJson(`/api/cve/${encodeURIComponent(r.id)}/related`, { signal });
    if (!S || signal.aborted || S.relatedBody !== box) return;
    const parts = [];
    if (rel.product) parts.push(h("p", { class: "faint", style: { "margin-top": 0 } }, `Matched on ${rel.product}${rel.matchedBy ? ` (${rel.matchedBy})` : ""}.`));
    if (rel.kev.length) {
      parts.push(h("div", { class: "sub-title" }, `Also exploited in this product · CISA KEV (${rel.kev.length})`));
      parts.push(h("div", { class: "rel-grid" }, rel.kev.map((k) => relCard(k.id, k.name, [chip(`KEV ${fmtDate(k.dateAdded)}`, "critical"), k.ransomware ? chip("Ransomware", "critical") : null], true))));
    }
    if (rel.nvd.length) {
      parts.push(h("div", { class: "sub-title" }, `Newest CVEs for this product · NVD${rel.nvdTotal ? ` (${num(rel.nvdTotal)} in total)` : ""}`));
      parts.push(h("div", { class: "rel-grid" }, rel.nvd.map((n) => relCard(n.id, n.summary, [
        chip(n.score != null ? `${n.score.toFixed(1)} ${LEVEL[n.level] || ""}` : "Not scored", n.level),
        n.inKev ? chip("KEV", "critical", "flame") : null,
        h("span", { class: "faint" }, fmtDate(n.published)),
      ], n.inKev))));
    }
    for (const e of Object.values(rel.errors || {})) if (e) parts.push(h("div", { class: "notice warn", style: { "margin-top": "10px" } }, icon("alert"), e));
    if (!rel.kev.length && !rel.nvd.length && !Object.values(rel.errors || {}).some(Boolean)) parts.push(h("p", { class: "muted" }, rel.note || "No related CVEs found."));
    box.replaceChildren(...parts);
  } catch (err) {
    if (err.name === "AbortError" || !S || S.relatedBody !== box) return;
    box.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), `Related CVEs could not be loaded: ${err.message}`));
  }
}

function relCard(id, text, badges, kev) {
  return h("button", { class: `rel ${kev ? "kev" : ""}`, type: "button", title: `Open ${id}`, onClick: () => S.ctx.navigate(`#/cve/${id}`) },
    h("span", { class: "rid" }, id),
    h("span", { class: "row" }, badges),
    text ? h("p", {}, text) : null,
  );
}

/* ------------------------------------------------------------- helpers */

function chip(text, tone = "", ico = null) {
  return h("span", { class: `chip ${tone || ""}` }, ico ? icon(ico, 13) : null, text);
}

function tile(ico, title, text) {
  return h("div", { class: "tile" }, icon(ico, 22), h("h3", {}, title), h("p", {}, text));
}

function linkList(items) {
  return h("ul", { class: "links" }, items.map((it) =>
    h("li", {},
      icon("external", 15),
      h("div", { class: "grow" }, ext(it.url, it.label), it.meta ? h("span", { class: "meta" }, it.meta) : null),
      it.kind ? h("span", { class: "kind" }, chip(it.kind[0], it.kind[1])) : null,
    )));
}

function table(headers, rows) {
  return h("div", { class: "table-wrap" },
    h("table", {},
      h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))),
      h("tbody", {}, rows.map((row) => h("tr", {}, row.map((cell) => h("td", {}, cell))))),
    ));
}

const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "-");

async function copy(text, done) {
  try {
    await navigator.clipboard.writeText(text);
    toast(done);
  } catch {
    toast("Couldn't copy - your browser blocked the clipboard.", "error");
  }
}

function ticketText(r) {
  const sev = r.severity;
  const ex = r.exploitation;
  const rem = r.remediation;
  const L = [];
  L.push(`${r.id}${r.title ? ` - ${r.title}` : ""}`);
  L.push(`Severity: ${LEVEL[sev.level] || "Unknown"}${sev.score != null ? ` (CVSS ${sev.version} ${sev.score.toFixed(1)})` : ""}`);
  L.push(`Exploitation: ${ex.verdictText}${ex.kev ? ` - CISA KEV since ${ex.kev.dateAdded}${ex.kev.dueDate ? `, federal due date ${ex.kev.dueDate}` : ""}${ex.kev.ransomware ? ", ransomware use known" : ""}` : ""}`);
  if (ex.epss) L.push(`EPSS: ${pct(ex.epss.score, 2)} (percentile ${pct(ex.epss.percentile, 1)}, ${ex.epss.date})`);
  if (r.attack) {
    const a = r.attack;
    L.push(`How it's exploited: ${a.mechanism.label} - ${a.chain.map((s) => s.title).join(" -> ")}`);
    L.push(`Exploit maturity: ${a.maturity.summary}`);
    const tools = a.poc.filter((p) => p.kind === "tool" || p.kind === "poc").slice(0, 5);
    if (tools.length) {
      L.push("", "Public exploits / PoCs:");
      for (const p of tools) L.push(`- ${p.source}: ${p.title} (${p.url})`);
    }
    if (a.techniques.length) L.push(`MITRE ATT&CK: ${a.techniques.map((t) => `${t.id} ${t.name}`).join(", ")}`);
  }
  if (r.threat?.actors.length) L.push(`Threat actors (MITRE ATT&CK): ${r.threat.actors.map((x) => x.name).join(", ")}`);
  if (r.detection) {
    const d = r.detection;
    const bits = [d.suricataTotal ? `${d.suricataTotal} Suricata/ET Open (SIDs ${d.suricata.slice(0, 5).map((x) => x.sid).join(", ")})` : null, d.sigmaTotal ? `${d.sigmaTotal} Sigma` : null, d.nuclei ? "Nuclei template" : null].filter(Boolean);
    if (bits.length) L.push(`Detection rules: ${bits.join("; ")}`);
  }
  L.push("", "Summary:", r.description || "-");
  if (rem.fixedVersions.length) {
    L.push("", "Affected / fixed:");
    for (const f of rem.fixedVersions) L.push(`- ${f.product}: affected ${f.affected.join("; ") || "-"}; fixed in ${f.fixed.join(", ") || "not listed"}`);
  }
  if (rem.packages.length) {
    L.push("", "Packages:");
    for (const p of rem.packages.slice(0, 10)) L.push(`- ${p.ecosystem ? `${p.ecosystem}: ` : ""}${p.name} ${p.vulnerable || ""} -> ${p.patched || (p.fixed || []).join(", ") || "no fix listed"}`);
  }
  L.push("", "Action plan:");
  rem.plan.forEach((s, i) => L.push(`${i + 1}. ${s.title} - ${s.detail}`));
  if (rem.workarounds.length) L.push("", "Workaround:", rem.workarounds[0]);
  const adv = r.advisories.filter((a) => a.kind === "vendor" || a.kind === "government").slice(0, 6);
  if (adv.length) {
    L.push("", "Advisories:");
    for (const a of adv) L.push(`- ${a.url}`);
  }
  L.push("", `NVD: https://nvd.nist.gov/vuln/detail/${r.id}`, `Prepared with VulnIntel on ${fmtDateTime(new Date().toISOString())}`);
  return L.join("\n");
}
