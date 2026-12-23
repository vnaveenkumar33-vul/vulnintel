// SBOM / dependency scan screen: upload or paste a lock file / SBOM, get the
// vulnerable packages, an upgrade plan with ready-to-copy commands, and a
// ranked list of every advisory. Nothing is saved.

import { ext, h, icon, put, toast } from "../lib/dom.js";
import { download, postJson, uploadFile } from "../lib/api.js";
import { num } from "../lib/format.js";
import { DEC, envPanel, getEnv, rankedList } from "../lib/rows.js";

let S = null;
const ACCEPT = ".json,.lock,.txt,.toml,.xml,.mod,.sum,.yaml,.yml,.csproj,.spdx,.cdx,.in";

export function mount(root, ctx) {
  S = { root, ctx, mode: "file", file: null, parsed: null, abort: null, source: "" };
  S.results = h("div");
  root.replaceChildren(
    h("div", { class: "page-head" },
      h("h1", {}, "SBOM / dependency scan"),
      h("p", {}, "Upload a lock file or SBOM to find vulnerable open-source packages - malicious and exploited ones first - with the exact version to upgrade each one to.")),
    inputCard(),
    envPanel(() => { if (S?.parsed) scan(); }),
    h("div", { class: "row", style: { margin: "16px 0" } },
      (S.go = h("button", { class: "btn primary big", type: "button", onClick: run }, icon("zap", 18), "Scan dependencies")),
      h("span", { class: "faint" }, "Only package names and versions are sent to OSV.dev - never your code.")),
    S.results,
  );
}

export function unmount() {
  S?.abort?.abort();
  S = null;
}

function inputCard() {
  S.text = h("textarea", { class: "input area", rows: "8", spellcheck: "false", placeholder: "Paste the contents of package-lock.json, requirements.txt, go.mod, pom.xml, a CycloneDX / SPDX SBOM…" });
  const fileName = h("span", { class: "faint" }, "No file chosen");
  const input = h("input", { type: "file", accept: ACCEPT, hidden: true, onChange: (e) => pick(e.target.files?.[0]) });
  const pick = (file) => {
    if (!file) return;
    const maxMb = S?.ctx?.status?.mode?.limits?.uploadMb ?? 60;
    if (file.size > maxMb * 1048576) return toast(`That file is bigger than ${maxMb} MB.`, "error");
    S.file = file;
    fileName.textContent = `${file.name} · ${(file.size / 1024).toFixed(file.size > 10240 ? 0 : 1)} KB`;
    drop.classList.add("has-file");
  };
  const drop = h("div", { class: "drop", tabindex: "0", role: "button", "aria-label": "Choose a dependency file",
    onClick: () => input.click(),
    onKeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } },
    onDragover: (e) => { e.preventDefault(); drop.classList.add("over"); },
    onDragleave: () => drop.classList.remove("over"),
    onDrop: (e) => { e.preventDefault(); drop.classList.remove("over"); pick(e.dataTransfer?.files?.[0]); } },
    icon("upload", 28),
    h("b", {}, "Drop a lock file or SBOM here, or click to choose"),
    fileName,
    h("div", { class: "row", style: { "justify-content": "center" } },
      ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "Pipfile.lock", "poetry.lock", "pom.xml", "go.mod / go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json / .csproj", "CycloneDX", "SPDX"].map((t) => h("span", { class: "chip" }, t))),
    input);
  const panes = { file: h("div", {}, drop), paste: h("div", { hidden: true }, S.text) };
  const tabs = [["file", "Upload a file", "upload"], ["paste", "Paste contents", "list"]].map(([k, label, ico], i) =>
    h("button", { type: "button", "aria-pressed": String(i === 0), onClick: () => {
      S.mode = k;
      tabs.forEach((b, j) => b.setAttribute("aria-pressed", String(j === i)));
      panes.file.hidden = k !== "file";
      panes.paste.hidden = k !== "paste";
    } }, icon(ico, 15), label));
  return h("section", { class: "card" }, h("div", { class: "seg", style: { "margin-bottom": "14px" } }, tabs), panes.file, panes.paste);
}

const busy = (text) => h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), text));

async function run() {
  S.abort?.abort();
  S.abort = new AbortController();
  S.go.disabled = true;
  S.results.replaceChildren(busy("Reading the file…"));
  try {
    if (S.mode === "file") {
      if (!S.file) throw new Error("Choose a lock file or SBOM first.");
      S.parsed = await uploadFile("/api/sbom/parse", S.file, { signal: S.abort.signal });
      S.source = S.file.name;
    } else {
      if (!S.text.value.trim()) throw new Error("Paste the file contents first.");
      S.parsed = await postJson("/api/sbom/parse-text", { text: S.text.value }, { signal: S.abort.signal });
      S.source = "pasted text";
    }
    if (!S.parsed.packages.length) throw new Error(S.parsed.notes[0] || "No packages with exact versions were found in that file.");
    await scan();
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  } finally {
    if (S) S.go.disabled = false;
  }
}

function parsedNote(p) {
  return h("div", { class: "notice info" }, icon("check"), h("div", {},
    h("b", {}, `${num(p.packages.length)} packages`), ` · ${p.format}${S.source !== "pasted text" ? ` · ${S.source}` : ""} · `,
    Object.entries(p.ecosystems).map(([e, n]) => `${e} ${num(n)}`).join(", "),
    p.truncated ? h("div", { class: "faint" }, `Only the first ${num(p.packages.length)} of ${num(p.total)} are checked.`) : null,
    ...p.notes.map((n) => h("div", { class: "faint small" }, n))));
}

async function scan() {
  S.abort?.abort();
  S.abort = new AbortController();
  const p = S.parsed;
  const note = parsedNote(p);
  S.results.replaceChildren(note, busy(`Checking ${num(p.packages.length)} packages against OSV.dev, CISA KEV, EPSS and exploit databases…`));
  try {
    const d = await postJson("/api/sbom/scan", { packages: p.packages, context: getEnv() }, { signal: S.abort.signal });
    if (!S) return;
    render(d, note);
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(note, h("div", { class: "notice warn" }, icon("alert"), err.message));
  }
}

// a ready-to-run upgrade command for each ecosystem
function command(p) {
  const v = p.upgradeTo;
  if (!v) return null;
  switch (p.ecosystem) {
    case "npm": return `npm install ${p.name}@${v}${p.dev ? " --save-dev" : ""}`;
    case "PyPI": return `pip install "${p.name}>=${v}"`;
    case "Go": return p.name === "stdlib" ? `# upgrade Go to ${v} or later` : `go get ${p.name}@v${v}`;
    case "crates.io": return `cargo update -p ${p.name} --precise ${v}`;
    case "RubyGems": return `bundle update ${p.name}  # to ${v} or later`;
    case "Packagist": return `composer require ${p.name}:^${v}`;
    case "NuGet": return `dotnet add package ${p.name} --version ${v}`;
    case "Maven": return `mvn versions:use-dep-version -Dincludes=${p.name} -DdepVersion=${v} -DforceVersion=true`;
    default: return `# ${p.name} -> ${v}`;
  }
}

function planCard(d) {
  const cmds = d.plan.filter((p) => !p.malicious).map(command).filter(Boolean);
  const copy = h("button", { class: "btn small", type: "button", onClick: async () => {
    try {
      await navigator.clipboard.writeText(cmds.join("\n"));
      toast(`Copied ${cmds.length} upgrade commands`);
    } catch {
      toast("Copy was blocked by the browser.", "error");
    }
  } }, icon("copy", 14), `Copy upgrade commands (${cmds.length})`);
  return h("section", { class: "card" },
    h("h2", { class: "card-title" }, icon("wrench"), "Upgrade plan", h("span", { class: "count" }, `${num(d.plan.length)} packages to fix`)),
    h("div", { class: "row", style: { "margin-bottom": "10px" } }, copy, h("span", { class: "faint small" }, "Each package to the lowest version that fixes every known advisory. Click the arrow on a row for a plain-English explanation. Test before deploying.")),
    h("div", { class: "table-wrap plan-table" }, h("table", {},
      h("thead", {}, h("tr", {}, ["", "Worst", "Package", "In use", "Upgrade to", "Advisories", "Exploited", "Command"].map((t) => h("th", {}, t)))),
      h("tbody", {}, d.plan.flatMap((p) => {
        const [label, tone] = p.malicious ? ["MALWARE", "critical"] : DEC[p.worst] || [p.worst, "none"];
        const detailRow = h("tr", { class: "detail-row", hidden: true }, h("td", { colspan: "8" }, ""));
        const toggle = h("button", { class: "row-toggle", type: "button", "aria-expanded": "false", "aria-label": `Explain ${p.name}`, title: "Explain this package", onClick: () => {
          const open = detailRow.hidden;
          detailRow.hidden = !open;
          toggle.setAttribute("aria-expanded", String(open));
          if (open && !detailRow.dataset.filled) {
            detailRow.dataset.filled = "1";
            detailRow.firstChild.replaceChildren(packageExplain(p, d));
          }
        } }, icon("arrowLeft", 14));
        return [h("tr", {},
          h("td", {}, toggle),
          h("td", {}, h("span", { class: `chip ${tone}` }, label)),
          h("td", {}, h("b", { class: "mono small" }, p.name), h("div", { class: "row-sub" }, `${p.ecosystem}${p.dev ? " · dev only" : ""}`)),
          h("td", { class: "mono small" }, p.version),
          h("td", { class: "mono small" }, p.malicious ? h("b", { class: "late" }, "remove it") : p.upgradeTo ? h("b", { class: "ok-text" }, p.upgradeTo) : h("span", { class: "faint" }, "no fix yet"), p.noFix && p.upgradeTo ? h("div", { class: "row-sub" }, `${p.noFix} without a fix`) : null),
          h("td", {}, num(p.count)),
          h("td", {}, p.kev ? h("span", { class: "chip critical" }, num(p.kev)) : h("span", { class: "faint" }, "-")),
          h("td", { class: "mono small" }, command(p) || "-")), detailRow];
      })))));
}

/* ------------------------------------------------ plain-English explanations */

const rowsOf = (p, d) => d.rows.filter((r) => r.package === p.name && r.version === p.version && r.ecosystem === p.ecosystem);
const ECO_WORDS = { npm: "JavaScript (npm)", PyPI: "Python (PyPI)", Maven: "Java (Maven)", Go: "Go", "crates.io": "Rust (crates.io)", RubyGems: "Ruby (RubyGems)", Packagist: "PHP (Composer)", NuGet: ".NET (NuGet)" };

// one advisory as a short line: id, severity, exploited, fixed-in, and a way to read more
function advisoryLine(r) {
  return h("li", {},
    h("button", { class: "cve-link", type: "button", title: r.id.startsWith("CVE-") ? "Open the full report - see 'How it's exploited'" : "Open on OSV.dev",
      onClick: () => (r.id.startsWith("CVE-") ? S.ctx.navigate(`#/cve/${r.id}`) : window.open(r.url, "_blank", "noopener")) }, r.id),
    " ",
    r.malicious ? h("span", { class: "chip critical" }, "malware") : r.level && r.level !== "none" ? h("span", { class: `chip ${r.level}` }, r.cvss != null ? `${r.cvss.toFixed(1)} ${r.level}` : r.level) : null,
    r.kev ? h("span", { class: "chip critical" }, icon("flame", 12), "attacked now") : null,
    r.ransomware ? h("span", { class: "chip critical" }, icon("lock", 12), "ransomware") : null,
    h("div", { class: "row-sub" }, r.title || "No summary", r.fixed ? ` · fixed in ${r.fixed}` : " · no fix yet"));
}

function packageExplain(p, d) {
  const rows = rowsOf(p, d);
  const kev = rows.filter((r) => r.kev);
  const eco = ECO_WORDS[p.ecosystem] || p.ecosystem;
  const what = p.malicious
    ? `${p.name} ${p.version} is malware: someone published this version on purpose to harm the people who install it. It is not a mistake that an upgrade fixes.`
    : `${p.name} is a ready-made ${eco} package your app uses - like a part a car maker buys instead of building it. Your app has version ${p.version}. ${rows.length} security notice${rows.length === 1 ? "" : "s"} (advisories) say this version has known bugs.`;
  const risk = p.malicious
    ? "Anyone who installed it may already be affected: the harmful code runs during install or when the app starts."
    : kev.length
      ? `${kev.length} of these bug${kev.length === 1 ? " is" : "s are"} being used by real attackers right now (on CISA's KEV list). Attackers send specially made input to the app - a web request, a login name, a file - that the old version handles wrongly, and that lets them run their own code, read data or crash the app. Click a red id below and read "How it's exploited" for the exact steps.`
      : "None of these bugs is known to be used in real attacks yet, so this can go in the normal patch cycle - but attackers often start using bugs later.";
  const todo = p.malicious
    ? "Remove the package, rebuild the app, change passwords and keys on every machine that installed it, and check how it got in."
    : p.upgradeTo
      ? `Upgrade ${p.name} from ${p.version} to ${p.upgradeTo} or later${p.ecosystem === "Maven" ? " (in pom.xml, or with the command shown)" : ""}, test the app, release it, then scan again.${p.noFix ? ` ${p.noFix} notice${p.noFix === 1 ? " has" : "s have"} no fix yet - watch for one.` : ""}`
      : "No fixed version exists yet. Limit who can reach this part of the app, watch the advisories, and upgrade as soon as a fix is out.";
  return h("div", { class: "explain" },
    h("div", { class: "explain-grid" },
      h("div", {}, h("h3", {}, icon("package", 15), "What it is"), h("p", {}, what)),
      h("div", {}, h("h3", {}, icon("flame", 15), "The risk"), h("p", {}, risk)),
      h("div", {}, h("h3", {}, icon("wrench", 15), "What to do"), h("p", {}, todo))),
    h("h3", {}, `Its ${rows.length} advisories${kev.length ? " - attacked ones first" : ""}`),
    h("ul", { class: "explain-list" }, [...kev, ...rows.filter((r) => !r.kev)].slice(0, 40).map(advisoryLine)),
    rows.length > 40 ? h("p", { class: "faint small" }, `…and ${rows.length - 40} more in "Every advisory, ranked" below.`) : null);
}

// what each box means, plus what it found in this scan
function tileExplain(key, d) {
  const vuln = new Set(d.plan.map((p) => `${p.ecosystem}|${p.name}|${p.version}`));
  const kev = d.rows.filter((r) => r.kev);
  const pkgChip = (p) => h("span", { class: `chip ${vuln.has(`${p.ecosystem}|${p.name}|${p.version}`) ? "high" : "ok"}` }, `${p.name} ${p.version}`);
  const T = {
    checked: ["Packages checked",
      "A package is a ready-made piece of code that developers add to an app instead of writing it themselves - like the brakes or tyres a car maker buys from other companies. Your file lists the packages and their exact versions. VulnIntel checked each one against OSV.dev, the free open-source vulnerability database.",
      h("div", { class: "row" }, (S.parsed?.packages || []).slice(0, 60).map(pkgChip)),
      "Orange = has known bugs, green = no known bugs today."],
    vulnerable: ["Vulnerable packages",
      "A vulnerable package is one whose version has a known security bug - like a car part with a recall notice. It does not mean you were attacked; it means an attacker could use the bug. Click the arrow next to a package in the Upgrade plan to see its bugs and what to do.",
      h("ul", { class: "explain-list" }, d.plan.map((p) => h("li", {}, h("b", { class: "mono small" }, `${p.name} ${p.version}`), " → ", p.malicious ? h("b", { class: "late" }, "remove it (malware)") : p.upgradeTo ? h("b", { class: "ok-text" }, `upgrade to ${p.upgradeTo}`) : "no fix yet", h("span", { class: "faint" }, ` · ${p.count} advisories${p.kev ? `, ${p.kev} attacked now` : ""}`)))),
      null],
    advisories: ["Advisories",
      "An advisory is an official security notice - the recall letter: which package, which versions are faulty, and which version fixes it. Different databases publish them: CVE (the worldwide id), GHSA (GitHub), GO (the Go team), PYSEC (Python), RUSTSEC (Rust). One bug can have several ids; VulnIntel merges those into one line.",
      h("ul", { class: "explain-list" }, d.plan.map((p) => h("li", {}, h("b", { class: "mono small" }, p.name), h("span", { class: "faint" }, ` · ${p.count} advisories`)))),
      "Every advisory is listed in \"Every advisory, ranked\" at the bottom of the page."],
    kev: ["Exploited (CISA KEV)",
      "Exploited means criminals are using this bug in real attacks right now. The US government agency CISA keeps the official list, called KEV (Known Exploited Vulnerabilities). These are the ones to fix first - usually within days. Click an id to open its full report and read \"How it's exploited\": the attack step by step and how to stop it.",
      kev.length ? h("ul", { class: "explain-list" }, kev.map(advisoryLine)) : h("p", { class: "ok-text" }, "None of the bugs found is on CISA's exploited list today."),
      null],
    malicious: ["Malicious",
      "A malicious package is malware disguised as a normal package - a fake part made to cause harm on purpose, for example to steal passwords or crypto wallets. Upgrading does not help: it must be removed, and machines that installed it must be checked.",
      d.malicious ? h("ul", { class: "explain-list" }, d.rows.filter((r) => r.malicious).map(advisoryLine)) : h("p", { class: "ok-text" }, "No malicious package was found in this file."),
      null],
  };
  const [title, text, found, foot] = T[key];
  return h("div", { class: "explain card" },
    h("h3", {}, icon("info", 16), `What "${title}" means`),
    h("p", {}, text),
    h("h3", {}, "In this scan"),
    found,
    foot ? h("p", { class: "faint small" }, foot) : null);
}

function render(d, note) {
  const c = { kev: d.rows.filter((r) => r.kev).length };
  const explainBox = h("div", { hidden: true });
  const tiles = [];
  const tile = (key, label, n, tone, sub) => {
    const b = h("button", { class: `stat ${tone}`, type: "button", "aria-pressed": "false", title: "Click to see what this means", onClick: () => {
      const on = b.getAttribute("aria-pressed") !== "true";
      tiles.forEach((t) => t.setAttribute("aria-pressed", "false"));
      b.setAttribute("aria-pressed", String(on));
      explainBox.hidden = !on;
      if (on) explainBox.replaceChildren(tileExplain(key, d));
    } }, h("span", { class: "num" }, num(n)), h("span", { class: "lab" }, label), sub ? h("span", { class: "faint small" }, sub) : null, h("span", { class: "stat-hint" }, icon("info", 12), "What is this?"));
    tiles.push(b);
    return b;
  };
  put(S.results,
    note,
    ...d.notes.map((n) => h("div", { class: "notice warn" }, icon("alert"), n)),
    d.malicious ? h("div", { class: "verdict active" }, h("div", { class: "v-icon" }, icon("bug", 22)), h("div", {},
      h("h2", {}, `${d.malicious} malicious package${d.malicious === 1 ? "" : "s"} found`),
      h("p", {}, "OSV lists these exact versions as malware - the package itself is harmful, not just buggy. Remove them, rotate secrets on machines that installed them, and find out how they got in."))) : null,
    !d.rows.length ? h("div", { class: "verdict none" }, h("div", { class: "v-icon" }, icon("check", 22)), h("div", {}, h("h2", {}, "No known vulnerabilities"), h("p", {}, "OSV.dev lists no vulnerability for these package versions today."))) : null,
    h("div", { class: "stats" },
      tile("checked", "Packages checked", d.checked, "info"),
      tile("vulnerable", "Vulnerable packages", d.vulnerablePackages, d.vulnerablePackages ? "high" : "none"),
      tile("advisories", "Advisories", d.advisories, "none", "GHSA / PYSEC / GO / RUSTSEC / CVE"),
      tile("kev", "Exploited (CISA KEV)", c.kev, c.kev ? "critical" : "none"),
      tile("malicious", "Malicious", d.malicious, d.malicious ? "critical" : "none")),
    explainBox,
    d.plan.length ? planCard(d) : null,
    d.rows.length ? h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("filter"), "Every advisory, ranked", h("span", { class: "count" }, num(d.rows.length))),
      rankedList(d.rows, {
        extra: [{
          label: "Package",
          cell: (r) => h("div", {}, h("span", { class: "mono small" }, `${r.package}@${r.version}`), h("div", { class: "row-sub" }, r.malicious ? "remove - malware" : r.fixed ? `fixed in ${r.fixed}` : "no fix yet")),
          csv: (r) => `${r.ecosystem}:${r.package}@${r.version}${r.fixed ? ` -> ${r.fixed}` : ""}`,
        }],
        onOpen: (id) => (id.startsWith("CVE-") ? S.ctx.navigate(`#/cve/${id}`) : window.open(`https://osv.dev/vulnerability/${encodeURIComponent(id)}`, "_blank", "noopener")),
        toast,
        csvName: `VulnIntel-SBOM-${new Date().toISOString().slice(0, 10)}.csv`,
        detail: (r) => h("div", { class: "detail-grid" },
          h("div", {}, h("b", {}, "Advisory ids: "), r.aliases.join(", ")),
          h("div", {}, h("b", {}, "Package: "), `${r.ecosystem} ${r.package} ${r.version}${r.dev ? " (dev dependency)" : ""}`),
          h("div", {}, ext(r.url, "Open on OSV.dev"))),
        onPdf: async () => {
          try {
            const name = await download("/api/sbom/pdf", "VulnIntel-SBOM.pdf", { packages: S.parsed.packages, context: getEnv(), source: S.source, format: S.parsed.format });
            toast(`Saved ${name} to your Downloads folder`);
          } catch (err) {
            toast(err.message, "error");
          }
        },
      })) : null,
  );
}
