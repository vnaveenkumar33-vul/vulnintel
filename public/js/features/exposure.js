// Internet exposure check screen: public IPs / /24 ranges / domains ->
// what Shodan already sees (ports, risky services, tags, CVEs by version).

import { ext, h, icon, put, toast } from "../lib/dom.js";
import { download, getJson, postJson } from "../lib/api.js";
import { num } from "../lib/format.js";
import { DEC, envPanel, getEnv, rankedList } from "../lib/rows.js";

let S = null;

export function mount(root, ctx) {
  S = { root, ctx, abort: null, last: "" };
  S.text = h("textarea", { class: "input area", rows: "5", spellcheck: "false", "data-autofocus": "", placeholder: "203.0.113.10\n198.51.100.0/28\nvpn.yourcompany.com\n\nIP addresses, ranges up to /24 (256 addresses) or domain names - one per line or comma-separated." });
  S.results = h("div");
  root.replaceChildren(
    h("div", { class: "page-head" },
      h("h1", {}, "Internet exposure check"),
      h("p", {}, "See what attackers can already see on your public addresses: open ports, risky services, end-of-life software and CVEs - exploited ones first.")),
    h("div", { class: "notice warn" }, icon("lock"), h("div", {},
      h("b", {}, "Only check addresses you own or are authorised to assess. "),
      "VulnIntel does not scan anything: it reads Shodan's free InternetDB (data Shodan's own scans already collected). Each IP you enter is sent to internetdb.shodan.io; domains are looked up in normal DNS. Private and reserved addresses are refused.")),
    h("section", { class: "card" }, S.text,
      h("div", { class: "row", style: { "margin-top": "12px" } },
        (S.go = h("button", { class: "btn primary big", type: "button", onClick: () => run() }, icon("globe", 18), "Check exposure")),
        (S.limitText = h("span", { class: "faint" }, "Up to 256 addresses and 30 domains per check.")))),
    envPanel(() => { if (S?.last) run(S.last); }),
    S.results,
  );
  applyMode(ctx);
}

// On the public website: smaller limits, an "I am authorised" box - or the check is off.
async function applyMode(ctx) {
  let st = ctx.status;
  if (!st) st = await getJson("/api/status").catch(() => null);
  const m = st?.mode;
  if (!S || !m?.public) return;
  const L = m.limits;
  if (L.exposure === "off") {
    S.go.disabled = true;
    S.text.disabled = true;
    S.limitText.textContent = "Exposure check is turned off on this public website. Download VulnIntel and run it on your own computer to use it.";
    return;
  }
  S.text.placeholder = S.text.placeholder.replace("ranges up to /24 (256 addresses)", `ranges up to /${32 - Math.log2(L.exposureMaxIps)} (${L.exposureMaxIps} addresses)`);
  S.limitText.textContent = `Public website: up to ${L.exposureMaxIps} addresses (a /${32 - Math.log2(L.exposureMaxIps)} range) and ${L.exposureMaxDomains} domains per check.`;
  S.authorised = h("input", { type: "checkbox", id: "exp-auth" });
  S.go.parentNode.before(h("label", { class: "row auth-check", for: "exp-auth" }, S.authorised,
    h("span", {}, "I own these addresses, or I am authorised to check them.")));
}

// public website: the server needs the confirmation; locally it is not asked
const authorisedFlag = () => (S?.authorised ? { authorised: S.authorised.checked } : {});

export function unmount() {
  S?.abort?.abort();
  S = null;
}

async function run(again) {
  const targets = again || S.text.value.trim();
  if (!targets) return toast("Type at least one IP address or domain.", "error");
  if (S.authorised && !S.authorised.checked) return toast("Please tick the box to confirm you may check these addresses.", "error");
  S.abort?.abort();
  S.abort = new AbortController();
  S.go.disabled = true;
  S.results.replaceChildren(h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spinner" }), "Looking up each address in Shodan InternetDB, then checking every CVE against CISA KEV, EPSS and exploit databases…")));
  try {
    const d = await postJson("/api/exposure/check", { targets, context: getEnv(), ...authorisedFlag() }, { signal: S.abort.signal });
    if (!S) return;
    S.last = targets;
    render(d, targets);
  } catch (err) {
    if (err.name === "AbortError" || !S) return;
    S.results.replaceChildren(h("div", { class: "notice warn" }, icon("alert"), err.message));
  } finally {
    if (S) S.go.disabled = false;
  }
}

const TONE_CHIP = { critical: "critical", high: "high", medium: "medium", info: "info" };

function hostCard(hst) {
  const [label, tone] = hst.worst ? DEC[hst.worst] : [null, null];
  return h("tr", {},
    h("td", {}, ext(`https://www.shodan.io/host/${hst.ip}`, hst.ip, "mono"), hst.from !== hst.ip ? h("div", { class: "row-sub" }, `from ${hst.from}`) : null, hst.hostnames.length ? h("div", { class: "row-sub" }, hst.hostnames.slice(0, 2).join(", ")) : null),
    h("td", {}, hst.seen
      ? h("div", { class: "row", style: { gap: "4px" } }, hst.ports.length ? hst.ports.map((p) => h("span", { class: `chip ${hst.risky.some((r) => r.port === p) ? "high" : ""}`, title: hst.risky.find((r) => r.port === p)?.why || "" }, String(p))) : h("span", { class: "faint" }, "none"))
      : h("span", { class: "faint" }, hst.failed ? "check failed - try again" : "Shodan has no data (nothing seen, or blocked)")),
    h("td", {}, h("div", { class: "row", style: { gap: "4px" } },
      hst.risky.map((r) => h("span", { class: "chip high", title: r.why }, r.name)),
      hst.flags.map((f) => h("span", { class: `chip ${TONE_CHIP[f.tone] || ""}`, title: f.why }, f.tag)),
      !hst.risky.length && !hst.flags.length ? h("span", { class: "faint" }, "-") : null),
      hst.software.length ? h("div", { class: "row-sub", title: hst.software.join(", ") }, hst.software.slice(0, 3).join(" · ")) : null),
    h("td", {}, num(hst.cveCount), hst.kev ? h("div", {}, h("span", { class: "chip critical" }, `${hst.kev} KEV`)) : null),
    h("td", {}, label ? h("span", { class: `chip ${tone}` }, label) : h("span", { class: "faint" }, "-")));
}

function render(d, targets) {
  const kev = d.rows.filter((r) => r.kev).length;
  const tile = (lab, n, tone, sub) => h("div", { class: `stat ${tone}` }, h("span", { class: "num" }, num(n)), h("span", { class: "lab" }, lab), sub ? h("span", { class: "faint small" }, sub) : null);
  const crit = d.hosts.filter((x) => x.flags.some((f) => f.tone === "critical"));
  put(S.results,
    ...d.notes.map((n) => h("div", { class: "notice warn" }, icon("alert"), n)),
    d.skipped.length ? h("details", { class: "card more-card" }, h("summary", {}, icon("info", 16), `Skipped ${d.skipped.length}`), h("ul", {}, d.skipped.map((s) => h("li", { class: "small" }, s)))) : null,
    crit.length ? h("div", { class: "verdict active" }, h("div", { class: "v-icon" }, icon("alert", 22)), h("div", {},
      h("h2", {}, `${crit.length} address${crit.length === 1 ? "" : "es"} may be compromised`),
      h("p", {}, `${crit.map((x) => x.ip).join(", ")} - Shodan tagged ${crit.length === 1 ? "it" : "them"} as compromised, malware, C2 or DoublePulsar. Treat this as an incident: isolate and investigate.`))) : null,
    h("div", { class: "stats" },
      tile("Addresses checked", d.checked, "info", `${num(d.seen)} seen by Shodan`),
      tile("Open ports", d.openPorts, "none"),
      tile("Risky services", d.risky, d.risky ? "high" : "none", "RDP, SMB, databases…"),
      tile("CVEs by version", d.rows.length, "none", "from software banners"),
      tile("Exploited (KEV)", kev, kev ? "critical" : "none")),
    h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("globe"), "Addresses", h("span", { class: "count" }, num(d.hosts.length))),
      h("div", { class: "table-wrap viz-table" }, h("table", {},
        h("thead", {}, h("tr", {}, ["IP", "Open ports", "Risky services / tags", "CVEs", "Worst"].map((t) => h("th", {}, t)))),
        h("tbody", {}, d.hosts.map(hostCard))))),
    d.rows.length ? h("section", { class: "card" },
      h("h2", { class: "card-title" }, icon("filter"), "CVEs by software version, ranked", h("span", { class: "count" }, num(d.rows.length))),
      h("p", { class: "faint small" }, "Matched from version banners, so some may already be fixed by a backported patch - confirm on the host. Treated as internet-facing (fix-by times halved for Act / Attend)."),
      rankedList(d.rows, {
        extra: [{
          label: "Hosts",
          cell: (r) => h("span", { title: r.hosts.slice(0, 20).join(", ") }, h("b", {}, num(r.hostCount)), h("div", { class: "row-sub" }, r.hosts[0] || "")),
          csv: (r) => r.hosts.join(" "),
        }],
        onOpen: (id) => S.ctx.navigate(`#/cve/${id}`),
        toast,
        csvName: `VulnIntel-Exposure-${new Date().toISOString().slice(0, 10)}.csv`,
        onPdf: async () => {
          try {
            const name = await download("/api/exposure/pdf", "VulnIntel-Exposure.pdf", { targets, context: getEnv(), ...authorisedFlag() });
            toast(`Saved ${name} to your Downloads folder`);
          } catch (err) {
            toast(err.message, "error");
          }
        },
      })) : null,
  );
}
