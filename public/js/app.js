// VulnIntel screen shell: builds the menu from the server's feature list,
// loads each feature's screen on demand (#/<feature>/...), shows source status.

import { h, icon, toast } from "./lib/dom.js";
import { getJson } from "./lib/api.js";
import { fmtDate, num, timeAgo } from "./lib/format.js";

const view = document.getElementById("view");
const nav = document.getElementById("nav");
const pulseBtn = document.getElementById("pulse");
const dialog = document.getElementById("sources");

let features = [];
let active = null;
let routeToken = 0;

const ctx = {
  navigate(hash) {
    if (location.hash === hash) route();
    else location.hash = hash;
  },
  replace(hash) {
    history.replaceState(null, "", hash);
  },
  toast,
  status: null,
};

function parseRoute() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [pathPart, queryPart = ""] = raw.split("?");
  const parts = pathPart.split("/").filter(Boolean).map((p) => {
    try {
      return decodeURIComponent(p);
    } catch {
      return p;
    }
  });
  const first = parts[0];
  const known = features.some((f) => f.id === first);
  return { id: known ? first : features[0]?.id, parts: known ? parts.slice(1) : [], query: new URLSearchParams(queryPart) };
}

async function route() {
  const r = parseRoute();
  const token = ++routeToken;
  const f = features.find((x) => x.id === r.id);
  if (!f) return;
  for (const a of nav.querySelectorAll("a")) {
    if (a.dataset.id === f.id) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (active?.id === f.id) {
    active.mod.update?.(r);
    return;
  }
  active?.mod.unmount?.();
  active = null;
  view.replaceChildren(h("div", { class: "skel", style: { height: "220px" } }));
  try {
    const mod = await import(`./features/${f.id}.js`);
    if (token !== routeToken) return;
    view.replaceChildren();
    active = { id: f.id, mod };
    document.title = `${f.title} · VulnIntel`;
    mod.mount(view, ctx, r);
  } catch (err) {
    view.replaceChildren(h("div", { class: "notice danger" }, icon("alert"), h("div", {}, `Couldn't open ${f.title}: ${err.message}`)));
  }
}

/* ------------------------------------------------------ source status */

async function refreshStatus() {
  try {
    const s = await getJson("/api/status");
    ctx.status = s;
    const footer = document.getElementById("footer-mode");
    if (footer) footer.textContent = s.mode?.public ? "Free public demo with fair-use limits. Nothing you enter is saved." : "Runs on this computer only. Nothing is saved.";
    const failing = s.sources.filter((x) => x.ok === false).length;
    pulseBtn.className = `pulse ${!s.kev ? "bad" : failing ? "warn" : "ok"}`;
    const text = pulseBtn.querySelector(".pulse-text");
    text.replaceChildren(
      ...(s.kev
        ? ["CISA KEV ", h("b", {}, num(s.kev.count)), ` · +${s.kev.addedLast7} this week`]
        : ["KEV list unavailable"]),
    );
    pulseBtn.title = failing ? `${failing} source(s) had a problem - click for details` : "All sources answered - click for details";
  } catch {
    pulseBtn.className = "pulse bad";
    pulseBtn.querySelector(".pulse-text").textContent = "Server not reachable";
  }
}

function openStatus() {
  const s = ctx.status;
  const rows = (s?.sources || []).map((x) =>
    h("tr", {},
      h("td", {}, h("span", { class: `status-dot ${x.ok === true ? "ok" : x.ok === false ? "bad" : ""}` })),
      h("td", {}, x.home ? h("a", { href: x.home, target: "_blank", rel: "noopener noreferrer" }, x.name) : x.name),
      h("td", { class: "faint" },
        x.ok === null ? "Not used yet" : x.ok ? `OK · ${timeAgo(x.lastOkAt)}` : `Problem: ${x.lastError} · ${timeAgo(x.lastErrorAt)}`),
    ),
  );
  dialog.replaceChildren(
    h("div", { class: "dialog-head" },
      icon("database", 20),
      h("h2", { id: "sources-title" }, "Source status"),
      h("button", { class: "btn small ghost", type: "button", onClick: () => dialog.close(), "aria-label": "Close" }, icon("x", 16)),
    ),
    h("div", { class: "dialog-body stack" },
      s?.kev
        ? h("div", { class: "notice info" }, icon("flame"), h("div", {},
            h("b", {}, `CISA KEV catalog ${s.kev.catalogVersion}`),
            h("div", { class: "faint" }, `${num(s.kev.count)} exploited CVEs · last addition ${fmtDate(s.kev.latestDateAdded)} · ${s.kev.addedLast7} added in the last 7 days`)))
        : h("div", { class: "notice danger" }, icon("alert"), "The CISA KEV list could not be loaded. Check the internet connection."),
      h("div", { class: "notice" }, icon("info"), h("div", { class: "faint" },
        s?.nvdKey
          ? "NVD API key found - fast lookups."
          : s?.mode?.public
            ? "No NVD API key on this server - related-CVE searches are slower."
            : "No NVD API key - VulnIntel stays inside NVD's free limit (5 calls per 30 seconds). A free key from nvd.nist.gov makes related-CVE searches faster (put NVD_API_KEY in the .env file).")),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, ""), h("th", {}, "Source"), h("th", {}, "Last result"))), h("tbody", {}, rows))),
      h("p", { class: "faint" }, "Sources show a result after their first use in this session. Status is kept in memory only."),
    ),
  );
  dialog.showModal();
}

pulseBtn.addEventListener("click", async () => {
  await refreshStatus();
  openStatus();
});
dialog.addEventListener("click", (e) => {
  if (e.target === dialog) dialog.close();
});

/* -------------------------------------------------------------- start */

document.addEventListener("keydown", (e) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "")) return;
  const field = view.querySelector("[data-autofocus]");
  if (field) {
    e.preventDefault();
    field.focus();
    field.select?.();
  }
});

async function start() {
  try {
    features = (await getJson("/api/features")).filter((f) => /^[a-z0-9-]+$/.test(f.id));
  } catch {
    view.replaceChildren(h("div", { class: "notice danger" }, icon("alert"), "VulnIntel's server is not answering. Start it with start-vulnintel.cmd (or npm start) and reload."));
    return;
  }
  nav.replaceChildren(...features.map((f) => h("a", { href: `#/${f.id}`, "data-id": f.id, title: f.description }, icon(f.icon, 17), f.title)));
  window.addEventListener("hashchange", route);
  route();
  refreshStatus();
  setInterval(refreshStatus, 5 * 60 * 1000);
}

start();
