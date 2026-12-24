# VulnIntel - Vulnerability Intelligence

**Live demo:** https://vulnintel-yfav.onrender.com (free plan - the first visit after a quiet spell takes about a minute to wake up).

A vulnerability-intelligence tool. Type a CVE and get one report with:

- **Severity**: CVSS score and a plain-words attack profile ("Attack from: Network").
- **Exploitation**: CISA KEV status, ransomware use, CISA SSVC, and the EPSS attack chance with a 30-day trend.
- **How it's exploited**: the attack chain step by step (what the attacker does next to how to stop it), likely MITRE ATT&CK techniques, a timeline (made public -> exploited -> deadline) and researcher write-ups.
- **Exploit & proof-of-concept**: an exploit-maturity ladder (details public -> PoC -> ready-made tool -> exploited -> ransomware) and every known exploit, PoC and scanner check with its type, source, reliability and date. Only links and metadata are shown; exploit code is never downloaded.
- **Remediation**: a step-by-step action plan, affected and fixed versions, the vendor's solution and workarounds, and open-source package fixes.
- **Vendor and official advisories**: vendor PSIRT pages, CISA and CERT pages, and GitHub advisories.
- **Threat actors**: MITRE ATT&CK groups, campaigns and malware known to use the CVE, with how they used it.
- **Detection rules**: Suricata / Snort network rules (ET Open), Sigma log rules (SigmaHQ) and the Nuclei check - with a Copy button.
- **Related CVEs**: other exploited CVEs in the same product, and the newest CVEs for it.
- **Download PDF** and **Copy ticket text**.

**Don't know the number? Type the name.** The same box finds CVEs by famous nickname (Log4Shell, ProxyLogon - 49 names), by exact or partial official CISA KEV name, by hacker group (APT29, Cozy Bear, G0016 - MITRE ATT&CK) or by any keywords (NVD). Exploited CVEs are listed first.

More screens for vulnerability analysts (every one has a PDF, and list screens have an Excel/CSV export):

- **Triage**: paste CVEs (or any text) or upload a Nessus / OpenVAS / Qualys / any CSV scan. Every CVE gets a CISA SSVC decision (Act / Attend / Track* / Track) for *your* environment and a fix-by date.
- **Product check**: pick a product from NVD's dictionary and type your version: every CVE whose version range really includes it (false positives filtered out), exploited first, and the version to upgrade to.
- **Patch Tuesday**: Microsoft's monthly updates - zero-days first, charts of what was patched, the KBs to install, every CVE ranked.
- **Early warning**: CVEs whose EPSS exploit chance jumped this week (all ~430,000 compared), and CISA KEV trends.
- **SBOM scan**: upload a lock file or SBOM (npm, PyPI, Maven, Go, Cargo, RubyGems, Composer, NuGet, CycloneDX, SPDX). Malicious packages first, an upgrade plan with ready-to-copy commands. Only package names and versions are sent to OSV.dev.
- **Exposure check**: public IPs, /24 ranges or domains -> open ports, risky services, end-of-life software and CVEs that Shodan has already seen. Nothing is scanned; only check addresses you own or are authorised to assess.

The **Today's News** screen shows newly exploited CVEs (CISA KEV), zero-days, exploited vulnerabilities, ransomware, breaches and vendor advisories from 12 free feeds. You can filter it and download it as a PDF briefing.

Runs on your own laptop only, at http://localhost:4000. It uses free public data, has no login, no database, and saves nothing to disk.

## Start

Double-click **`start-vulnintel.cmd`**. The browser opens by itself.
Or in a terminal: `npm install` once, then `npm start`.
To stop it, press Ctrl+C in the VulnIntel window.

Health check: `npm run selftest`

## Optional settings (`.env`)

Copy `.env.example` to `.env`:

- `NVD_API_KEY` is a free key from NVD. It makes related-CVE searches faster. Without it, VulnIntel stays inside NVD's free limit of 5 calls per 30 seconds.
- `GITHUB_TOKEN` is optional. It raises the GitHub Advisory limit.
- `PORT` is the port to use. The default is 4000.

## Data sources (all free)

| Source | Used for |
|---|---|
| NVD (NIST) CVE API 2.0 | details, CVSS, affected products (CPE), tagged references, related CVEs |
| CVE.org (MITRE) | vendor text: affected / fixed versions, solutions, workarounds, CISA SSVC |
| CISA KEV | exploited in the wild, due date, required action, ransomware use |
| FIRST EPSS | probability of exploitation in 30 days + trend |
| GitHub Advisory Database | open-source package fixes |
| OSV.dev | open-source package fixes |
| Metasploit module list (Rapid7) | ready-made attack / scanner modules, reliability rank (metadata only) |
| Exploit-DB index (OffSec) | public proof-of-concepts: type, platform, date, verified (index only) |
| Nuclei templates (ProjectDiscovery) | free scanner checks to test your own systems |
| MITRE ATT&CK (enterprise) | threat groups, campaigns and malware using a CVE |
| ET Open rules (Proofpoint) | Suricata / Snort network detection rules |
| SigmaHQ rules | Sigma log detection rules |
| NVD CPE dictionary | product search and version matching (Product check) |
| Microsoft MSRC (CVRF API) | Patch Tuesday: severity, exploited / disclosed, KBs |
| FIRST EPSS daily files | Early warning: this week's biggest risers |
| OSV.dev batch API | SBOM scan: vulnerable package versions, malicious packages |
| Shodan InternetDB | Exposure check: ports, tags, software and CVEs already seen on public IPs |
| `config/news-sources.json` | 12 RSS / Atom feeds (CISA, vendors, news, research) |

## Run it as a public website (Render)

The same code runs as a public website when the setting `PUBLIC_MODE=1` is on. `render.yaml` sets this up on Render's free plan (see `DEPLOY-PLAN.md`). In public mode:

- it answers only on its own web address (Render sets it; add more with `PUBLIC_HOSTS`);
- fair-use limits per visitor: 300 calls per 10 minutes, 150 reports / scans / PDFs per hour, 10 exposure checks per hour - and at most 4 heavy jobs run at once;
- uploads up to 5 MB;
- Exposure check needs an "I am authorised" tick, takes at most 16 addresses (/28) and 3 domains - or set `EXPOSURE_CHECK=off`;
- keys such as `NVD_API_KEY` are typed into Render's settings, never into GitHub.

Without `PUBLIC_MODE` nothing changes: it answers only on this computer, with the larger limits.

## Add things later

- **A news feed**: add a block to `config/news-sources.json`, then click Refresh. No restart is needed.
- **A new feature** (for example a watch list, a KEV explorer or an EPSS top list):
  1. `server/features/<id>/index.js` exports `{ id, title, icon, order, description, register(app) }`.
  2. `public/js/features/<id>.js` exports `mount(el, ctx, route)`, plus optional `update(route)` and `unmount()`.
  3. Add it to `server/features/index.js`. The menu updates by itself.
- **A new data source**: add one file in `server/sources/` that calls `registerSource(...)` and uses `fetchJson` / `fetchText`. It then shows up in Source status.

## Folder map

```
config/            news feed list
server/index.js    web server (127.0.0.1 only, strict security headers)
server/lib/        fetch with timeouts, memory cache, rate limiter, text helpers
server/sources/    one file per data source
server/features/   cve/ (report, related, PDF), news/ (feeds, tags, PDF)
server/pdf/kit.js  shared PDF layout
public/            the screen: index.html, css/app.css, js/app.js, js/features/*
scripts/selftest.js
```

## Security notes

- The server listens only on 127.0.0.1 and answers only to `localhost`, which blocks DNS-rebinding tricks.
- A Content-Security-Policy blocks outside scripts. All outside text is inserted as text, never as HTML, and only http(s) links are allowed.
- Every outside call has a timeout and a size limit. Feed XML is parsed with DTDs removed.
- API keys are read from `.env` and never printed or sent anywhere except to their own service.
