// "How it's exploited": the attack story of one CVE, built automatically
// from its own data (CVSS vector, weakness type, CISA KEV / SSVC, exploit
// databases). Explains HOW the attack works and HOW TO STOP each step.
// It never contains exploit code or attack commands.

/* ------------------------------------------------- weakness -> mechanism */

const MECH = [
  { key: "cmd", cwes: [77, 78, 88], re: /command injection|execute (arbitrary )?(os |system )?commands/, label: "Command injection",
    what: "Sends input that the product passes on to the operating system as a command, so the attacker's own commands run.",
    stop: "Patch. Until then, vendor IPS / WAF signatures can block the known attack requests." },
  { key: "code", cwes: [94, 95, 917, 1336, 913], re: /code injection|expression language|template injection|jndi/, label: "Code / expression injection",
    what: "Gets the application to evaluate attacker-supplied code or expressions (for example a lookup string or a template), which runs code on the server.",
    stop: "Patch. WAF rules for the known pattern; block outbound connections from servers that don't need them." },
  { key: "deser", cwes: [502], re: /deserializ/, label: "Unsafe deserialization",
    what: "Sends a crafted data object that the application unpacks without checking, which makes it run the attacker's code.",
    stop: "Patch the product / library. Don't accept serialized objects from untrusted sources." },
  { key: "upload", cwes: [434], re: /unrestricted (file )?upload|upload (of )?(arbitrary|malicious) files?/, label: "Dangerous file upload",
    what: "Uploads a file (for example a web shell) that the server stores and then runs.",
    stop: "Patch. Block executable uploads; watch web folders for new script files." },
  { key: "sqli", cwes: [89, 564, 943], re: /sql injection/, label: "SQL injection",
    what: "Sends input that changes the application's database query, so the attacker can read or change data (sometimes even run commands).",
    stop: "Patch. WAF SQL-injection rules; give the app's database account minimum rights." },
  { key: "auth", cwes: [287, 288, 290, 294, 302, 303, 304, 305, 306, 307, 639, 862, 863, 285, 284, 425, 1390], re: /authentication bypass|bypass(es)? authentication|authori[sz]ation bypass|missing authentication/, label: "Authentication / authorization bypass",
    what: "Skips the login or permission check, so the attacker can use functions meant only for logged-in users or administrators.",
    stop: "Patch. Keep management interfaces off the internet (VPN / allow-list only)." },
  { key: "path", cwes: [22, 23, 24, 35, 36, 59, 73], re: /path traversal|directory traversal/, label: "Path traversal",
    what: "Uses specially built file paths (like ../) to read or write files outside the folder it should be limited to.",
    stop: "Patch. WAF rules for traversal patterns; run the service with minimum file permissions." },
  { key: "mem", cwes: [119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 131, 190, 191, 415, 416, 476, 680, 787, 788, 805, 822, 823, 824, 825, 843, 908], re: /buffer overflow|out-of-bounds|use[- ]after[- ]free|memory corruption|heap overflow|type confusion/, label: "Memory corruption",
    what: "Sends malformed data that corrupts the program's memory. That can crash it or, in skilled hands, let the attacker run code.",
    stop: "Patch. Keep exploit protections on (ASLR / DEP); EDR can catch the follow-up activity." },
  { key: "ssrf", cwes: [918], re: /server-side request forgery|\bssrf\b/, label: "Server-side request forgery (SSRF)",
    what: "Makes the server send requests for the attacker, often to internal systems or cloud metadata that should not be reachable from outside.",
    stop: "Patch. Stop servers reaching internal metadata / admin addresses; filter outbound traffic." },
  { key: "xxe", cwes: [611, 776, 827], re: /xml external entit|\bxxe\b/, label: "XML external entity (XXE)",
    what: "Sends XML that makes the server read local files or contact internal addresses.",
    stop: "Patch. Turn off external entities in XML parsers." },
  { key: "xss", cwes: [79, 80, 83, 87], re: /cross[- ]site scripting|\bxss\b/, label: "Cross-site scripting (XSS)",
    what: "Gets a malicious script into a page another user opens, so it runs in their browser and can steal their session.",
    stop: "Patch. Content-Security-Policy; warn users about suspicious links." },
  { key: "csrf", cwes: [352], re: /cross[- ]site request forgery|\bcsrf\b/, label: "Cross-site request forgery (CSRF)",
    what: "Tricks a logged-in user's browser into sending an action the user never intended.",
    stop: "Patch. SameSite cookies; ask for the password again before sensitive actions." },
  { key: "creds", cwes: [798, 259, 321, 522, 256, 257, 260, 312, 313], re: /hard-?coded (credential|password|key)|default (credential|password)/, label: "Hard-coded or exposed credentials",
    what: "Uses a password or key built into the product (or stored readably) to log in or decrypt data.",
    stop: "Patch. Change default passwords / keys; restrict who can reach the login." },
  { key: "privesc", cwes: [269, 250, 266, 267, 268, 270, 271, 272, 273, 274, 276, 732, 281], re: /privilege escalation|escalate privileges|elevation of privilege/, label: "Privilege escalation",
    what: "A user or program with low rights abuses the flaw to gain administrator, SYSTEM or root rights.",
    stop: "Patch. Least privilege; EDR alerts on unexpected privilege changes." },
  { key: "dll", cwes: [426, 427, 428, 114], re: /dll (hijack|search order|planting)|untrusted search path/, label: "Search-path hijacking",
    what: "Plants a file (for example a DLL) where the program looks first, so the program loads and runs it.",
    stop: "Patch. Application allow-listing; normal users must not write to program folders." },
  { key: "redirect", cwes: [601], re: /open redirect/, label: "Open redirect",
    what: "Uses the trusted site's address to send users on to a malicious site (phishing).",
    stop: "Patch. User awareness." },
  { key: "race", cwes: [362, 363, 364, 366, 367], re: /race condition|toctou/, label: "Race condition",
    what: "Times two actions so that a security check passes, then the situation changes before the result is used.",
    stop: "Patch." },
  { key: "info", cwes: [200, 201, 203, 209, 215, 532, 538, 548, 552, 497, 359], re: /information disclosure|sensitive information/, label: "Information disclosure",
    what: "Reads information that should stay private - data, configuration, tokens or passwords - which helps further attacks.",
    stop: "Patch. Change any passwords, keys or tokens that could have been exposed." },
  { key: "dos", cwes: [400, 401, 404, 770, 772, 789, 834, 835, 674, 1333, 617, 369], re: /denial of service|\bdos\b/, label: "Denial of service",
    what: "Sends input that makes the service hang, use up its resources or crash.",
    stop: "Patch. Rate limiting; monitoring with automatic restart." },
  { key: "mitm", cwes: [295, 297, 319, 322, 326, 327, 347], re: /certificate validation|man-in-the-middle|cleartext/, label: "Weak encryption / certificate checks",
    what: "Someone in the network path reads or changes traffic because encryption or certificate checks are weak.",
    stop: "Patch. Enforce TLS; segment the network." },
];

const GENERIC = {
  key: "input", label: "Improper input handling",
  what: "Sends specially crafted input that the product does not check properly.",
  stop: "Patch. Until then, vendor IPS / WAF signatures and restricted access.",
};

function pickMechanism(cweIds, text) {
  const nums = new Set(cweIds.map((c) => Number(String(c).replace(/^CWE-/i, ""))).filter(Number.isFinite));
  const byCwe = MECH.filter((m) => m.cwes.some((n) => nums.has(n)));
  const byText = MECH.filter((m) => m.re.test(text));
  const main = byCwe[0] || byText[0] || GENERIC;
  const others = [...new Set([...byCwe, ...byText].filter((m) => m !== main).map((m) => m.label))].slice(0, 3);
  return { ...main, others };
}

/* ---------------------------------------------------------------- helpers */

const technique = (id, name, tactic, why) => ({
  id, name, tactic, why, url: `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`,
});

function dayDiff(a, b) {
  const x = Date.parse(String(a).slice(0, 10));
  const y = Date.parse(String(b).slice(0, 10));
  return Number.isFinite(x) && Number.isFinite(y) ? Math.round((y - x) / 86_400_000) : null;
}

const RESEARCH = /(^|\.)(unit42\.paloaltonetworks\.com|volexity\.com|mandiant\.com|cloud\.google\.com|googleprojectzero\.blogspot\.com|blog\.talosintelligence\.com|talosintelligence\.com|crowdstrike\.com|microsoft\.com|rapid7\.com|attackerkb\.com|horizon3\.ai|watchtowr\.com|assetnote\.io|huntress\.com|sophos\.com|trendmicro\.com|zerodayinitiative\.com|checkpoint\.com|research\.checkpoint\.com|welivesecurity\.com|securelist\.com|kaspersky\.com|symantec-enterprise-blogs\.security\.com|decoded\.avast\.io|avast\.com|lunasec\.io|isosceles\.com|citizenlab\.ca|tenable\.com|qualys\.com|wiz\.io|greynoise\.io|bishopfox\.com|trustwave\.com|fortiguard\.com|cisa\.gov)$/;
const LISTS = /(^|\.)(seclists\.org|openwall\.com|lists\.[\w.-]+|bugzilla\.[\w.-]+|security\.gentoo\.org|security\.netapp\.com|ubuntu\.com|debian\.org|fedoraproject\.org|access\.redhat\.com|news\.ycombinator\.com)$|^lists\./;
const POC_HOSTS =/(^|\.)(github\.com|gist\.github\.com|gitlab\.com|packetstormsecurity\.com|packetstorm\.news|exploit-db\.com)$/;

/* ------------------------------------------------------------------ main */

export function buildAttack(r, { msf = [], edb = [], nuclei = null } = {}) {
  const vp = (...keys) => {
    for (const k of keys) {
      const p = r.vectorParts.find((x) => x.key === k);
      if (p) return p.value;
    }
    return null;
  };
  const text = `${r.title} ${r.description}`.toLowerCase();
  const avRaw = vp("AV");
  const av = avRaw ? avRaw[0] : /remote|unauthenticated attacker|over the network/.test(text) ? "N" : /local (user|attacker)|locally/.test(text) ? "L" : null;
  const prRaw = vp("PR", "Au");
  const pr = prRaw === "None" ? "N" : prRaw === "Low" || prRaw === "Single" ? "L" : prRaw ? "H" : /unauthenticated/.test(text) ? "N" : /authenticated/.test(text) ? "L" : null;
  const uiRaw = vp("UI");
  const ui = !uiRaw ? (/user (interaction|must|to open|to click)|malicious (file|link|document)/.test(text) ? "R" : "N") : uiRaw === "None" ? "N" : "R";
  const high = (v) => v === "High" || v === "Complete";
  const C = high(vp("C", "VC"));
  const I = high(vp("I", "VI"));
  const A = high(vp("A", "VA"));
  const scopeChanged = String(vp("S") || "").startsWith("Changed");
  const ex = r.exploitation;
  const kev = ex.kev;

  const mech = pickMechanism(r.cwes.map((c) => c.id), text);
  const privesc = mech.key === "privesc" || /privilege escalation|escalate privileges|elevation of privilege|gain (system|root|administrator) (privileges|rights)/.test(text);
  const product = r.relatedKey?.product || r.affected.cpes[0]?.label || "the vulnerable product";
  const edge = /vpn|gateway|firewall|portal|globalprotect|management (web )?interface|web interface|remote access|appliance|edge|citrix|fortigate|ivanti|exchange|confluence|http/.test(text);
  const bait = av === "N" && ui === "R";

  /* the chain */
  const chain = [];
  const reach = bait
    ? { title: "Delivers the bait", tone: "high",
      what: `Sends a booby-trapped file, link or web page that ${product} will open - by email, chat, ads or a hacked website.`,
      stop: "Email and web filtering; keep browsers and apps on automatic updates." }
    : {
    N: { title: "Finds the target", tone: "high",
      what: `Looks for reachable ${product} systems over the network${edge ? " - often by scanning the internet for exposed portals and interfaces" : ""}.`,
      stop: "Know where it runs (asset inventory, external scan). Don't expose it to the internet; allow VPN or listed IPs only." },
    A: { title: "Gets close to the target", tone: "medium",
      what: "Must be on the same local network, Wi-Fi or Bluetooth range as the target.",
      stop: "Network segmentation and network access control; keep guest networks separate." },
    L: { title: "Already has a foothold", tone: "medium",
      what: "Needs to run code on the machine first - usually after phishing, malware or another bug. This flaw is a second step in the attack.",
      stop: "EDR on endpoints, least privilege, application allow-listing." },
    P: { title: "Gets hands on the device", tone: "low",
      what: "Needs physical access to the device.",
      stop: "Physical security, disk encryption, locked ports." },
  }[av] || { title: "Reaches the target", tone: "none", what: "How the attacker reaches it isn't scored yet.", stop: "Limit who and what can reach the product." };
  chain.push({ key: "reach", ...reach });

  let entry;
  if (pr === "N" && ui === "N") {
    entry = { title: "Gets in - no login, no click", tone: "critical",
      what: "No account and no user action are needed, so the attack can be automated and run against many targets at once.",
      stop: "Patch first. Until then, vendor IPS / WAF signatures and tight access rules." };
  } else if (av === "L" && pr === "L" && ui === "N") {
    entry = { title: "Starts with normal user rights", tone: "medium",
      what: "Runs as an ordinary user on the machine. The flaw is what lifts those rights higher.",
      stop: "No local admin rights for everyday users; application allow-listing; EDR." };
  } else {
    const bits = [];
    if (pr === "L") bits.push("needs a normal user account - often a stolen or phished password");
    if (pr === "H") bits.push("needs an administrator account - so it's usually a later step after a takeover");
    if (ui === "R") bits.push(bait ? "someone has to open the file, click the link or visit the page" : "needs someone to open a file, click a link or visit a page");
    entry = { title: ui === "R" ? "Tricks a user" : "Logs in first", tone: pr === "H" ? "low" : "medium",
      what: bits.length ? `${bits.join("; ").replace(/^./, (c) => c.toUpperCase())}.` : "Needs some access or help from a user first.",
      stop: [pr === "L" || pr === "H" ? "MFA on every account; watch for unusual logins" : null, pr === "H" ? "protect admin accounts (PAM, separate admin network)" : null, ui === "R" ? "phishing awareness; block risky file types; browser isolation for risky sites" : null].filter(Boolean).join("; ").replace(/^./, (c) => c.toUpperCase()) + "." };
  }
  chain.push({ key: "entry", ...entry });

  chain.push({ key: "trigger", title: `Triggers the flaw - ${mech.label}`, tone: "high", what: mech.what, stop: mech.stop });

  const rce = /remote code execution|execute arbitrary code|arbitrary code execution|run arbitrary|execute (arbitrary )?(os |system )?commands|command execution|\brce\b/.test(text)
    || (["cmd", "code", "deser", "upload"].includes(mech.key) && (C || I));
  const who = /\broot\b/.test(text) ? " as root" : /\bsystem\b (privileges|rights|user)|nt authority|as system\b/.test(text) ? " as SYSTEM" : /administrat(or|ive) (rights|privileges)/.test(text) ? " with administrator rights" : "";
  const S_CONTROL = "Least privilege for the service; EDR / monitoring for unusual processes and outbound connections; segmentation to limit how far they get.";
  let gain;
  if (privesc && !(rce && av === "N")) gain = { title: "Gets higher rights", tone: "high", what: `Becomes ${who.includes("root") ? "root" : who.includes("SYSTEM") ? "SYSTEM" : who ? "administrator" : "administrator / SYSTEM / root"} on the machine and can then do anything on it - turn off security tools, steal passwords, install backdoors.`, stop: "EDR alerts on privilege changes and security tools being turned off; least privilege; Microsoft vulnerable-driver block list where it applies." };
  else if (rce) gain = { title: "Takes control", tone: "critical", what: `Runs their own code${who}${scopeChanged ? ", reaching beyond the vulnerable part" : ""}. From here they can plant backdoors, steal data or move deeper into the network.`, stop: S_CONTROL };
  else if (mech.key === "mem" && C && I) gain = { title: "Can take control", tone: "critical", what: `Memory corruption with full impact usually means the attacker can run their own code${bait ? " inside the app that opened the bait" : ""} - then install spyware or malware, or move further.`, stop: S_CONTROL };
  else if (C && !I && !A) gain = { title: "Reads private data", tone: "high", what: "Gets data that should stay private - which can include passwords or keys for the next step.", stop: "Change any passwords / keys that could have leaked; watch for unusual data downloads." };
  else if (I && !C) gain = { title: "Changes data or settings", tone: "high", what: "Changes data or configuration without permission.", stop: "Configuration monitoring and backups; review recent changes." };
  else if (A && !C && !I) gain = { title: "Knocks the service offline", tone: "medium", what: "Makes the service crash or stop answering.", stop: "Monitoring with automatic restart; redundancy; rate limiting." };
  else if (C || I || A) gain = { title: "Compromises the system", tone: "high", what: `Affects ${[C && "confidentiality", I && "integrity", A && "availability"].filter(Boolean).join(", ")} of the system.`, stop: S_CONTROL };
  else if (r.vectorParts.length) gain = { title: "Limited impact", tone: "low", what: `The scored impact is low or partial - ${mech.key === "xss" || mech.key === "csrf" ? "for example taking over the session of a user who clicks" : "useful to an attacker mainly as one step in a bigger attack"}.`, stop: mech.key === "xss" || mech.key === "csrf" ? "Short session timeouts; ask for the password again before sensitive actions." : "Patch in the normal cycle; watch for it being chained with other flaws." };
  else gain = { title: "Impact not scored yet", tone: "none", what: "No CVSS score has been published yet - read the description and vendor advisory for the impact.", stop: "Follow the vendor advisory." };
  chain.push({ key: "gain", ...gain });

  const msfExploits = msf.filter((m) => m.type === "exploit");
  const publishedDate = r.dates.published;
  let speed = null;
  if (kev?.dateAdded && publishedDate) {
    const d = dayDiff(publishedDate, kev.dateAdded);
    if (d != null) speed = d <= 0 ? "CISA confirmed attacks on the same day it was made public - attackers were using it before or as it became public (zero-day)." : `Confirmed exploited ${d} day${d === 1 ? "" : "s"} after it was made public.`;
  } else if (edb[0]?.published && publishedDate) {
    const d = dayDiff(publishedDate, edb[0].published);
    if (d != null) speed = d <= 0 ? "Public exploit code appeared on the day it was disclosed." : `Public exploit code appeared ${d} day${d === 1 ? "" : "s"} after disclosure.`;
  }
  const zeroDay = /zero[- ]?day|0-?day/.test(`${text} ${ex.vendorNote} ${r.references.map((x) => `${x.url} ${x.name}`).join(" ")}`.toLowerCase());

  if (kev || ex.ssvc?.exploitation === "active") {
    chain.push({ key: "wild", title: kev?.ransomware ? "Used in real attacks - incl. ransomware" : "Used in real attacks", tone: "critical",
      what: `${kev ? `CISA confirmed real attacks (added to KEV ${kev.dateAdded}).` : "CISA's review marks exploitation as active."}${zeroDay ? " Researchers describe it as a zero-day." : ""}${kev?.ransomware ? " Ransomware groups used it to break in, steal and encrypt data." : ""}`,
      stop: "If it was exposed before you patched, assume compromise: hunt with the vendor / CISA indicators (IoCs), review older logs, change passwords and keys stored on the system." });
  } else if (msfExploits.length || edb.length || ex.exploitRefs.length) {
    chain.push({ key: "wild", title: "Attack code is public", tone: "high",
      what: `No confirmed attacks yet, but ${msfExploits.length ? "a ready-made attack module" : "proof-of-concept code"} is public, so attacks are easier and more likely.`,
      stop: "Patch quickly; watch logs and IDS for scanning and exploit attempts." });
  }

  /* MITRE ATT&CK (likely techniques) */
  const tech = [];
  const add = (t) => {
    if (!tech.some((x) => x.id === t.id)) tech.push(t);
  };
  if (av === "N" && pr !== "H" && ui === "N") add(technique("T1190", "Exploit Public-Facing Application", "Initial Access", "Attacked over the network with no user action."));
  if (bait && /web ?page|html|browser|website|visit/.test(text)) add(technique("T1189", "Drive-by Compromise", "Initial Access", "A booby-trapped web page can deliver it."));
  if (bait && /file|document|attachment|email|message|image/.test(text)) add(technique("T1566", "Phishing", "Initial Access", "A booby-trapped file or link is sent to the victim."));
  if (ui === "R") add(technique("T1203", "Exploitation for Client Execution", "Execution", "A user has to open or visit something."));
  if ((pr === "L" || pr === "H") && av !== "L") add(technique("T1078", "Valid Accounts", "Initial Access", "The attacker needs an existing account."));
  if (mech.key === "cmd" || /command injection|execute (os |system )?commands/.test(text)) add(technique("T1059", "Command and Scripting Interpreter", "Execution", "The attacker's commands run on the system."));
  if (mech.key === "upload" || /web ?shell/.test(text)) add(technique("T1505.003", "Server Software Component: Web Shell", "Persistence", "A web shell keeps the attacker's access."));
  if (privesc || (av === "L" && C && I)) add(technique("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", "Used to gain higher rights."));
  if (mech.key === "dll") add(technique("T1574", "Hijack Execution Flow", "Persistence", "The program is made to load the attacker's file."));
  if (mech.key === "creds" || (C && /credential|password|token|secret/.test(text))) add(technique("T1552", "Unsecured Credentials", "Credential Access", "Passwords, keys or tokens can be taken."));
  if (mech.key === "mitm") add(technique("T1557", "Adversary-in-the-Middle", "Credential Access", "Traffic can be read or changed in transit."));
  if (mech.key === "dos" || (A && !C && !I)) add(technique("T1499", "Endpoint Denial of Service", "Impact", "The service can be crashed or exhausted."));
  if (kev?.ransomware) add(technique("T1486", "Data Encrypted for Impact", "Impact", "CISA: known use in ransomware campaigns."));

  /* exploit / PoC availability */
  const poc = [];
  for (const m of msf) {
    poc.push({
      kind: m.type === "exploit" ? "tool" : "scanner",
      type: m.type === "exploit" ? "Ready-made attack module" : "Scanner module",
      source: "Metasploit",
      title: m.name,
      details: [`Reliability rank: ${m.rank}`, m.check ? "Has a safe 'check' to test if a system is vulnerable" : null, m.postAuth ? "Needs a login" : null, m.platform ? `Platform: ${m.platform}` : null].filter(Boolean),
      date: null,
      url: m.url,
    });
  }
  for (const e of edb) {
    poc.push({
      kind: "poc",
      type: `Public proof-of-concept · ${e.type || "exploit"}`,
      source: "Exploit-DB",
      title: e.title,
      details: [`EDB-ID ${e.id}`, e.platform ? `Platform: ${e.platform}` : null, e.verified ? "Verified by Exploit-DB" : "Not verified by Exploit-DB"].filter(Boolean),
      date: e.published,
      url: e.url,
    });
  }
  const seen = new Set(poc.map((p) => p.url));
  for (const ref of r.references) {
    if (seen.has(ref.url) || !POC_HOSTS.test(ref.host)) continue;
    if (!ref.tags.includes("Exploit") && !/poc|exploit|cve-\d{4}-\d+/i.test(ref.url)) continue;
    if (ref.host === "exploit-db.com" && edb.length) continue;
    seen.add(ref.url);
    const isGit = /github|gitlab/.test(ref.host);
    poc.push({
      kind: "poc",
      type: isGit ? "Proof-of-concept repository" : "Public proof-of-concept",
      source: isGit ? (ref.host.includes("gitlab") ? "GitLab" : "GitHub") : ref.host,
      title: isGit ? ref.url.replace(/^https?:\/\/[^/]+\//, "").split("/").slice(0, 2).join("/") : ref.name || ref.url,
      details: [ref.tags.join(", ")].filter(Boolean),
      date: null,
      url: ref.url,
    });
  }
  if (nuclei) {
    poc.push({
      kind: "detect",
      type: "Detection template - scan your own systems",
      source: "Nuclei",
      title: nuclei.name,
      details: [nuclei.severity ? `Template severity: ${nuclei.severity}` : null, "Free open-source scanner check"].filter(Boolean),
      date: null,
      url: nuclei.url,
    });
  }
  const ORDER = { tool: 0, poc: 1, scanner: 2, detect: 3 };
  poc.sort((a, b) => ORDER[a.kind] - ORDER[b.kind]);

  // researcher write-ups first; mailing lists and distro trackers last
  const score = (x) => {
    let s = 0;
    if (x.tags.includes("Exploit") || x.tags.includes("Technical Description")) s += 3;
    if (RESEARCH.test(x.host)) s += 3;
    if (x.tags.includes("Third Party Advisory")) s += 1;
    if (/blog|research|analysis|threat|writeup|write-up/.test(`${x.host} ${x.url}`)) s += 1;
    if (LISTS.test(x.host) || x.tags.includes("Mailing List") || x.tags.includes("Issue Tracking")) s -= 5;
    if (x.tags.includes("Vendor Advisory") || x.tags.includes("Patch")) s -= 2;
    return s;
  };
  const hostsUsed = new Set();
  const readMore = r.references
    .filter((x) => !POC_HOSTS.test(x.host) && !/(^|\.)(twitter\.com|x\.com)$/.test(x.host))
    .map((x) => ({ x, s: score(x) }))
    .filter((o) => o.s > 0)
    .sort((a, b) => b.s - a.s)
    .filter(({ x }) => (hostsUsed.has(x.host) ? false : hostsUsed.add(x.host)))
    .slice(0, 8)
    .map(({ x }) => ({ url: x.url, label: x.name || x.url, host: x.host, tags: x.tags }));
  readMore.push({ url: `https://attackerkb.com/search?q=${r.id}`, label: `AttackerKB - community analysis of ${r.id}`, host: "attackerkb.com", tags: ["Community analysis"] });

  const hasPoc = edb.length > 0 || poc.some((p) => p.kind === "poc") || ex.ssvc?.exploitation === "poc";
  const steps = [
    { key: "details", label: "Technical details public", on: hasPoc || r.references.some((x) => x.tags.includes("Exploit") || x.tags.includes("Technical Description")) },
    { key: "poc", label: "Proof-of-concept public", on: hasPoc || msfExploits.length > 0 },
    { key: "tool", label: "Ready-made attack tool", on: msfExploits.length > 0 },
    { key: "wild", label: "Exploited in the wild", on: Boolean(kev) || ex.ssvc?.exploitation === "active" },
    { key: "ransom", label: "Used by ransomware", on: Boolean(kev?.ransomware) },
  ];
  const top = [...steps].reverse().find((s) => s.on);
  const maturity = {
    steps,
    level: top?.key || "none",
    summary: !top
      ? "No public exploit or attack reports found in the free sources."
      : {
          details: "Technical details are public, but no exploit code was found.",
          poc: "Proof-of-concept code is public - skilled attackers can build working attacks.",
          tool: "A ready-made attack tool exists - even low-skilled attackers can use it.",
          wild: "Real attackers have used it.",
          ransom: "Real attackers used it - including ransomware groups.",
        }[top.key],
  };

  /* timeline */
  const events = [
    { date: r.dates.reserved, label: "CVE number reserved", tone: "none" },
    { date: publishedDate, label: "Made public", tone: "info" },
    edb[0]?.published ? { date: edb[0].published, label: "First public exploit (Exploit-DB)", tone: "high" } : null,
    kev?.dateAdded ? { date: kev.dateAdded, label: "Confirmed exploited (CISA KEV)", tone: "critical" } : null,
    kev?.dueDate ? { date: kev.dueDate, label: "US federal fix deadline", tone: "medium" } : null,
  ].filter((e) => e?.date).map((e) => ({ ...e, date: String(e.date).slice(0, 10) }))
    .sort((a, b) => a.date.localeCompare(b.date));

  return {
    mechanism: { label: mech.label, others: mech.others },
    chain,
    techniques: tech,
    maturity,
    poc,
    readMore,
    timeline: events,
    speed,
    zeroDay,
    note: "Built automatically from this CVE's data (CVSS, weakness type, CISA and exploit databases). The researcher write-ups give the exact real-world details.",
  };
}
