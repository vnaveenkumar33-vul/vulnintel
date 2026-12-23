// Dependency / SBOM file -> list of packages with exact versions.
// Supported: package-lock.json, yarn.lock, pnpm-lock.yaml, package.json,
// requirements.txt, Pipfile.lock, poetry.lock, pom.xml, go.mod, go.sum,
// Cargo.lock, Gemfile.lock, composer.lock, packages.lock.json / .csproj,
// CycloneDX (JSON / XML), SPDX (JSON / tag-value) and any list of purls.

const MAX_PACKAGES = 5000;

const PURL_ECO = { npm: "npm", pypi: "PyPI", maven: "Maven", golang: "Go", cargo: "crates.io", gem: "RubyGems", composer: "Packagist", nuget: "NuGet", pub: "Pub", hex: "Hex", swift: "SwiftURL", cocoapods: "CocoaPods", conan: "ConanCenter" };

function fromPurl(purl) {
  const m = String(purl).trim().match(/^pkg:([a-z]+)\/(.+?)@([^?#\s]+)/i);
  if (!m) return null;
  const eco = PURL_ECO[m[1].toLowerCase()];
  if (!eco) return null;
  let name = decodeURIComponent(m[2]);
  if (eco === "Maven") name = name.replace("/", ":");
  let version = decodeURIComponent(m[3]);
  if (eco === "Go") version = version.replace(/^v/, "").replace(/\+incompatible$/, "");
  return { ecosystem: eco, name, version };
}

const cleanVer = (v) => String(v || "").trim().replace(/^[=v]+/, "");
const exactish = (v) => /^\d+(\.[\w-]+)*([+-][\w.-]+)?$/.test(v);

function npmLock(j) {
  const out = [];
  if (j.packages) {
    for (const [path, p] of Object.entries(j.packages)) {
      if (!path || !p?.version || p.link) continue;
      const name = p.name || path.split("node_modules/").pop();
      out.push({ ecosystem: "npm", name, version: p.version, dev: Boolean(p.dev) });
    }
  } else if (j.dependencies) {
    const walk = (deps) => {
      for (const [name, p] of Object.entries(deps || {})) {
        if (p?.version && !/^(file|link|git)/.test(p.version)) out.push({ ecosystem: "npm", name, version: p.version, dev: Boolean(p.dev) });
        walk(p?.dependencies);
      }
    };
    walk(j.dependencies);
  }
  return out;
}

function packageJson(j, notes) {
  const out = [];
  let ranged = 0;
  for (const [key, dev] of [["dependencies", false], ["devDependencies", true], ["optionalDependencies", false]]) {
    for (const [name, spec] of Object.entries(j[key] || {})) {
      const v = String(spec).match(/(\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)/)?.[1];
      if (!v) continue;
      if (!exactish(String(spec).trim())) ranged++;
      out.push({ ecosystem: "npm", name, version: v.split(".").length === 2 ? `${v}.0` : v, dev });
    }
  }
  if (ranged) notes.push(`${ranged} versions in package.json are ranges (like ^1.2.3); the lowest version of each range was checked. Upload package-lock.json for exact versions.`);
  return out;
}

function yarnLock(text) {
  const out = [];
  const re = /^"?((?:@[^@\s"/]+\/)?[^@\s",]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\n]+)"?/gm;
  let m;
  while ((m = re.exec(text))) out.push({ ecosystem: "npm", name: m[1], version: m[2] });
  return out;
}

function pnpmLock(text) {
  const out = [];
  const re = /^ {2}['"]?\/?((?:@[^@/\s]+\/)?[^@/\s('"]+)[@/](\d[^:(\s'"]*)/gm;
  let m;
  while ((m = re.exec(text))) out.push({ ecosystem: "npm", name: m[1], version: m[2] });
  return out;
}

function requirements(text, notes) {
  const out = [];
  let loose = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const m = line.match(/^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(===?|>=|~=)\s*([\w.!+-]+)/);
    if (!m) continue;
    if (m[2] !== "==" && m[2] !== "===") loose++;
    out.push({ ecosystem: "PyPI", name: m[1], version: m[3] });
  }
  if (loose) notes.push(`${loose} requirements use >= or ~=; the lowest allowed version was checked. Use pip freeze for exact versions.`);
  return out;
}

function tomlPackages(text, eco) {
  const out = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
    const source = block.match(/^source\s*=\s*"([^"]+)"/m)?.[1] || "";
    if (name && version && (eco !== "crates.io" || !source || source.startsWith("registry+"))) out.push({ ecosystem: eco, name, version });
  }
  return out;
}

function pomXml(text, notes) {
  const props = {};
  const pblock = text.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || "";
  for (const m of pblock.matchAll(/<([\w.-]+)>([^<]+)<\/\1>/g)) props[m[1]] = m[2].trim();
  const projVer = text.replace(/<parent>[\s\S]*?<\/parent>/, "").match(/<version>([^<]+)<\/version>/)?.[1];
  if (projVer) props["project.version"] = projVer.trim();
  const out = [];
  let unresolved = 0;
  for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const g = m[1].match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
    const a = m[1].match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
    let v = m[1].match(/<version>([^<]+)<\/version>/)?.[1]?.trim();
    if (!g || !a || !v) continue;
    v = v.replace(/\$\{([^}]+)\}/g, (_, k) => props[k] ?? `\${${k}}`).replace(/^\[([^,\]]+)[\],].*$/, "$1");
    if (v.includes("${")) {
      unresolved++;
      continue;
    }
    out.push({ ecosystem: "Maven", name: `${g}:${a}`, version: v });
  }
  if (unresolved) notes.push(`${unresolved} Maven dependencies use versions from a parent POM or BOM and were skipped. Tip: upload a CycloneDX SBOM (mvn cyclonedx:makeBom) for the full tree.`);
  return out;
}

function goMod(text) {
  const out = [];
  const add = (name, v) => out.push({ ecosystem: "Go", name, version: v.replace(/^v/, "").replace(/\+incompatible$/, "") });
  for (const m of text.matchAll(/^\s*require\s+(\S+)\s+(v\S+)/gm)) add(m[1], m[2]);
  for (const block of text.matchAll(/require\s*\(([\s\S]*?)\)/g)) {
    for (const line of block[1].split("\n")) {
      const m = line.trim().match(/^(\S+)\s+(v[^\s/]+)/);
      if (m) add(m[1], m[2]);
    }
  }
  const go = text.match(/^go\s+(\d+\.\d+(?:\.\d+)?)/m)?.[1];
  if (go) out.push({ ecosystem: "Go", name: "stdlib", version: go });
  return out;
}

function goSum(text) {
  const out = [];
  for (const m of text.matchAll(/^(\S+)\s+(v[^\s/]+)\s+h1:/gm)) out.push({ ecosystem: "Go", name: m[1], version: m[2].replace(/^v/, "").replace(/\+incompatible$/, "") });
  return out;
}

function gemfileLock(text) {
  const out = [];
  for (const m of text.matchAll(/^ {4}([A-Za-z0-9_.-]+) \((\d[\w.]*)(?:-[\w-]+)?\)\s*$/gm)) out.push({ ecosystem: "RubyGems", name: m[1], version: m[2] });
  return out;
}

function nugetLock(j) {
  const out = [];
  for (const deps of Object.values(j.dependencies || {})) {
    for (const [name, p] of Object.entries(deps || {})) if (p?.resolved) out.push({ ecosystem: "NuGet", name, version: p.resolved });
  }
  return out;
}

function csproj(text) {
  const out = [];
  for (const m of text.matchAll(/<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"/gi)) out.push({ ecosystem: "NuGet", name: m[1], version: m[2].replace(/^\[([^,\]]+).*$/, "$1") });
  return out;
}

function cyclonedxJson(j) {
  const out = [];
  const walk = (list) => {
    for (const c of list || []) {
      const p = c.purl ? fromPurl(c.purl) : null;
      if (p) out.push(p);
      walk(c.components);
    }
  };
  walk(j.components);
  return out;
}

function spdxJson(j) {
  const out = [];
  for (const p of j.packages || []) {
    const ref = (p.externalRefs || []).find((r) => /purl/i.test(r.referenceType || ""));
    const x = ref ? fromPurl(ref.referenceLocator) : null;
    if (x) out.push(x);
  }
  return out;
}

function anyPurls(text) {
  const out = [];
  for (const m of text.matchAll(/pkg:[a-z]+\/[^\s"'<>,]+@[^\s"'<>,?#]+/gi)) {
    const p = fromPurl(m[0].replace(/&amp;/g, "&"));
    if (p) out.push(p);
  }
  return out;
}

function detect(text, filename) {
  const name = String(filename || "").toLowerCase().split(/[\\/]/).pop();
  const t = text.trimStart();
  let json = null;
  if (t.startsWith("{")) {
    try {
      json = JSON.parse(t);
    } catch {
      json = null;
    }
  }
  if (json) {
    if (json.bomFormat === "CycloneDX" || (Array.isArray(json.components) && json.specVersion)) return ["CycloneDX SBOM (JSON)", (n) => cyclonedxJson(json, n)];
    if (json.spdxVersion) return ["SPDX SBOM (JSON)", () => spdxJson(json)];
    if (json.lockfileVersion !== undefined && (json.packages || json.dependencies)) return ["npm package-lock.json", () => npmLock(json)];
    if (json._meta && (json.default || json.develop)) return ["Pipfile.lock", () => Object.entries({ ...json.develop, ...json.default }).filter(([, p]) => p?.version).map(([n, p]) => ({ ecosystem: "PyPI", name: n, version: cleanVer(p.version) }))];
    if (Array.isArray(json.packages) && json["content-hash"] !== undefined) return ["composer.lock", () => [...json.packages, ...(json["packages-dev"] || [])].filter((p) => p.name && p.version).map((p) => ({ ecosystem: "Packagist", name: p.name, version: cleanVer(p.version) }))];
    if (json.version !== undefined && json.dependencies && Object.values(json.dependencies).some((d) => d && typeof d === "object" && Object.values(d).some((x) => x?.resolved))) return ["NuGet packages.lock.json", () => nugetLock(json)];
    if (json.dependencies || json.devDependencies) return ["package.json", (n) => packageJson(json, n)];
  }
  if (name === "yarn.lock" || /^# yarn lockfile/m.test(t.slice(0, 300)) || /^__metadata:/m.test(t.slice(0, 500))) return ["yarn.lock", () => yarnLock(text)];
  if (name.startsWith("pnpm-lock") || /^lockfileVersion:/m.test(t.slice(0, 200))) return ["pnpm-lock.yaml", () => pnpmLock(text)];
  if (name === "poetry.lock" || (/^\[\[package\]\]/m.test(text) && /python-versions/.test(text))) return ["poetry.lock", () => tomlPackages(text, "PyPI")];
  if (name === "cargo.lock" || (/^\[\[package\]\]/m.test(text) && /checksum|registry\+/.test(text))) return ["Cargo.lock", () => tomlPackages(text, "crates.io")];
  if (name === "gemfile.lock" || /^GEM\s*$/m.test(text)) return ["Gemfile.lock", () => gemfileLock(text)];
  if (name === "go.sum" || /^\S+ v\S+ h1:/m.test(t.slice(0, 400))) return ["go.sum", () => goSum(text)];
  if (name === "go.mod" || /^module\s+\S+/m.test(t.slice(0, 300))) return ["go.mod", () => goMod(text)];
  if (t.startsWith("<")) {
    if (/<bom[\s>]/.test(t.slice(0, 600))) return ["CycloneDX SBOM (XML)", () => anyPurls(text)];
    if (/<project[\s>]/.test(t.slice(0, 2000)) && /<dependenc/.test(text)) return ["Maven pom.xml", (n) => pomXml(text, n)];
    if (/<PackageReference/i.test(text)) return [".NET project (.csproj)", () => csproj(text)];
  }
  if (/^SPDXVersion:/m.test(t.slice(0, 400))) return ["SPDX SBOM (tag-value)", () => anyPurls(text)];
  if (/pkg:[a-z]+\//i.test(text)) return ["List of package URLs (purl)", () => anyPurls(text)];
  if (name.endsWith(".txt") || name.endsWith(".in") || /^[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*(==|>=|~=)/m.test(t)) return ["Python requirements", (n) => requirements(text, n)];
  return null;
}

export function parseManifest(text, filename) {
  const found = detect(text, filename);
  if (!found) return { format: "Unknown", packages: [], notes: ["This file type was not recognised. Supported: package-lock.json, yarn.lock, pnpm-lock.yaml, package.json, requirements.txt, Pipfile.lock, poetry.lock, pom.xml, go.mod, go.sum, Cargo.lock, Gemfile.lock, composer.lock, packages.lock.json, .csproj, CycloneDX, SPDX or a list of purls."], ecosystems: {}, truncated: false };
  const [format, run] = found;
  const notes = [];
  const seen = new Map();
  for (const p of run(notes)) {
    const version = String(p.version || "").trim();
    if (!p.name || !version || version.length > 60 || /[\s*^~<>|]/.test(version)) continue;
    const key = `${p.ecosystem}|${p.name}|${version}`;
    if (!seen.has(key)) seen.set(key, { ecosystem: p.ecosystem, name: String(p.name).slice(0, 214), version, dev: Boolean(p.dev) });
    else if (!p.dev) seen.get(key).dev = false;
  }
  const all = [...seen.values()];
  const packages = all.slice(0, MAX_PACKAGES);
  const ecosystems = {};
  for (const p of packages) ecosystems[p.ecosystem] = (ecosystems[p.ecosystem] || 0) + 1;
  return { format, packages, ecosystems, truncated: all.length > MAX_PACKAGES, total: all.length, notes };
}
