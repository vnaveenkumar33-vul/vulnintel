// CVSS v3.0 / v3.1 base score from a vector string (FIRST.org formula).
// Used when a source gives only the vector (OSV). Returns null if invalid.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

function roundUp(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function cvss3Score(vector) {
  const m = {};
  const s = String(vector || "");
  if (!/^CVSS:3\.[01]\//.test(s)) return null;
  for (const part of s.split("/").slice(1)) {
    const [k, v] = part.split(":");
    m[k] = v;
  }
  const scope = m.S;
  const pr = { N: 0.85, L: scope === "C" ? 0.68 : 0.62, H: scope === "C" ? 0.5 : 0.27 }[m.PR];
  const av = W.AV[m.AV];
  const ac = W.AC[m.AC];
  const ui = W.UI[m.UI];
  const [c, i, a] = [W.CIA[m.C], W.CIA[m.I], W.CIA[m.A]];
  if ([pr, av, ac, ui, c, i, a].some((x) => x === undefined) || !["U", "C"].includes(scope)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const expl = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return scope === "U" ? roundUp(Math.min(impact + expl, 10)) : roundUp(Math.min(1.08 * (impact + expl), 10));
}
