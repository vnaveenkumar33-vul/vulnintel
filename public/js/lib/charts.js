// Small SVG charts: severity ring, EPSS meter, trend sparkline.

import { h, svg } from "./dom.js";
import { SEV_COLOR } from "./format.js";

let uid = 0;

/** Ring that fills to score / 10, coloured by severity. */
export function scoreRing(score, level, caption) {
  const size = 118;
  const r = 48;
  const c = 2 * Math.PI * r;
  const frac = score == null ? 0 : Math.max(0, Math.min(1, score / 10));
  const color = SEV_COLOR[level] || SEV_COLOR.none;
  const arc = svg("circle", {
    cx: 59, cy: 59, r, fill: "none", stroke: color, "stroke-width": 10, "stroke-linecap": "round",
    "stroke-dasharray": `${c * frac} ${c}`, transform: "rotate(-90 59 59)",
  });
  // style via CSSOM (allowed by the page's security policy; a style="" attribute is not)
  arc.style.setProperty("filter", `drop-shadow(0 0 6px ${color}88)`);
  const ring = svg("svg", { width: size, height: size, viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": `Severity ${score ?? "not scored"}` },
    svg("circle", { cx: 59, cy: 59, r, fill: "none", stroke: "rgba(148,163,184,0.15)", "stroke-width": 10 }),
    arc,
    svg("text", { x: 59, y: 62, "text-anchor": "middle", class: "ring-num" }, score == null ? "N/A" : score.toFixed(1)),
    svg("text", { x: 59, y: 80, "text-anchor": "middle", class: "ring-cap" }, caption || ""),
  );
  return ring;
}

export function meter(fraction) {
  return h("div", { class: "meter", role: "presentation" }, h("span", { style: { width: `${Math.max(2, Math.min(100, fraction * 100))}%` } }));
}

/** Trend line for a [{date, score}] series. */
export function sparkline(series, { width = 220, height = 46, color = "#22d3ee" } = {}) {
  if (!series || series.length < 2) return null;
  const id = `spark-${++uid}`;
  // scale from 0 (not from the lowest point) so tiny wobbles don't look like big drops
  const vals = series.map((p) => p.score);
  const min = 0;
  const span = Math.max(...vals) * 1.12 || 1;
  const x = (i) => (i / (series.length - 1)) * (width - 4) + 2;
  const y = (v) => height - 4 - ((v - min) / span) * (height - 10);
  const pts = series.map((p, i) => `${x(i).toFixed(1)},${y(p.score).toFixed(1)}`).join(" ");
  const last = series.at(-1);
  return svg("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "EPSS trend, last 30 days" },
    svg("defs", {}, svg("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 },
      svg("stop", { offset: "0", "stop-color": color, "stop-opacity": "0.35" }),
      svg("stop", { offset: "1", "stop-color": color, "stop-opacity": "0" }))),
    svg("polygon", { points: `2,${height} ${pts} ${width - 2},${height}`, fill: `url(#${id})` }),
    svg("polyline", { points: pts, fill: "none", stroke: color, "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }),
    svg("circle", { cx: x(series.length - 1), cy: y(last.score), r: 3.5, fill: color }),
  );
}
