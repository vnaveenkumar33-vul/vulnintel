// Shared PDF writer for every VulnIntel report: cover band, sections,
// fact grids, call-outs, tables, link lists, page footer. Built on pdfkit
// with its built-in fonts (no files needed).

import PDFDocument from "pdfkit";

export const C = {
  ink: "#0f172a",
  sub: "#475569",
  faint: "#94a3b8",
  line: "#e2e8f0",
  soft: "#f8fafc",
  band: "#0b1020",
  band2: "#131c36",
  accent: "#0891b2",
  link: "#0369a1",
  sev: { critical: "#dc2626", high: "#ea580c", medium: "#ca8a04", low: "#16a34a", none: "#64748b", info: "#0369a1", ok: "#15803d" },
  bg: { critical: "#fef2f2", high: "#fff7ed", medium: "#fefce8", low: "#f0fdf4", none: "#f8fafc", info: "#f0f9ff", ok: "#f0fdf4" },
};

// Built-in PDF fonts only know Western characters: keep those, swap a few
// symbols, drop the rest (emoji etc.) so nothing prints as garbage.
const WIN = new Set("€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ");
const SWAP = { "→": "->", "←": "<-", "≤": "<=", "≥": ">=", "✓": "v", "✔": "v", "✗": "x", " ": " ", " ": " ", " ": " ", "‐": "-", "‑": "-", "​": "" };

export function pdfText(input) {
  let out = "";
  for (const ch of String(input ?? "")) {
    if (SWAP[ch] !== undefined) {
      out += SWAP[ch];
      continue;
    }
    const c = ch.codePointAt(0);
    if (c === 10 || (c >= 32 && c < 127) || (c >= 160 && c <= 255) || WIN.has(ch)) out += ch;
  }
  return out;
}

export function fmtDate(iso, withTime = false) {
  if (!iso) return "-";
  const d = new Date(iso.length === 10 ? `${iso}T00:00:00Z` : iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const opts = withTime
    ? { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }
    : { day: "2-digit", month: "short", year: "numeric", ...(iso.length === 10 ? { timeZone: "UTC" } : {}) };
  return d.toLocaleString("en-IN", opts);
}

export function startPdf(res, { filename, title, subject }) {
  const doc = new PDFDocument({
    size: "A4",
    margins: { top: 48, bottom: 60, left: 48, right: 48 },
    bufferPages: true,
    info: { Title: pdfText(title), Author: "VulnIntel", Subject: pdfText(subject || title), Creator: "VulnIntel" },
  });
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="${filename.replace(/[^A-Za-z0-9._-]/g, "_")}"`);
  res.setHeader("Cache-Control", "no-store");
  doc.pipe(res);
  return new Writer(doc);
}

class Writer {
  constructor(doc) {
    this.doc = doc;
    this.left = doc.page.margins.left;
    this.width = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  }

  get bottom() {
    return this.doc.page.height - this.doc.page.margins.bottom;
  }

  ensure(height) {
    if (this.doc.y + height > this.bottom) {
      this.doc.addPage();
      this.doc.x = this.left;
    }
  }

  space(n = 8) {
    this.doc.y += n;
    this.doc.x = this.left;
  }

  measure(text, { size = 10, font = "Helvetica", width = this.width } = {}) {
    this.doc.font(font).fontSize(size);
    return this.doc.heightOfString(pdfText(text) || " ", { width, lineGap: 2 });
  }

  /** Dark cover band at the top of page 1. */
  cover({ kicker, title, subtitle, badge, meta }) {
    const { doc } = this;
    const h = 132;
    doc.save();
    doc.rect(0, 0, doc.page.width, h).fill(C.band);
    doc.rect(0, h - 4, doc.page.width, 4).fill(C.accent);
    doc.restore();
    doc.fillColor("#67e8f9").font("Helvetica-Bold").fontSize(8.5)
      .text(pdfText(kicker).toUpperCase(), this.left, 26, { characterSpacing: 1.4, width: this.width - 150 });
    // long titles shrink (24 -> 15 pt) so they stay on one line and never overlap the lines below
    const tw = this.width - 150;
    let size = 24;
    doc.font("Helvetica-Bold");
    while (size > 15 && doc.fontSize(size).widthOfString(pdfText(title)) > tw) size -= 1;
    doc.fillColor("#ffffff").fontSize(size).text(pdfText(title), this.left, 42, { width: tw, height: size * 1.25, ellipsis: true, lineBreak: size > 15 ? false : true });
    if (subtitle) {
      doc.fillColor("#cbd5e1").font("Helvetica").fontSize(10.5)
        .text(pdfText(subtitle), this.left, 42 + size * 1.25 + 4, { width: tw, height: 28, ellipsis: true });
    }
    if (badge) {
      const bw = 128;
      const bx = this.left + this.width - bw;
      doc.roundedRect(bx, 30, bw, 62, 10).fill(badge.color);
      doc.fillColor("#ffffff").font("Helvetica-Bold").fontSize(26).text(pdfText(badge.big), bx, 38, { width: bw, align: "center" });
      doc.font("Helvetica-Bold").fontSize(9).text(pdfText(badge.small), bx, 72, { width: bw, align: "center", characterSpacing: 1 });
    }
    if (meta) {
      doc.font("Helvetica").fontSize(8);
      const mh = Math.min(20, doc.heightOfString(pdfText(meta), { width: this.width }));
      doc.fillColor("#94a3b8").text(pdfText(meta), this.left, h - 10 - mh, { width: this.width, height: 20, ellipsis: true });
    }
    doc.y = h + 18;
    doc.x = this.left;
  }

  h2(text) {
    this.ensure(100); // never leave a heading alone at the bottom of a page
    const { doc } = this;
    this.space(10);
    const y = doc.y;
    doc.rect(this.left, y + 1, 3.5, 14).fill(C.accent);
    doc.fillColor(C.ink).font("Helvetica-Bold").fontSize(13.5).text(pdfText(text), this.left + 11, y, { width: this.width - 11 });
    doc.moveTo(this.left, doc.y + 4).lineTo(this.left + this.width, doc.y + 4).lineWidth(0.6).strokeColor(C.line).stroke();
    doc.y += 10;
    doc.x = this.left;
  }

  h3(text) {
    this.ensure(70);
    this.space(4);
    this.doc.fillColor(C.ink).font("Helvetica-Bold").fontSize(10.5).text(pdfText(text), this.left, this.doc.y, { width: this.width });
    this.space(3);
  }

  p(text, { color = C.sub, size = 10, font = "Helvetica" } = {}) {
    const t = pdfText(text);
    if (!t.trim()) return;
    // paragraph by paragraph so long text breaks cleanly across pages
    for (const para of t.split(/\n{2,}/)) {
      this.ensure(Math.min(this.measure(para, { size, font }), 60));
      this.doc.fillColor(color).font(font).fontSize(size).text(para, this.left, this.doc.y, { width: this.width, lineGap: 2 });
      this.space(5);
    }
  }

  muted(text) {
    this.p(text, { color: C.faint, size: 9 });
  }

  /** Grid of label / value boxes. rows: [[label, value], ...] */
  facts(rows, cols = 3) {
    const { doc } = this;
    const gap = 8;
    const w = (this.width - gap * (cols - 1)) / cols;
    const labelH = (label) => {
      doc.font("Helvetica-Bold").fontSize(7.5);
      return doc.heightOfString(pdfText(label).toUpperCase(), { width: w - 16, characterSpacing: 0.6 });
    };
    for (let i = 0; i < rows.length; i += cols) {
      const chunk = rows.slice(i, i + cols);
      // labels can wrap to two lines: the value starts below the tallest label in the row
      const lh = Math.max(...chunk.map(([label]) => labelH(label)));
      const heights = chunk.map(([, v]) => this.measure(v || "-", { size: 10, font: "Helvetica-Bold", width: w - 16 }));
      const h = Math.max(...heights) + lh + 22;
      this.ensure(h + gap);
      const y = doc.y;
      chunk.forEach(([label, value, tone], j) => {
        const x = this.left + j * (w + gap);
        doc.roundedRect(x, y, w, h, 6).fill(C.soft);
        doc.roundedRect(x, y, w, h, 6).lineWidth(0.6).strokeColor(C.line).stroke();
        doc.fillColor(C.faint).font("Helvetica-Bold").fontSize(7.5).text(pdfText(label).toUpperCase(), x + 8, y + 8, { width: w - 16, characterSpacing: 0.6 });
        doc.fillColor(tone ? C.sev[tone] || C.ink : C.ink).font("Helvetica-Bold").fontSize(10).text(pdfText(value || "-"), x + 8, y + 12 + lh, { width: w - 16, lineGap: 2 });
      });
      doc.y = y + h + gap;
      doc.x = this.left;
    }
  }

  /** Coloured box with a title and body. tone: critical|high|medium|low|info|ok|none */
  callout({ title, body, tone = "info" }) {
    const { doc } = this;
    const pad = 11;
    const innerW = this.width - pad * 2 - 4;
    const th = title ? this.measure(title, { size: 11, font: "Helvetica-Bold", width: innerW }) : 0;
    const bh = body ? this.measure(body, { size: 9.5, width: innerW }) : 0;
    const h = pad * 2 + th + (title && body ? 4 : 0) + bh;
    this.ensure(Math.min(h, 200) + 8);
    const y = doc.y;
    doc.roundedRect(this.left, y, this.width, h, 7).fill(C.bg[tone] || C.soft);
    doc.rect(this.left, y, 4, h).fill(C.sev[tone] || C.accent);
    let ty = y + pad;
    if (title) {
      doc.fillColor(C.sev[tone] || C.ink).font("Helvetica-Bold").fontSize(11).text(pdfText(title), this.left + pad + 4, ty, { width: innerW });
      ty = doc.y + 4;
    }
    if (body) doc.fillColor(C.ink).font("Helvetica").fontSize(9.5).text(pdfText(body), this.left + pad + 4, ty, { width: innerW, lineGap: 2 });
    doc.y = Math.max(doc.y, y + h) + 8;
    doc.x = this.left;
  }

  /** Numbered steps: [{ title, detail, tone }] */
  steps(items) {
    const { doc } = this;
    items.forEach((s, i) => {
      const innerW = this.width - 30;
      const h = this.measure(s.title, { size: 10.5, font: "Helvetica-Bold", width: innerW }) + this.measure(s.detail, { size: 9.5, width: innerW }) + 10;
      this.ensure(h + 6);
      const y = doc.y;
      doc.circle(this.left + 9, y + 8, 9).fill(C.sev[s.tone] || C.accent);
      doc.fillColor("#ffffff").font("Helvetica-Bold").fontSize(9).text(String(i + 1), this.left, y + 4, { width: 18, align: "center" });
      doc.fillColor(C.ink).font("Helvetica-Bold").fontSize(10.5).text(pdfText(s.title), this.left + 28, y, { width: innerW });
      doc.fillColor(C.sub).font("Helvetica").fontSize(9.5).text(pdfText(s.detail), this.left + 28, doc.y + 2, { width: innerW, lineGap: 2 });
      doc.y += 8;
      doc.x = this.left;
    });
  }

  /** Bulleted links: [{ label, url, note }] */
  links(items) {
    const { doc } = this;
    for (const it of items) {
      const label = pdfText(it.label || it.url);
      const h = this.measure(label, { size: 9.5, width: this.width - 14 }) + (it.note ? 12 : 0) + 4;
      this.ensure(h);
      const y = doc.y;
      doc.circle(this.left + 3, y + 5, 1.6).fill(C.accent);
      doc.fillColor(C.link).font("Helvetica").fontSize(9.5).text(label, this.left + 12, y, { width: this.width - 14, link: it.url, underline: false });
      if (it.note) doc.fillColor(C.faint).fontSize(8).text(pdfText(it.note), this.left + 12, doc.y + 1, { width: this.width - 14 });
      doc.y += 3;
      doc.x = this.left;
    }
  }

  bullets(items, { color = C.sub } = {}) {
    const { doc } = this;
    for (const t of items) {
      const text = pdfText(t);
      this.ensure(this.measure(text, { size: 9.5, width: this.width - 14 }) + 3);
      const y = doc.y;
      doc.circle(this.left + 3, y + 5, 1.6).fill(C.faint);
      doc.fillColor(color).font("Helvetica").fontSize(9.5).text(text, this.left + 12, y, { width: this.width - 14, lineGap: 2 });
      doc.y += 2;
      doc.x = this.left;
    }
  }

  /** Table. columns: [{ key, label, width (fraction), mono?, tone?(row)=>tone, link?(row)=>url }] */
  table(columns, rows) {
    const { doc } = this;
    const widths = columns.map((c) => c.width * this.width);
    const pad = 5;
    const header = () => {
      doc.font("Helvetica-Bold").fontSize(8);
      const hh = Math.max(...columns.map((c, i) => doc.heightOfString(pdfText(c.label).toUpperCase(), { width: widths[i] - pad * 2 }))) + 10;
      this.ensure(hh + 24);
      const y = doc.y;
      doc.rect(this.left, y, this.width, hh).fill(C.band2);
      let x = this.left;
      columns.forEach((c, i) => {
        doc.fillColor("#e2e8f0").font("Helvetica-Bold").fontSize(8).text(pdfText(c.label).toUpperCase(), x + pad, y + 5, { width: widths[i] - pad * 2 });
        x += widths[i];
      });
      doc.y = y + hh;
    };
    header();
    rows.forEach((row, r) => {
      const cells = columns.map((c) => pdfText(row[c.key] ?? "-"));
      const h = Math.max(...cells.map((t, i) => this.measure(t, { size: 8.5, font: columns[i].mono ? "Courier" : "Helvetica", width: widths[i] - pad * 2 }))) + pad * 2;
      if (doc.y + h > this.bottom) {
        doc.addPage();
        header();
      }
      const y = doc.y;
      if (r % 2 === 1) doc.rect(this.left, y, this.width, h).fill(C.soft);
      let x = this.left;
      columns.forEach((c, i) => {
        const tone = c.tone?.(row);
        const url = c.link?.(row);
        doc.fillColor(url ? C.link : tone ? C.sev[tone] || C.ink : C.ink)
          .font(c.mono ? "Courier" : tone ? "Helvetica-Bold" : "Helvetica").fontSize(8.5)
          .text(cells[i], x + pad, y + pad, { width: widths[i] - pad * 2, lineGap: 1.5, ...(url ? { link: url } : {}) });
        x += widths[i];
      });
      doc.moveTo(this.left, y + h).lineTo(this.left + this.width, y + h).lineWidth(0.4).strokeColor(C.line).stroke();
      doc.y = y + h;
    });
    this.space(8);
  }

  /** Page numbers + footer line on every page, then close the file. */
  finish(footer) {
    const { doc } = this;
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      const keep = doc.page.margins.bottom;
      doc.page.margins.bottom = 0;
      const y = doc.page.height - 34;
      doc.moveTo(this.left, y - 8).lineTo(this.left + this.width, y - 8).lineWidth(0.5).strokeColor(C.line).stroke();
      doc.fillColor(C.faint).font("Helvetica").fontSize(7.5)
        .text(pdfText(footer), this.left, y, { width: this.width - 70, lineBreak: false, ellipsis: true });
      doc.text(`Page ${i + 1} of ${range.count}`, this.left + this.width - 70, y, { width: 70, align: "right", lineBreak: false });
      doc.page.margins.bottom = keep;
    }
    doc.end();
  }
}
