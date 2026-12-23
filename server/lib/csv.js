// Small CSV reader: quotes, "" escapes, commas and new lines inside quotes.
// Also handles a UTF-8 BOM and ; or tab separated files (auto-detected).

/**
 * Read CSV one row at a time: onRow(cells) for every non-empty row. Values
 * are cut out of the text in one piece (not built letter by letter), so a
 * large file needs little memory and no full table is built.
 */
export function eachCsvRow(text, sep, onRow) {
  let s = String(text || "");
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  if (!sep) {
    const firstLine = s.slice(0, s.indexOf("\n") === -1 ? s.length : s.indexOf("\n"));
    const count = (ch) => firstLine.split(ch).length - 1;
    sep = [",", ";", "\t"].sort((a, b) => count(b) - count(a))[0];
  }
  const SEP = sep.charCodeAt(0);
  const n = s.length;
  // plain text up to the next separator or line end
  const plainEnd = (k) => {
    while (k < n) {
      const c = s.charCodeAt(k);
      if (c === SEP || c === 10 || c === 13) break;
      k++;
    }
    return k;
  };
  const emit = (row) => {
    if (row.length > 1 || row[0].trim() !== "") onRow(row);
  };
  let row = [];
  let i = 0;
  while (i < n) {
    let field = "";
    // a field is plain text and quoted parts in any mix ("" inside quotes = one ")
    for (;;) {
      if (s.charCodeAt(i) === 34) {
        let j = i + 1;
        let escaped = false;
        for (;;) {
          j = s.indexOf('"', j);
          if (j === -1) { j = n; break; }
          if (s.charCodeAt(j + 1) === 34) { escaped = true; j += 2; continue; }
          break;
        }
        const part = s.slice(i + 1, j);
        field += escaped ? part.replace(/""/g, '"') : part;
        i = Math.min(j + 1, n);
      } else {
        const k = plainEnd(i);
        const q = s.indexOf('"', i);
        const stop = q !== -1 && q < k ? q : k;
        field += s.slice(i, stop);
        i = stop;
      }
      if (i >= n) break;
      const c = s.charCodeAt(i);
      if (c === SEP || c === 10 || c === 13) break;
    }
    row.push(field);
    if (i >= n) break;
    const c = s.charCodeAt(i);
    if (c === SEP) {
      i++;
      if (i >= n) row.push("");
      continue;
    }
    i += c === 13 && s.charCodeAt(i + 1) === 10 ? 2 : 1;
    emit(row);
    row = [];
  }
  if (row.length) emit(row);
}

export function parseCsv(text, sep = null) {
  const rows = [];
  eachCsvRow(text, sep, (r) => rows.push(r));
  return rows;
}

/** Make a cell safe for Excel (no formula injection) and quote it. */
export function csvCell(value) {
  let v = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;
  return /[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}
