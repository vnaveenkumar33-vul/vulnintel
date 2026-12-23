// Talking to the local VulnIntel server.

export async function getJson(path, { signal } = {}) {
  const res = await fetch(path, { signal, headers: { Accept: "application/json" } });
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (!res.ok) {
    const err = new Error(body?.message || `Request failed (${res.status})`);
    err.status = res.status;
    err.code = body?.error;
    throw err;
  }
  return body;
}

// Every POST carries this header: the server refuses POSTs without it, so
// other websites open in the browser can't send requests to VulnIntel.
const POST_HEADERS = { "X-VulnIntel": "1" };

async function readError(res) {
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  const err = new Error(body?.message || `Request failed (${res.status})`);
  err.status = res.status;
  err.code = body?.error;
  return err;
}

/** POST JSON, read JSON back. */
export async function postJson(path, data, { signal } = {}) {
  const res = await fetch(path, {
    method: "POST",
    signal,
    headers: { ...POST_HEADERS, Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!res.ok) throw await readError(res);
  return res.json();
}

/** Send a file's bytes (nothing is stored on the server). */
export async function uploadFile(path, file, { signal } = {}) {
  const res = await fetch(path, {
    method: "POST",
    signal,
    headers: { ...POST_HEADERS, Accept: "application/json", "Content-Type": "application/octet-stream", "X-Filename": encodeURIComponent(file.name || "upload") },
    body: file,
  });
  if (!res.ok) throw await readError(res);
  return res.json();
}

/** Save text (CSV) made in the browser as a file. */
export function saveText(text, name, type = "text/csv") {
  const url = URL.createObjectURL(new Blob(["﻿", text], { type: `${type};charset=utf-8` }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

/** Download a file (PDF) from the server; keeps the server's file name. With `data`, it is a POST. */
export async function download(path, fallbackName, data) {
  const res = data === undefined
    ? await fetch(path)
    : await fetch(path, { method: "POST", headers: { ...POST_HEADERS, "Content-Type": "application/json" }, body: JSON.stringify(data) });
  if (!res.ok) {
    let msg = "";
    try {
      msg = (await res.json()).message;
    } catch {
      msg = "";
    }
    throw new Error(msg || `Download failed (${res.status})`);
  }
  const blob = await res.blob();
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "")?.[1] || fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return name;
}
