// Fetch helpers for outside sources: timeout, size cap, one User-Agent,
// and a health mark (OK / failed) for the "Source status" panel.

import { markFail, markOk } from "./health.js";

const USER_AGENT = "VulnIntel/1.0 (local vulnerability research tool)";

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status; // 0 = network / timeout / parse problem
  }
}

async function readCapped(res, maxBytes) {
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new HttpError(0, `response larger than ${Math.round(maxBytes / 1048576)} MB`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

/**
 * Fetch a URL as raw bytes. 404 is not an error: it returns { status: 404, buf: empty }.
 * @param {string} url
 * @param {{source?: string, timeoutMs?: number, maxBytes?: number, headers?: object, accept?: string, method?: string, body?: string, contentType?: string}} opts
 */
export async function fetchBuffer(url, { source, timeoutMs = 15_000, maxBytes = 8 * 1048576, headers = {}, accept = "*/*", method = "GET", body, contentType } = {}) {
  let res;
  try {
    res = await fetch(url, {
      method,
      body,
      headers: { "User-Agent": USER_AGENT, Accept: accept, ...(contentType ? { "Content-Type": contentType } : {}), ...headers },
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "follow",
    });
  } catch (err) {
    const why = err?.name === "TimeoutError" ? "timed out" : "network error";
    markFail(source, why);
    throw new HttpError(0, `${source || "source"}: ${why}`);
  }

  if (res.status === 404) {
    await res.body?.cancel().catch(() => {});
    markOk(source);
    return { status: 404, buf: Buffer.alloc(0) };
  }
  if (!res.ok) {
    await res.body?.cancel().catch(() => {});
    const why = res.status === 403 || res.status === 429 ? `rate limited (HTTP ${res.status})` : `HTTP ${res.status}`;
    markFail(source, why);
    throw new HttpError(res.status, `${source || "source"}: ${why}`);
  }

  try {
    const buf = await readCapped(res, maxBytes);
    markOk(source);
    return { status: res.status, buf };
  } catch (err) {
    const why = err?.name === "TimeoutError" ? "timed out" : err.message || "read failed";
    markFail(source, why);
    throw err instanceof HttpError ? err : new HttpError(0, `${source || "source"}: ${why}`);
  }
}

/** Fetch a URL as UTF-8 text. 404 returns { status: 404, text: "" }. Same options as fetchBuffer. */
export async function fetchText(url, opts = {}) {
  const { status, buf } = await fetchBuffer(url, opts);
  return { status, text: new TextDecoder("utf-8").decode(buf) };
}

/** POST a JSON body and read JSON back. */
export async function postJson(url, payload, opts = {}) {
  return fetchJson(url, { ...opts, method: "POST", body: JSON.stringify(payload), contentType: "application/json" });
}

/** GET JSON. Returns null on 404. */
export async function fetchJson(url, opts = {}) {
  const { status, text } = await fetchText(url, { accept: "application/json", ...opts });
  if (status === 404) return null;
  try {
    return JSON.parse(text);
  } catch {
    markFail(opts.source, "answer was not valid JSON");
    throw new HttpError(0, `${opts.source || "source"}: answer was not valid JSON`);
  }
}
