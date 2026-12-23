// Live health of every outside source, kept in memory only (nothing on disk).
// Each source registers once; every fetch marks it OK or failed.

const sources = new Map();

export function registerSource(id, name, home = null) {
  if (!sources.has(id)) {
    sources.set(id, { id, name, home, ok: null, lastOkAt: null, lastError: null, lastErrorAt: null });
  }
}

export function markOk(id) {
  const s = sources.get(id);
  if (!s) return;
  s.ok = true;
  s.lastOkAt = new Date().toISOString();
}

export function markFail(id, reason) {
  const s = sources.get(id);
  if (!s) return;
  s.ok = false;
  s.lastError = String(reason || "failed").slice(0, 160);
  s.lastErrorAt = new Date().toISOString();
}

export function healthSnapshot() {
  return [...sources.values()].map((s) => ({ ...s }));
}
