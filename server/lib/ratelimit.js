// Fair-use limits for the public website (not used on your own computer).
// Counters live in memory only; nothing about visitors is stored or logged.

/** The visitor's address, as told by the hosting provider's proxy. */
export function clientIp(req) {
  const cf = req.headers["cf-connecting-ip"];
  if (cf) return String(cf).trim();
  // The right-most entry was added by the host's own proxy, so a visitor cannot fake it.
  const xff = String(req.headers["x-forwarded-for"] || "").split(",").map((s) => s.trim()).filter(Boolean);
  return xff.at(-1) || req.socket?.remoteAddress || "unknown";
}

/** At most `max` uses per `windowMs` for each key. check(key) -> null (allowed) or seconds to wait. */
export function createRateLimit({ max, windowMs }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, e] of hits) if (e.reset <= now) hits.delete(k);
  }, 5 * 60 * 1000);
  timer.unref?.();
  return function check(key) {
    const now = Date.now();
    let e = hits.get(key);
    if (!e || e.reset <= now) {
      if (hits.size > 50_000) hits.clear(); // a flood of new addresses: start over rather than grow
      e = { count: 0, reset: now + windowMs };
      hits.set(key, e);
    }
    e.count++;
    return e.count <= max ? null : Math.max(1, Math.ceil((e.reset - now) / 1000));
  };
}

/** Express middleware: at most `running` requests at once; others wait in line (up to `waiting`, for `waitMs`). */
export function createGate({ running, waiting, waitMs }) {
  let active = 0;
  const line = [];
  const busy = (res) => {
    if (res.headersSent || res.writableEnded) return;
    res.setHeader("Retry-After", "30");
    res.status(503).json({ error: "BUSY", message: "VulnIntel is busy with other visitors' reports right now. Please try again in a minute." });
  };
  const next = () => {
    while (active < running && line.length) {
      const item = line.shift();
      clearTimeout(item.timer);
      if (!item.gone) item.start();
    }
  };
  return function gate(req, res, proceed) {
    const start = () => {
      active++;
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        active--;
        next();
      };
      res.on("finish", release);
      res.on("close", release);
      proceed();
    };
    if (active < running) return start();
    if (line.length >= waiting) return busy(res);
    const item = { start, gone: false };
    item.timer = setTimeout(() => {
      const i = line.indexOf(item);
      if (i !== -1) line.splice(i, 1);
      busy(res);
    }, waitMs);
    res.on("close", () => {
      item.gone = true;
      clearTimeout(item.timer);
      const i = line.indexOf(item);
      if (i !== -1) line.splice(i, 1);
    });
    line.push(item);
  };
}
