// Small in-memory cache (nothing on disk; gone when VulnIntel stops).
// Same key asked twice at once = one fetch. Failed fetches are not kept.

export function createCache({ ttlMs, max = 300 }) {
  const map = new Map();

  return {
    get(key, loader, ttl = ttlMs) {
      const now = Date.now();
      const hit = map.get(key);
      if (hit && hit.expires > now) return hit.promise;

      const promise = Promise.resolve().then(loader);
      map.set(key, { promise, expires: now + ttl });
      promise.catch(() => {
        if (map.get(key)?.promise === promise) map.delete(key);
      });
      while (map.size > max) map.delete(map.keys().next().value);
      return promise;
    },
    delete(key) {
      map.delete(key);
    },
    clear() {
      map.clear();
    },
  };
}
