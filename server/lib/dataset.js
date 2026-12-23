// A big public list (Metasploit, Exploit-DB, Nuclei ...) downloaded at most
// once per TTL and turned into a CVE -> entries map, in memory only. If a
// refresh fails, the last good copy is kept.

export function createDataset({ ttlMs, load }) {
  let current = null;
  let loadedAt = 0;
  let inflight = null;

  async function get() {
    if (current && Date.now() - loadedAt < ttlMs) return current;
    if (inflight) return inflight;
    inflight = (async () => {
      try {
        current = await load();
        loadedAt = Date.now();
        return current;
      } catch (err) {
        if (current) return current;
        throw err;
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  }

  return { get };
}
