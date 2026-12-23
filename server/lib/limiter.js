// Keeps calls under a source's free limit (NVD: 5 calls per 30 s without a
// key). Calls wait in line instead of failing.

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function createLimiter({ max, windowMs }) {
  const stamps = [];
  let line = Promise.resolve();

  return function schedule(task) {
    const turn = line.then(async () => {
      for (;;) {
        const now = Date.now();
        while (stamps.length && now - stamps[0] >= windowMs) stamps.shift();
        if (stamps.length < max) break;
        await sleep(windowMs - (now - stamps[0]) + 50);
      }
      stamps.push(Date.now());
    });
    line = turn.catch(() => {});
    return turn.then(task);
  };
}
