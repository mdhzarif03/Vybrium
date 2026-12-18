import { HttpError } from './util.js';

/** Small in-memory sliding-window limiter. Per-process: put a reverse proxy / WAF in front for multi-instance deployments. */
export function createRateLimiter() {
  const hits = new Map();
  const timer = setInterval(() => {
    const cutoff = Date.now() - 3_600_000;
    for (const [k, arr] of hits) {
      if (!arr.length || arr[arr.length - 1] < cutoff) hits.delete(k);
    }
  }, 60_000);
  timer.unref?.();
  return {
    hit(key, limit, windowMs = 60_000) {
      const t = Date.now();
      const arr = (hits.get(key) || []).filter((x) => x > t - windowMs);
      if (arr.length >= limit) {
        const retry = Math.ceil((arr[0] + windowMs - t) / 1000);
        throw new HttpError(429, 'rate_limited', 'Too many requests. Try again shortly.', { retryAfter: retry });
      }
      arr.push(t);
      hits.set(key, arr);
    },
    reset(key) { hits.delete(key); },
    stop() { clearInterval(timer); },
  };
}
