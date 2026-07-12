// ─── Known limitation (Task 6) ──────────────────────────────────────────────
// This is a deliberately simple in-memory, per-process token bucket. It does
// NOT share state across horizontally-scaled instances (each replica enforces
// its own independent limit) and it resets on every restart/deploy. That is
// acceptable for a single-instance demo/hackathon deployment. A production
// multi-instance deployment would need a shared backing store (e.g. Redis
// INCR + EXPIRE, or a sliding-window log in Redis/Postgres) instead — not
// implemented here to avoid over-engineering beyond what this project needs.
interface Bucket {
  count: number;
  resetAt: number;
}

const buckets = new Map<string, Bucket>();

const WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS ?? 60_000);
const MAX_REQUESTS = Number(process.env.RATE_LIMIT_MAX ?? 60);

export function checkRateLimit(key: string): { allowed: boolean; retryAfterSeconds: number; remaining: number } {
  const now = Date.now();
  const existing = buckets.get(key);

  if (!existing || existing.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + WINDOW_MS });
    return { allowed: true, retryAfterSeconds: 0, remaining: MAX_REQUESTS - 1 };
  }

  if (existing.count >= MAX_REQUESTS) {
    return {
      allowed: false,
      retryAfterSeconds: Math.ceil((existing.resetAt - now) / 1000),
      remaining: 0
    };
  }

  existing.count += 1;
  return {
    allowed: true,
    retryAfterSeconds: 0,
    remaining: Math.max(0, MAX_REQUESTS - existing.count)
  };
}
