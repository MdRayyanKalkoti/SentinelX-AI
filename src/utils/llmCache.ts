// ─── Prompt-hash based LLM response cache ──────────────────────────────────
// Reuses the SHA-256 prompt hash (same one recorded in trace spans) as the
// cache key so identical agent prompts within the TTL window skip the actual
// Featherless API call entirely. Configurable via env so the tradeoff between
// freshness and cost/latency is a deploy-time decision, not a code change.
import { recordCacheHit, recordCacheMiss } from './metrics.js';

interface CacheEntry {
  value: unknown;
  expiresAt: number;
}

const TTL_MS = Number(process.env.LLM_CACHE_TTL_MS ?? 5 * 60 * 1000);
const MAX_SIZE = Number(process.env.LLM_CACHE_MAX_SIZE ?? 500);

const cache = new Map<string, CacheEntry>();

function evictExpired(): void {
  const now = Date.now();
  for (const [key, entry] of cache.entries()) {
    if (entry.expiresAt <= now) cache.delete(key);
  }
}

function evictOldestIfFull(): void {
  if (cache.size < MAX_SIZE) return;
  const oldestKey = cache.keys().next().value;
  if (oldestKey !== undefined) cache.delete(oldestKey);
}

export function getCached<T>(key: string): T | undefined {
  const entry = cache.get(key);
  if (!entry) {
    recordCacheMiss();
    return undefined;
  }
  if (entry.expiresAt <= Date.now()) {
    cache.delete(key);
    recordCacheMiss();
    return undefined;
  }
  recordCacheHit();
  return entry.value as T;
}

export function setCached(key: string, value: unknown, ttlMs: number = TTL_MS): void {
  evictExpired();
  evictOldestIfFull();
  cache.set(key, { value, expiresAt: Date.now() + ttlMs });
}

export function __clearCacheForTests(): void {
  cache.clear();
}

export const LLM_CACHE_TTL_MS = TTL_MS;
export const LLM_CACHE_MAX_SIZE = MAX_SIZE;
