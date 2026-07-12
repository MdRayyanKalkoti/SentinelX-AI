// ─── Deterministic-First Pipeline Metrics ──────────────────────────────────
// Tracks, per-request, how much of the SentinelX pipeline resolved via
// deterministic rule-gates (source: "rule") versus needing an LLM call
// (source: "llm" / "llm-cached" / "rule+llm"). This is the single number
// (`ruleOnlyPercentage`) that demonstrates the Round 2 "deterministic-first"
// architecture: most traffic should never need to touch an LLM at all.

export type DecisionSource = 'rule' | 'llm' | 'llm-cached' | 'rule+llm';

interface PipelineMetrics {
  totalRequests: number;
  ruleOnlyResolved: number;
  llmInvoked: number;
  degradedResponses: number;
  llmCacheHits: number;
  llmCacheMisses: number;
}

const metrics: PipelineMetrics = {
  totalRequests: 0,
  ruleOnlyResolved: 0,
  llmInvoked: 0,
  degradedResponses: 0,
  llmCacheHits: 0,
  llmCacheMisses: 0,
};

// ── Per-request degradation tracking ────────────────────────────────────────
// A request is "degraded" if at least one agent's LLM/provider call failed
// (timeout, network, provider error) and the agent fell back to its
// deterministic rule-gate result instead of hard-failing the whole pipeline.
const degradedRequests = new Set<string>();

export function markDegraded(correlationId: string): void {
  degradedRequests.add(correlationId);
}

export function isDegraded(correlationId: string): boolean {
  return degradedRequests.has(correlationId);
}

export function clearDegradation(correlationId: string): void {
  degradedRequests.delete(correlationId);
}

export function recordCacheHit(): void {
  metrics.llmCacheHits += 1;
}

export function recordCacheMiss(): void {
  metrics.llmCacheMisses += 1;
}

/**
 * Call once per completed `/v1/execute` request with the list of `source`
 * values produced by each of the 5 pipeline stages.
 */
export function recordRequestOutcome(sources: DecisionSource[], degraded: boolean): void {
  metrics.totalRequests += 1;
  const ruleOnly = sources.every(s => s === 'rule');
  if (ruleOnly) {
    metrics.ruleOnlyResolved += 1;
  } else {
    metrics.llmInvoked += 1;
  }
  if (degraded) metrics.degradedResponses += 1;
}

export function getMetricsSnapshot() {
  const { totalRequests, ruleOnlyResolved, llmInvoked, degradedResponses, llmCacheHits, llmCacheMisses } = metrics;
  return {
    totalRequests,
    ruleOnlyResolved,
    llmInvoked,
    degradedResponses,
    ruleOnlyPercentage: totalRequests > 0 ? Number(((ruleOnlyResolved / totalRequests) * 100).toFixed(2)) : 0,
    llmCache: {
      hits: llmCacheHits,
      misses: llmCacheMisses,
      hitRatePercentage: (llmCacheHits + llmCacheMisses) > 0
        ? Number(((llmCacheHits / (llmCacheHits + llmCacheMisses)) * 100).toFixed(2))
        : 0,
    },
  };
}

// Test-only reset so the regression suite can assert exact counts.
export function __resetMetricsForTests(): void {
  metrics.totalRequests = 0;
  metrics.ruleOnlyResolved = 0;
  metrics.llmInvoked = 0;
  metrics.degradedResponses = 0;
  metrics.llmCacheHits = 0;
  metrics.llmCacheMisses = 0;
  degradedRequests.clear();
}
