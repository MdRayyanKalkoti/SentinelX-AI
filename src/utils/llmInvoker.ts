// ─── Shared LLM invocation helper ──────────────────────────────────────────
// Centralizes the three cross-cutting Round 2 concerns so every agent's
// rule-gate → LLM fallback logic stays simple:
//   1. Prompt-hash cache lookup (Task 2)
//   2. SIMULATE_LLM_FAILURE test hook + degraded-mode marking (Task 3)
//   3. OTel tracing with a `source` attribute (Task 4)
import crypto from 'node:crypto';
import { traceLLMCall } from './tracing.js';
import { getCached, setCached } from './llmCache.js';
import { markDegraded } from './metrics.js';
import type { DecisionSource } from './metrics.js';

export function hashPrompt(prompt: string): string {
  return crypto.createHash('sha256').update(prompt).digest('hex').slice(0, 16);
}

export interface LLMInvocation<T> {
  result: T;
  source: DecisionSource;
}

/**
 * Runs an LLM-backed agent step with caching, simulated-failure support, and
 * tracing. Throws on genuine failure (provider down, timeout) so the calling
 * agent's existing try/catch can fall back to its rule-based result — the
 * caller is responsible for calling `markDegraded` is already handled here.
 */
export async function invokeLLM<T>(params: {
  correlationId: string;
  agentId: string;
  modelName: string;
  prompt: string;
  fn: () => Promise<{ result: T; usage?: { promptTokens?: number; completionTokens?: number; totalTokens?: number } }>;
}): Promise<LLMInvocation<T>> {
  const promptHash = hashPrompt(params.prompt);
  const cacheKey = `${params.agentId}:${promptHash}`;

  const cached = getCached<T>(cacheKey);
  if (cached !== undefined) {
    console.log(`[LLMCache] Hit for agent=${params.agentId} promptHash=${promptHash}`);
    return { result: cached, source: 'llm-cached' };
  }

  if (process.env.SIMULATE_LLM_FAILURE === 'true') {
    markDegraded(params.correlationId);
    throw new Error('Simulated LLM provider timeout (SIMULATE_LLM_FAILURE=true)');
  }

  try {
    const result = await traceLLMCall(
      { correlationId: params.correlationId, agentId: params.agentId, modelName: params.modelName, prompt: params.prompt, source: 'llm' },
      params.fn
    );
    setCached(cacheKey, result);
    return { result, source: 'llm' };
  } catch (error) {
    markDegraded(params.correlationId);
    throw error;
  }
}
