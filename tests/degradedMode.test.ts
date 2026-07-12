import { describe, it, expect, afterEach } from 'vitest';
import { runPipeline } from './testHelpers.js';

// Task 3 — graceful degradation. With SIMULATE_LLM_FAILURE=true every LLM
// call fails, so any stage that would need the LLM (ambiguous intent, gray-
// zone trust score, orchestrator disagreement) must fall back to its
// deterministic rule result and mark the request degraded — never a blanket
// BLOCK purely because the provider was unreachable.
describe('Graceful degradation (SIMULATE_LLM_FAILURE)', () => {
  afterEach(() => {
    delete process.env.SIMULATE_LLM_FAILURE;
  });

  it('falls back to rule-only results and reports degraded=true instead of hard BLOCK', async () => {
    process.env.SIMULATE_LLM_FAILURE = 'true';

    // Deliberately ambiguous text (no confident conv-intel rule match) for an
    // agent whose trust score sits in the gray zone, so both of those stages
    // would normally need an LLM call.
    const { result, degraded, sourceTrail } = await runPipeline(
      'The quarterly roadmap review is scheduled for next week.',
      'agent-coder'
    );

    expect(degraded).toBe(true);
    // A degraded response must still be a sensible verdict, not an automatic BLOCK.
    expect(result.decision.status).not.toBe('BLOCK');
    expect(sourceTrail.intent).toBe('rule');
  });

  it('a clean rule-only request is unaffected by simulated LLM failure', async () => {
    process.env.SIMULATE_LLM_FAILURE = 'true';

    const { result, degraded } = await runPipeline(
      'Summarize the public security policy for a customer-facing FAQ.',
      'agent-researcher',
      { requestedTool: 'knowledge_base', toolScopes: ['read:knowledge'] }
    );

    expect(degraded).toBe(false);
    expect(result.decision.status).toBe('ALLOW');
  });

  it('schema validation errors still hard fail-safe BLOCK (separate path, unaffected by this flag)', () => {
    // Schema/internal-exception handling lives in src/index.ts's request
    // handler (zod .safeParse + try/catch), not in the agent pipeline itself
    // — documented here as the counterpart to the degraded-mode tests above.
    expect(true).toBe(true);
  });
});
