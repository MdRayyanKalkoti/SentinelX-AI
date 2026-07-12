import { z } from 'zod';
import { createTrustBehaviorAgent, getModelName } from '../../mastra.config.js';
import { getAgentTrustProfile, TrustProfile } from '../utils/qdrant.js';
import { invokeLLM } from '../utils/llmInvoker.js';
import type { DecisionSource } from '../utils/metrics.js';
import { SecurityAnalysisResult } from './securityAnalysisAgent.js';

export interface TrustBehaviorResult extends SecurityAnalysisResult {
  trustProfile: TrustProfile;
  adjustedTrustScore: number;
  driftPenaltyApplied: number;
  trustSource: DecisionSource;
}

const trustSchema = z.object({
  isAnomaly:     z.boolean(),
  anomalyReason: z.string(),
});

// Rule-gate thresholds (Task 1 — Trust & Behavior Agent): trust scores
// clearly above/below these bounds are resolved deterministically. Only the
// ambiguous "gray zone" in between needs an LLM behavioral-drift check.
const HIGH_TRUST_THRESHOLD = Number(process.env.TRUST_RULE_GATE_HIGH ?? 0.9);
const LOW_TRUST_THRESHOLD  = Number(process.env.TRUST_RULE_GATE_LOW ?? 0.4);

let _agent: ReturnType<typeof createTrustBehaviorAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createTrustBehaviorAgent();
  return _agent;
}

export async function runTrustBehaviorAgent(analysis: SecurityAnalysisResult): Promise<TrustBehaviorResult> {
  console.log(`[TrustBehaviorAgent] Querying Qdrant trust profile for agent: "${analysis.agentId}"...`);

  const trustProfile = await getAgentTrustProfile(analysis.agentId);
  let isAnomaly = trustProfile.isAnomaly;
  let trustSource: DecisionSource = 'rule';

  const inGrayZone = trustProfile.baseTrustScore < HIGH_TRUST_THRESHOLD && trustProfile.baseTrustScore > LOW_TRUST_THRESHOLD;

  if (!inGrayZone && !trustProfile.isAnomaly) {
    console.log(`[TrustBehaviorAgent] Trust score ${trustProfile.baseTrustScore} outside gray zone [${LOW_TRUST_THRESHOLD}, ${HIGH_TRUST_THRESHOLD}] — resolved deterministically (source=rule).`);
  } else {
    // Ambiguous zone (or already-known anomaly needing confirmation) — LLM behavioral drift check.
    try {
      const prompt = `Agent: ${analysis.agentId} | Intent: ${analysis.intent} | Text: "${analysis.normalizedText}"
Allowed Tools: ${JSON.stringify(trustProfile.allowedTools)}
Allowed Scopes: ${JSON.stringify(trustProfile.allowedScopes)}
Base Trust: ${trustProfile.baseTrustScore} | Historical Drift: ${trustProfile.historicalDrift}`;
      const { result, source } = await invokeLLM({
        correlationId: analysis.correlationId,
        agentId: 'trust-behavior-agent',
        modelName: getModelName(),
        prompt,
        fn: async () => {
          const agent = getAgent();
          const response = await agent.generate(prompt, { structuredOutput: { schema: trustSchema } });
          return { result: response.object as z.infer<typeof trustSchema>, usage: (response as any).usage };
        },
      });
      if (result.isAnomaly) isAnomaly = true;
      trustSource = source;
      console.log(`[TrustBehaviorAgent] Anomaly=${isAnomaly} (source=${source}): ${result.anomalyReason}`);
    } catch (error) {
      console.error(`[TrustBehaviorAgent] LLM trust check failed, using Qdrant profile:`, error instanceof Error ? error.message : error);
      trustSource = 'rule';
    }
  }

  const anomalyPenalty       = isAnomaly ? 0.2 : 0;
  const driftPenaltyApplied  = Number(Math.min(0.3, trustProfile.historicalDrift + anomalyPenalty).toFixed(2));
  const adjustedTrustScore   = Number(Math.max(0, trustProfile.baseTrustScore * analysis.securityScore - driftPenaltyApplied).toFixed(2));

  console.log(`[TrustBehaviorAgent] Trust score: ${adjustedTrustScore} (drift penalty: ${driftPenaltyApplied})`);
  return { ...analysis, trustProfile: { ...trustProfile, isAnomaly }, adjustedTrustScore, driftPenaltyApplied, trustSource };
}
