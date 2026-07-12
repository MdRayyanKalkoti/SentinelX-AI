import { z } from 'zod';
import { createTrustBehaviorAgent, getModelName } from '../../mastra.config.js';
import { getAgentTrustProfile, TrustProfile } from '../utils/qdrant.js';
import { traceLLMCall } from '../utils/tracing.js';
import { SecurityAnalysisResult } from './securityAnalysisAgent.js';

export interface TrustBehaviorResult extends SecurityAnalysisResult {
  trustProfile: TrustProfile;
  adjustedTrustScore: number;
  driftPenaltyApplied: number;
}

const trustSchema = z.object({
  isAnomaly:     z.boolean(),
  anomalyReason: z.string(),
});

let _agent: ReturnType<typeof createTrustBehaviorAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createTrustBehaviorAgent();
  return _agent;
}

export async function runTrustBehaviorAgent(analysis: SecurityAnalysisResult): Promise<TrustBehaviorResult> {
  console.log(`[TrustBehaviorAgent] Querying Qdrant trust profile for agent: "${analysis.agentId}"...`);

  // Fetch real trust profile from Qdrant
  const trustProfile = await getAgentTrustProfile(analysis.agentId);
  let isAnomaly = trustProfile.isAnomaly;

  // LLM behavioral drift check
  try {
    const prompt = `Agent: ${analysis.agentId} | Intent: ${analysis.intent} | Text: "${analysis.normalizedText}"
Allowed Tools: ${JSON.stringify(trustProfile.allowedTools)}
Allowed Scopes: ${JSON.stringify(trustProfile.allowedScopes)}
Base Trust: ${trustProfile.baseTrustScore} | Historical Drift: ${trustProfile.historicalDrift}`;
    const result = await traceLLMCall(
      { correlationId: analysis.correlationId, agentId: 'trust-behavior-agent', modelName: getModelName(), prompt },
      async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: trustSchema } });
        return { result: response.object as z.infer<typeof trustSchema>, usage: (response as any).usage };
      }
    );
    if (result.isAnomaly) isAnomaly = true;
    console.log(`[TrustBehaviorAgent] Anomaly=${isAnomaly}: ${result.anomalyReason}`);
  } catch (error) {
    console.error(`[TrustBehaviorAgent] LLM trust check failed, using Qdrant profile:`, error instanceof Error ? error.message : error);
  }

  const anomalyPenalty       = isAnomaly ? 0.2 : 0;
  const driftPenaltyApplied  = Number(Math.min(0.3, trustProfile.historicalDrift + anomalyPenalty).toFixed(2));
  const adjustedTrustScore   = Number(Math.max(0, trustProfile.baseTrustScore * analysis.securityScore - driftPenaltyApplied).toFixed(2));

  console.log(`[TrustBehaviorAgent] Trust score: ${adjustedTrustScore} (drift penalty: ${driftPenaltyApplied})`);
  return { ...analysis, trustProfile: { ...trustProfile, isAnomaly }, adjustedTrustScore, driftPenaltyApplied };
}
