import { randomUUID } from 'node:crypto';
import { runConvIntelAgent } from '../src/agents/convIntelAgent.js';
import { runSecurityAnalysisAgent } from '../src/agents/securityAnalysisAgent.js';
import { runTrustBehaviorAgent } from '../src/agents/trustBehaviorAgent.js';
import { runToolGovernanceAgent } from '../src/agents/toolGovernanceAgent.js';
import { runSecurityOrchestratorAgent } from '../src/agents/securityOrchestratorAgent.js';
import { RequestMetadata } from '../src/utils/securityTypes.js';
import { isDegraded, clearDegradation } from '../src/utils/metrics.js';

/**
 * Mirrors the sequential pipeline in src/index.ts so tests exercise the real
 * agent code (rule-gates, LLM fallbacks, source tracking) without needing an
 * HTTP server or a live Featherless/Qdrant connection.
 */
export async function runPipeline(text: string, agentId: string, metadata: RequestMetadata = {}) {
  const correlationId = randomUUID();
  const sessionId = `session-${correlationId}`;

  const normalized = await runConvIntelAgent(text, sessionId, agentId, metadata, correlationId);
  const analysis = await runSecurityAnalysisAgent(normalized);
  const trustData = await runTrustBehaviorAgent(analysis);
  const govData = await runToolGovernanceAgent(trustData);
  const result = await runSecurityOrchestratorAgent(govData);

  const sourceTrail = {
    intent: normalized.intentSource,
    analysis: analysis.analysisSource,
    trust: trustData.trustSource,
    governance: govData.governanceSource,
    orchestrator: result.decision.source,
  };
  const degraded = isDegraded(correlationId);
  clearDegradation(correlationId);

  return { result, sourceTrail, degraded, correlationId };
}
