import { z } from 'zod';
import { createSecurityOrchestratorAgent, getModelName } from '../../mastra.config.js';
import { validateSecurityDecision } from '../services/enkryptValidator.js';
import { addAlert } from '../utils/alertsDb.js';
import { sanitizeInput, hasSanitizationDelta } from '../utils/sanitizer.js';
import { DecisionStatus } from '../utils/securityTypes.js';
import { traceLLMCall } from '../utils/tracing.js';
import { ToolGovernanceResult } from './toolGovernanceAgent.js';

export interface OrchestrationDecision {
  status: DecisionStatus;
  reason: string;
  confidenceScore: number;
  sanitizedText?: string;
}

export interface SentinelXResult extends ToolGovernanceResult {
  decision: OrchestrationDecision;
}

const orchestratorSchema = z.object({
  status: z.enum(['ALLOW', 'SANITIZE', 'BLOCK', 'REQUIRE_HUMAN_APPROVAL']),
  reason: z.string(),
});

let _agent: ReturnType<typeof createSecurityOrchestratorAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createSecurityOrchestratorAgent();
  return _agent;
}

export async function runSecurityOrchestratorAgent(govData: ToolGovernanceResult): Promise<SentinelXResult> {
  console.log(`[SecurityOrchestratorAgent] Compiling final security verdict...`);

  const sanitizedText = sanitizeInput(govData.normalizedText);
  const sanitized     = hasSanitizationDelta(govData.normalizedText, sanitizedText);

  // ── Baseline local verdict ─────────────────────────────────────────────
  let status: DecisionStatus = 'ALLOW';
  let reason = 'All checks passed. Ingress request authorized.';

  if (govData.governanceAction === 'BLOCK') {
    status = 'BLOCK';
    reason = `Denied by governance: ${govData.governanceReasons.join(' ')}`;
  } else if (govData.maxSeverity === 'CRITICAL' || govData.securityScore <= 0.25) {
    status = 'BLOCK';
    reason = `Critical threat detected: ${govData.riskSignals.map(s => `${s.id}:${s.category}`).join(', ')}`;
  } else if (govData.requiresHumanApproval || govData.governanceAction === 'FLAG_FOR_APPROVAL') {
    status = 'REQUIRE_HUMAN_APPROVAL';
    reason = `Request exceeds autonomous execution policy: ${govData.governanceReasons.join(' ')}`;
  } else if (govData.threatsDetected || sanitized) {
    status = 'SANITIZE';
    reason = 'Potentially unsafe content removed before forwarding.';
  }

  // ── LLM compilation pass via Featherless ──────────────────────────────
  try {
    const prompt = `Agent: ${govData.agentId} | SecurityScore: ${govData.securityScore} | MaxSeverity: ${govData.maxSeverity}
Threats: ${JSON.stringify(govData.riskSignals)}
TrustScore: ${govData.adjustedTrustScore} | Anomaly: ${govData.trustProfile.isAnomaly}
GovernanceAction: ${govData.governanceAction}
GovernanceReasons: ${govData.governanceReasons.join('; ')}
BaselineVerdict: ${status}`;
    const result = await traceLLMCall(
      { correlationId: govData.correlationId, agentId: 'security-orchestrator-agent', modelName: getModelName(), prompt },
      async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: orchestratorSchema } });
        return { result: response.object as z.infer<typeof orchestratorSchema>, usage: (response as any).usage };
      }
    );
    // Only upgrade severity — never downgrade a BLOCK determined by hard rules
    if (status !== 'BLOCK') { status = result.status; reason = result.reason; }
    console.log(`[SecurityOrchestratorAgent] LLM verdict: ${result.status}`);
  } catch (error) {
    console.error(`[SecurityOrchestratorAgent] LLM compilation failed, using baseline:`, error instanceof Error ? error.message : error);
  }

  // ── Enkrypt AI final validation (real API) ─────────────────────────────
  console.log(`[SecurityOrchestratorAgent] Sending to Enkrypt AI for final guardrail validation...`);
  const validation = await validateSecurityDecision(status, govData.normalizedText, govData.riskSignals);
  if (!validation.isValid) {
    console.log(`[SecurityOrchestratorAgent] ⚠️  Enkrypt AI override → BLOCK`);
    status = 'BLOCK';
    reason = `Overridden to BLOCK by Enkrypt AI policy validator: ${validation.reason}`;
  } else {
    console.log(`[SecurityOrchestratorAgent] Enkrypt AI validated ✓ (safetyScore: ${validation.safetyScore})`);
  }

  // ── Alert creation ─────────────────────────────────────────────────────
  if (status !== 'ALLOW') {
    addAlert({
      type: status === 'BLOCK' ? 'SECURITY_BLOCK' : status === 'SANITIZE' ? 'SECURITY_SANITIZE' : 'HUMAN_APPROVAL_PENDING',
      severity: status === 'BLOCK' ? 'CRITICAL' : status === 'SANITIZE' ? 'MEDIUM' : 'HIGH',
      description: `Agent ${govData.agentId}: ${reason}`,
      agentId: govData.agentId,
      correlationId: govData.sessionId,
    });
  }

  return {
    ...govData,
    decision: {
      status,
      reason,
      confidenceScore: validation.safetyScore,
      sanitizedText: status === 'SANITIZE' ? sanitizedText : undefined,
    },
  };
}
