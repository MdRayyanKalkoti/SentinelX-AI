import { z } from 'zod';
import { createSecurityOrchestratorAgent, getModelName } from '../../mastra.config.js';
import { validateSecurityDecision } from '../services/enkryptValidator.js';
import { addAlert } from '../utils/alertsDb.js';
import { sanitizeInput, hasSanitizationDelta } from '../utils/sanitizer.js';
import { DecisionStatus } from '../utils/securityTypes.js';
import { invokeLLM } from '../utils/llmInvoker.js';
import type { DecisionSource } from '../utils/metrics.js';
import { ToolGovernanceResult } from './toolGovernanceAgent.js';

export interface OrchestrationDecision {
  status: DecisionStatus;
  reason: string;
  confidenceScore: number;
  sanitizedText?: string;
  source: DecisionSource;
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

/**
 * Task 1 — Security Orchestrator rule-gate: only escalate to the "final
 * compilation" LLM pass when upstream signals actually disagree with each
 * other. When the security-analysis threat flag, the trust/anomaly flag, and
 * the governance action all point the same direction, the deterministic
 * baseline verdict below is already unambiguous and the LLM would just be
 * restating it.
 */
function findUpstreamDisagreement(govData: ToolGovernanceResult): string | null {
  const threatFlag     = govData.threatsDetected;
  const anomalyFlag     = govData.trustProfile.isAnomaly;
  const governanceFlag  = govData.governanceAction !== 'ALLOW';

  const flags = [threatFlag, anomalyFlag, governanceFlag];
  const allAgree = flags.every(f => f === flags[0]);
  if (allAgree) return null;

  return `Security analysis threatsDetected=${threatFlag}, trust anomaly=${anomalyFlag}, governance action=${govData.governanceAction} do not all agree.`;
}

export async function runSecurityOrchestratorAgent(govData: ToolGovernanceResult): Promise<SentinelXResult> {
  console.log(`[SecurityOrchestratorAgent] Compiling final security verdict...`);

  const sanitizedText = sanitizeInput(govData.normalizedText);
  const sanitized     = hasSanitizationDelta(govData.normalizedText, sanitizedText);

  // ── Baseline deterministic verdict ─────────────────────────────────────
  let status: DecisionStatus = 'ALLOW';
  let reason = 'All checks passed. Ingress request authorized.';
  let orchestratorSource: DecisionSource = 'rule';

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

  const disagreement = findUpstreamDisagreement(govData);
  if (!disagreement) {
    console.log(`[SecurityOrchestratorAgent] Upstream signals agree — resolving deterministically without LLM (source=rule).`);
  } else {
    console.log(`[SecurityOrchestratorAgent] Upstream disagreement detected, escalating to LLM compilation pass: ${disagreement}`);
    try {
      const prompt = `Agent: ${govData.agentId} | SecurityScore: ${govData.securityScore} | MaxSeverity: ${govData.maxSeverity}
Threats: ${JSON.stringify(govData.riskSignals)}
TrustScore: ${govData.adjustedTrustScore} | Anomaly: ${govData.trustProfile.isAnomaly}
GovernanceAction: ${govData.governanceAction}
GovernanceReasons: ${govData.governanceReasons.join('; ')}
BaselineVerdict: ${status}
Disagreement: ${disagreement}`;
      const { result, source } = await invokeLLM({
        correlationId: govData.correlationId,
        agentId: 'security-orchestrator-agent',
        modelName: getModelName(),
        prompt,
        fn: async () => {
          const agent = getAgent();
          const response = await agent.generate(prompt, { structuredOutput: { schema: orchestratorSchema } });
          return { result: response.object as z.infer<typeof orchestratorSchema>, usage: (response as any).usage };
        },
      });
      // Only upgrade severity — never downgrade a BLOCK determined by hard rules
      if (status !== 'BLOCK') { status = result.status; reason = result.reason; }
      orchestratorSource = 'rule+llm';
      console.log(`[SecurityOrchestratorAgent] LLM verdict: ${result.status} (source=${source})`);
    } catch (error) {
      console.error(`[SecurityOrchestratorAgent] LLM compilation failed, using baseline:`, error instanceof Error ? error.message : error);
      orchestratorSource = 'rule';
    }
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
      source: orchestratorSource,
    },
  };
}
