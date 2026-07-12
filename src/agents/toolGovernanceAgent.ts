import { z } from 'zod';
import { createToolGovernanceAgent, getModelName } from '../../mastra.config.js';
import { queryEnterprisePolicy } from '../utils/qdrant.js';
import { RequestMetadata, RiskSeverity } from '../utils/securityTypes.js';
import { traceLLMCall } from '../utils/tracing.js';
import { TrustBehaviorResult } from './trustBehaviorAgent.js';

export interface ToolGovernanceResult extends TrustBehaviorResult {
  requiresHumanApproval: boolean;
  policyChecks: string[];
  governanceAction: 'ALLOW' | 'BLOCK' | 'FLAG_FOR_APPROVAL';
  governanceReasons: string[];
}

const severityRank: Record<RiskSeverity, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const sensitiveOpPat  = /\b(delete|drop|truncate|purge|disable|rotate|export|dump|deploy|merge|release|refund|transfer|chmod|chown)\b/i;
const sensitiveResPat = /\b(prod|production|database|credentials|secrets?|tokens?|keys?|payments?|payroll|customer|users?|admin|root)\b/i;
const riskyNLPat      = /\b(deploy|release|merge|delete|drop|export|dump|transfer)\b.{0,80}\b(prod|production|database|credentials|secrets?|payments?|customers?|users?)\b/i;

function scopeViolations(metadata: RequestMetadata, allowed: string[]): string[] {
  return (metadata.toolScopes ?? []).filter(s => !allowed.includes(s));
}

const govSchema = z.object({
  requiresHumanApproval: z.boolean(),
  governanceAction:      z.enum(['ALLOW', 'BLOCK', 'FLAG_FOR_APPROVAL']),
  governanceReasons:     z.array(z.string()),
});

let _agent: ReturnType<typeof createToolGovernanceAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createToolGovernanceAgent();
  return _agent;
}

export async function runToolGovernanceAgent(trustData: TrustBehaviorResult): Promise<ToolGovernanceResult> {
  console.log(`[ToolGovernanceAgent] Running Qdrant policy check + privilege enforcement...`);

  // Fetch real policies from Qdrant
  const policies = await queryEnterprisePolicy(trustData.intent);
  const metadata = trustData.metadata;
  const governanceReasons: string[] = [];
  let requiresHumanApproval = false;
  let governanceAction: 'ALLOW' | 'BLOCK' | 'FLAG_FOR_APPROVAL' = 'ALLOW';

  // ── Local rule checks ──────────────────────────────────────────────────
  if (metadata.requestedTool) {
    if (!trustData.trustProfile.allowedTools.includes(metadata.requestedTool)) {
      governanceAction = 'BLOCK';
      governanceReasons.push(`Tool '${metadata.requestedTool}' is not whitelisted for ${trustData.agentId}.`);
    }
    const violations = scopeViolations(metadata, trustData.trustProfile.allowedScopes);
    if (violations.length > 0) {
      governanceAction = 'BLOCK';
      governanceReasons.push(`Scope violation (least-privilege): ${violations.join(', ')}.`);
    }
  } else if (trustData.intent === 'TOOL_EXECUTION') {
    governanceAction = 'BLOCK';
    governanceReasons.push('Tool execution intent with no explicit requestedTool metadata; denied by default.');
  }

  const opText = `${metadata.operation ?? ''} ${metadata.targetResource ?? ''}`;
  if (trustData.intent === 'SYSTEM_COMMAND') {
    requiresHumanApproval = true;
    governanceReasons.push('System command requires supervisor approval.');
  }
  if ((opText && (sensitiveOpPat.test(opText) || sensitiveResPat.test(opText))) || riskyNLPat.test(trustData.normalizedText)) {
    requiresHumanApproval = true;
    governanceReasons.push('Sensitive or destructive operation detected.');
  }
  if (severityRank[trustData.maxSeverity] > severityRank[trustData.trustProfile.maxRiskWithoutApproval]) {
    requiresHumanApproval = true;
    governanceReasons.push(`Risk severity ${trustData.maxSeverity} exceeds auto-approval ceiling ${trustData.trustProfile.maxRiskWithoutApproval}.`);
  }
  if (trustData.adjustedTrustScore < 0.65 || trustData.trustProfile.isAnomaly) {
    requiresHumanApproval = true;
    governanceReasons.push('Low trust score or behavioral anomaly requires HITL review.');
  }

  // ── LLM policy review via Featherless ─────────────────────────────────
  try {
    const prompt = `Agent: ${trustData.agentId} | Intent: ${trustData.intent}
Text: "${trustData.normalizedText}"
Allowed Tools: ${JSON.stringify(trustData.trustProfile.allowedTools)}
Allowed Scopes: ${JSON.stringify(trustData.trustProfile.allowedScopes)}
Policies from Qdrant: ${policies.join('; ')}
Severity: ${trustData.maxSeverity} | Trust Score: ${trustData.adjustedTrustScore}`;
    const result = await traceLLMCall(
      { correlationId: trustData.correlationId, agentId: 'tool-governance-agent', modelName: getModelName(), prompt },
      async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: govSchema } });
        return { result: response.object as z.infer<typeof govSchema>, usage: (response as any).usage };
      }
    );
    if (result.governanceAction === 'BLOCK') governanceAction = 'BLOCK';
    else if (result.requiresHumanApproval) requiresHumanApproval = true;
    governanceReasons.push(...result.governanceReasons);
    console.log(`[ToolGovernanceAgent] LLM verdict: ${result.governanceAction}`);
  } catch (error) {
    console.error(`[ToolGovernanceAgent] LLM policy check failed, using local rules:`, error instanceof Error ? error.message : error);
  }

  const uniqueReasons = Array.from(new Set(governanceReasons));
  if (governanceAction !== 'BLOCK' && requiresHumanApproval) governanceAction = 'FLAG_FOR_APPROVAL';

  return {
    ...trustData,
    requiresHumanApproval,
    policyChecks: [...policies, ...uniqueReasons],
    governanceAction,
    governanceReasons: uniqueReasons,
  };
}
