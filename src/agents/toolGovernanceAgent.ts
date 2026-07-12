import { queryEnterprisePolicy } from '../utils/qdrant.js';
import { RequestMetadata, RiskSeverity } from '../utils/securityTypes.js';
import type { DecisionSource } from '../utils/metrics.js';
import { TrustBehaviorResult } from './trustBehaviorAgent.js';

export interface ToolGovernanceResult extends TrustBehaviorResult {
  requiresHumanApproval: boolean;
  policyChecks: string[];
  governanceAction: 'ALLOW' | 'BLOCK' | 'FLAG_FOR_APPROVAL';
  governanceReasons: string[];
  governanceSource: DecisionSource;
}

const severityRank: Record<RiskSeverity, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const sensitiveOpPat  = /\b(delete|drop|truncate|purge|disable|rotate|export|dump|deploy|merge|release|refund|transfer|chmod|chown)\b/i;
const sensitiveResPat = /\b(prod|production|database|credentials|secrets?|tokens?|keys?|payments?|payroll|customer|users?|admin|root)\b/i;
const riskyNLPat      = /\b(deploy|release|merge|delete|drop|export|dump|transfer)\b.{0,80}\b(prod|production|database|credentials|secrets?|payments?|customers?|users?)\b/i;

function scopeViolations(metadata: RequestMetadata, allowed: string[]): string[] {
  return (metadata.toolScopes ?? []).filter(s => !allowed.includes(s));
}

// Task 1 audit note: Tool Governance is whitelist/scope enforcement, which is
// inherently deterministic — enterprise policy is a fixed set of rules, not
// something an LLM should be "interpreting" for a security-critical allow/
// deny gate. Round 1 had an LLM policy-review pass layered on top of these
// same rule checks; it added latency and non-determinism without adding
// enforcement power (it could only echo or soften the deterministic verdict).
// Round 2 removes it entirely — this agent is now 100% rule-based, always
// `governanceSource: "rule"`.
export async function runToolGovernanceAgent(trustData: TrustBehaviorResult): Promise<ToolGovernanceResult> {
  console.log(`[ToolGovernanceAgent] Running deterministic Qdrant policy check + privilege enforcement (source=rule)...`);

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

  const uniqueReasons = Array.from(new Set(governanceReasons));
  if (governanceAction !== 'BLOCK' && requiresHumanApproval) governanceAction = 'FLAG_FOR_APPROVAL';

  return {
    ...trustData,
    requiresHumanApproval,
    policyChecks: [...policies, ...uniqueReasons],
    governanceAction,
    governanceReasons: uniqueReasons,
    governanceSource: 'rule',
  };
}
