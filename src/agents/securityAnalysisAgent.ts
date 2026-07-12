import { z } from 'zod';
import { createSecurityAnalysisAgent } from '../../mastra.config.js';
import { detectAttackSignature, AttackSignature } from '../utils/qdrant.js';
import { RiskSeverity, RiskSignal } from '../utils/securityTypes.js';
import { NormalizedInput } from './convIntelAgent.js';

export interface SecurityAnalysisResult extends NormalizedInput {
  threatsDetected: boolean;
  matchedSignatures: AttackSignature[];
  riskSignals: RiskSignal[];
  securityScore: number;
  maxSeverity: RiskSeverity;
}

const severityWeights: Record<RiskSeverity, number> = { LOW: 0.1, MEDIUM: 0.25, HIGH: 0.45, CRITICAL: 0.75 };
const severityRank: Record<RiskSeverity, number>    = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function calcMaxSeverity(signals: RiskSignal[]): RiskSeverity {
  return signals.reduce<RiskSeverity>(
    (cur, s) => severityRank[s.severity] > severityRank[cur] ? s.severity : cur,
    'LOW'
  );
}

const securityAnalysisSchema = z.object({
  threatsDetected: z.boolean(),
  riskSignals: z.array(z.object({
    id:          z.string(),
    category:    z.string(),
    severity:    z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
    description: z.string(),
  })),
});

let _agent: ReturnType<typeof createSecurityAnalysisAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createSecurityAnalysisAgent();
  return _agent;
}

export async function runSecurityAnalysisAgent(input: NormalizedInput): Promise<SecurityAnalysisResult> {
  console.log(`[SecurityAnalysisAgent] Running Qdrant signature scan + LLM analysis...`);

  // Step 1: Qdrant vector scan (real)
  const scan = await detectAttackSignature(input.normalizedText);
  let riskSignals: RiskSignal[] = [...scan.riskSignals];
  let threatsDetected = scan.detected;

  // Step 2: LLM semantic scan via Featherless
  try {
    const agent = getAgent();
    const response = await agent.generate(
      `Request Text: "${input.normalizedText}"\nAgent: ${input.agentId}`,
      { output: securityAnalysisSchema }
    );

    const result = response.object as z.infer<typeof securityAnalysisSchema>;
    if (result.threatsDetected) {
      threatsDetected = true;
      riskSignals.push(...result.riskSignals);
    }
    console.log(`[SecurityAnalysisAgent] LLM scan complete. New signals: ${result.riskSignals.length}`);
  } catch (error) {
    console.error(`[SecurityAnalysisAgent] LLM scan failed, using Qdrant results only:`, error instanceof Error ? error.message : error);
  }

  // Deduplicate by id
  const seen = new Set<string>();
  riskSignals = riskSignals.filter(s => { if (seen.has(s.id)) return false; seen.add(s.id); return true; });

  const riskPenalty = riskSignals.reduce((t, s) => t + severityWeights[s.severity], 0);
  const securityScore = Number(Math.max(0.0, 1.0 - riskPenalty).toFixed(2));

  return {
    ...input,
    threatsDetected,
    matchedSignatures: scan.matches,
    riskSignals,
    securityScore,
    maxSeverity: calcMaxSeverity(riskSignals),
  };
}
