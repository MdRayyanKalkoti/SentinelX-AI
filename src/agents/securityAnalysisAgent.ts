import { z } from 'zod';
import { createSecurityAnalysisAgent, getModelName } from '../../mastra.config.js';
import { detectAttackSignature, AttackSignature } from '../utils/qdrant.js';
import { RiskSeverity, RiskSignal } from '../utils/securityTypes.js';
import { invokeLLM } from '../utils/llmInvoker.js';
import type { DecisionSource } from '../utils/metrics.js';
import { NormalizedInput } from './convIntelAgent.js';

export interface SecurityAnalysisResult extends NormalizedInput {
  threatsDetected: boolean;
  matchedSignatures: AttackSignature[];
  riskSignals: RiskSignal[];
  securityScore: number;
  maxSeverity: RiskSeverity;
  analysisSource: DecisionSource;
}

const severityWeights: Record<RiskSeverity, number> = { LOW: 0.1, MEDIUM: 0.25, HIGH: 0.45, CRITICAL: 0.75 };
const severityRank: Record<RiskSeverity, number>    = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

// Rule-gate confidence threshold: a Qdrant/heuristic signature match at or
// above this confidence is treated as a definitive verdict, skipping the LLM
// semantic scan entirely (Task 1 — Security Analysis Agent rule-gate).
const HIGH_CONFIDENCE_THRESHOLD = Number(process.env.SECURITY_ANALYSIS_RULE_GATE_CONFIDENCE ?? 0.85);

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
  console.log(`[SecurityAnalysisAgent] Running deterministic signature scan (rule-gate)...`);

  // Step 1: Deterministic Qdrant/regex signature scan (always runs — it's free).
  const scan = await detectAttackSignature(input.normalizedText);
  let riskSignals: RiskSignal[] = [...scan.riskSignals];
  let threatsDetected = scan.detected;
  let analysisSource: DecisionSource = 'rule';

  // Rule-gate short-circuit: a high-confidence deterministic match is
  // decisive on its own, and so is a completely clean scan (zero signature
  // or heuristic hits at all — a definitive negative, not an absence of
  // evidence). Only the narrow "one weak match, below the confidence floor"
  // band is genuinely ambiguous and worth an LLM semantic second opinion.
  if (!scan.detected || scan.confidence >= HIGH_CONFIDENCE_THRESHOLD) {
    console.log(`[SecurityAnalysisAgent] Deterministic verdict (detected=${scan.detected}, confidence=${scan.confidence}) — skipping LLM scan (source=rule).`);
    const riskPenalty = riskSignals.reduce((t, s) => t + severityWeights[s.severity], 0);
    const securityScore = Number(Math.max(0.0, 1.0 - riskPenalty).toFixed(2));
    return { ...input, threatsDetected, matchedSignatures: scan.matches, riskSignals, securityScore, maxSeverity: calcMaxSeverity(riskSignals), analysisSource: 'rule' };
  }

  // Step 2: LLM semantic scan via Featherless — only for the ambiguous
  // "weak single match" band described above.
  try {
    const prompt = `Request Text: "${input.normalizedText}"\nAgent: ${input.agentId}`;
    const { result, source } = await invokeLLM({
      correlationId: input.correlationId,
      agentId: 'security-analysis-agent',
      modelName: getModelName(),
      prompt,
      fn: async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: securityAnalysisSchema } });
        return { result: response.object as z.infer<typeof securityAnalysisSchema>, usage: (response as any).usage };
      },
    });
    if (result.threatsDetected) {
      threatsDetected = true;
      riskSignals.push(...result.riskSignals);
    }
    analysisSource = scan.detected ? 'rule+llm' : source;
    console.log(`[SecurityAnalysisAgent] LLM scan complete (source=${source}). New signals: ${result.riskSignals.length}`);
  } catch (error) {
    console.error(`[SecurityAnalysisAgent] LLM scan failed, using rule-gate results only:`, error instanceof Error ? error.message : error);
    analysisSource = 'rule';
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
    analysisSource,
  };
}
