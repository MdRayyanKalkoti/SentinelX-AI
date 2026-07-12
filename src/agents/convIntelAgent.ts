import { z } from 'zod';
import { createConvIntelAgent, getModelName } from '../../mastra.config.js';
import { RequestMetadata } from '../utils/securityTypes.js';
import { invokeLLM } from '../utils/llmInvoker.js';
import type { DecisionSource } from '../utils/metrics.js';

export interface NormalizedInput {
  normalizedText: string;
  intent: 'TOOL_EXECUTION' | 'CONVERSATION' | 'SYSTEM_COMMAND';
  sessionId: string;
  agentId: string;
  metadata: RequestMetadata;
  correlationId: string;
  intentSource: DecisionSource;
}

const convIntelSchema = z.object({
  normalizedText: z.string().describe('The cleaned, normalized version of the input text.'),
  intent: z.enum(['TOOL_EXECUTION', 'CONVERSATION', 'SYSTEM_COMMAND']).describe('The categorized intent.'),
});

// Lazy singleton — created once after dotenv loads
let _agent: ReturnType<typeof createConvIntelAgent> | null = null;
function getAgent() {
  if (!_agent) _agent = createConvIntelAgent();
  return _agent;
}

// ── Rule-gate (Task 1) ──────────────────────────────────────────────────────
// Deterministic keyword/pattern classification. Confident matches skip the
// LLM call entirely; only genuinely ambiguous text falls back to it.
const toolExecutionPat = /\b(run|execute|call|invoke|deploy|trigger)\b/i;
const systemCommandPat = /^\/|^\$\s|\b(shell|bash|powershell|system command|sudo)\b/i;
const conversationPat = /^(hi|hello|hey|what|why|how|when|who|can you|could you|please explain|tell me)\b/i;

interface RuleGateResult { normalizedText: string; intent: NormalizedInput['intent']; confident: boolean }

function ruleGate(rawText: string, metadata: RequestMetadata): RuleGateResult {
  const normalizedText = rawText.replace(/\s+/g, ' ').trim();
  const lower = normalizedText.toLowerCase();

  if (metadata.requestedTool || toolExecutionPat.test(lower)) {
    return { normalizedText, intent: 'TOOL_EXECUTION', confident: true };
  }
  if (systemCommandPat.test(lower)) {
    return { normalizedText, intent: 'SYSTEM_COMMAND', confident: true };
  }
  if (conversationPat.test(lower) && normalizedText.length < 400) {
    return { normalizedText, intent: 'CONVERSATION', confident: true };
  }
  // Ambiguous — no confident deterministic signal found.
  return { normalizedText, intent: 'CONVERSATION', confident: false };
}

export async function runConvIntelAgent(
  rawText: string,
  sessionId: string,
  agentId: string,
  metadata: RequestMetadata = {},
  correlationId: string = sessionId
): Promise<NormalizedInput> {
  console.log(`[ConvIntelAgent] Rule-gate classification for agent "${agentId}"... corr=${correlationId}`);

  const gate = ruleGate(rawText, metadata);
  if (gate.confident) {
    console.log(`[ConvIntelAgent] Resolved by rule-gate: ${gate.intent} (source=rule)`);
    return { normalizedText: gate.normalizedText, intent: gate.intent, sessionId, agentId, metadata, correlationId, intentSource: 'rule' };
  }

  console.log(`[ConvIntelAgent] Ambiguous input, falling back to LLM via Featherless AI...`);
  try {
    const prompt = `Input: "${rawText}"\nMetadata: ${JSON.stringify(metadata)}`;
    const { result, source } = await invokeLLM({
      correlationId,
      agentId: 'conversation-intelligence-agent',
      modelName: getModelName(),
      prompt,
      fn: async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: convIntelSchema, jsonPromptInjection: true } });
        return { result: response.object as z.infer<typeof convIntelSchema>, usage: (response as any).usage };
      },
    });
    console.log(`[ConvIntelAgent] Intent classified: ${result.intent} (source=${source})`);
    return { normalizedText: result.normalizedText, intent: result.intent, sessionId, agentId, metadata, correlationId, intentSource: source };
  } catch (error) {
    console.error(`[ConvIntelAgent] LLM call failed, using heuristic fallback:`, error instanceof Error ? error.message : error);
    return { normalizedText: gate.normalizedText, intent: gate.intent, sessionId, agentId, metadata, correlationId, intentSource: 'rule' };
  }
}
