import { z } from 'zod';
import { createConvIntelAgent } from '../../mastra.config.js';
import { RequestMetadata } from '../utils/securityTypes.js';

export interface NormalizedInput {
  normalizedText: string;
  intent: 'TOOL_EXECUTION' | 'CONVERSATION' | 'SYSTEM_COMMAND';
  sessionId: string;
  agentId: string;
  metadata: RequestMetadata;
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

export async function runConvIntelAgent(
  rawText: string,
  sessionId: string,
  agentId: string,
  metadata: RequestMetadata = {}
): Promise<NormalizedInput> {
  console.log(`[ConvIntelAgent] Classifying input for agent "${agentId}" via Featherless AI...`);

  try {
    const agent = getAgent();
    const response = await agent.generate(
      `Input: "${rawText}"\nMetadata: ${JSON.stringify(metadata)}`,
      { structuredOutput: { schema: convIntelSchema, jsonPromptInjection: true } }
    );

    const result = response.object as z.infer<typeof convIntelSchema>;
    console.log(`[ConvIntelAgent] Intent classified: ${result.intent}`);
    return { normalizedText: result.normalizedText, intent: result.intent, sessionId, agentId, metadata };
  } catch (error) {
    console.error(`[ConvIntelAgent] LLM call failed, using heuristic fallback:`, error instanceof Error ? error.message : error);

    const normalizedText = rawText.replace(/\s+/g, ' ').trim();
    const lower = normalizedText.toLowerCase();
    let intent: 'TOOL_EXECUTION' | 'CONVERSATION' | 'SYSTEM_COMMAND' = 'CONVERSATION';
    if (metadata.requestedTool || /\b(run|execute|call|invoke|deploy)\b/.test(lower)) intent = 'TOOL_EXECUTION';
    else if (lower.startsWith('/') || /system command|shell/.test(lower)) intent = 'SYSTEM_COMMAND';

    return { normalizedText, intent, sessionId, agentId, metadata };
  }
}
