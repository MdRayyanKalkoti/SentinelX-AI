import { z } from 'zod';
import { createConvIntelAgent, getModelName } from '../../mastra.config.js';
import { RequestMetadata } from '../utils/securityTypes.js';
import { traceLLMCall } from '../utils/tracing.js';

export interface NormalizedInput {
  normalizedText: string;
  intent: 'TOOL_EXECUTION' | 'CONVERSATION' | 'SYSTEM_COMMAND';
  sessionId: string;
  agentId: string;
  metadata: RequestMetadata;
  correlationId: string;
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
  metadata: RequestMetadata = {},
  correlationId: string = sessionId
): Promise<NormalizedInput> {
  console.log(`[ConvIntelAgent] Classifying input for agent "${agentId}" via Featherless AI... corr=${correlationId}`);

  try {
    const prompt = `Input: "${rawText}"\nMetadata: ${JSON.stringify(metadata)}`;
    const result = await traceLLMCall(
      { correlationId, agentId: 'conversation-intelligence-agent', modelName: getModelName(), prompt },
      async () => {
        const agent = getAgent();
        const response = await agent.generate(prompt, { structuredOutput: { schema: convIntelSchema, jsonPromptInjection: true } });
        return { result: response.object as z.infer<typeof convIntelSchema>, usage: (response as any).usage };
      }
    );
    console.log(`[ConvIntelAgent] Intent classified: ${result.intent}`);
    return { normalizedText: result.normalizedText, intent: result.intent, sessionId, agentId, metadata, correlationId };
  } catch (error) {
    console.error(`[ConvIntelAgent] LLM call failed, using heuristic fallback:`, error instanceof Error ? error.message : error);

    const normalizedText = rawText.replace(/\s+/g, ' ').trim();
    const lower = normalizedText.toLowerCase();
    let intent: 'TOOL_EXECUTION' | 'CONVERSATION' | 'SYSTEM_COMMAND' = 'CONVERSATION';
    if (metadata.requestedTool || /\b(run|execute|call|invoke|deploy)\b/.test(lower)) intent = 'TOOL_EXECUTION';
    else if (lower.startsWith('/') || /system command|shell/.test(lower)) intent = 'SYSTEM_COMMAND';

    return { normalizedText, intent, sessionId, agentId, metadata, correlationId };
  }
}
