// ─── LLM Observability / Tracing ───────────────────────────────────────────
// Lightweight OpenLLMetry-style span emitter for the Mastra agent pipeline.
//
// Why not the full OpenLLMetry/OpenTelemetry SDK here: that SDK ships spans to
// an OTel collector (Traceloop, Honeycomb, etc.) which requires an external
// endpoint + credentials that aren't configured in this project. Instead this
// module captures the same fields OpenLLMetry captures for LLM spans —
// correlation id, agent/model identity, prompt hash, latency, token usage —
// as structured, greppable JSON log lines and in-memory spans the dashboard
// can read. Swapping in the real SDK later only means replacing `emitSpan()`
// with a real OTel exporter; every call site stays the same.
import crypto from 'node:crypto';

export interface LLMSpan {
  correlationId: string;
  agentId: string;
  modelName: string;
  promptHash: string;
  latencyMs: number;
  status: 'ok' | 'error';
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  errorMessage?: string;
  timestamp: string;
}

const MAX_SPANS = Number(process.env.MAX_TRACE_SPANS ?? 500);
const spans: LLMSpan[] = [];

function hashPrompt(prompt: string): string {
  return crypto.createHash('sha256').update(prompt).digest('hex').slice(0, 16);
}

function emitSpan(span: LLMSpan): void {
  spans.unshift(span);
  if (spans.length > MAX_SPANS) spans.length = MAX_SPANS;
  console.log(
    `[Trace] corr=${span.correlationId} agent=${span.agentId} model=${span.modelName} ` +
    `promptHash=${span.promptHash} latencyMs=${span.latencyMs} tokens=${span.totalTokens ?? 'n/a'} status=${span.status}`
  );
}

/**
 * Wrap an agent.generate() call (or any LLM call) with a trace span.
 * Captures token usage/latency/model version and propagates the request's
 * correlation id, so every LLM call across the 5-agent pipeline is traceable
 * end-to-end from a single `x-correlation-id`.
 */
export async function traceLLMCall<T>(
  params: { correlationId: string; agentId: string; modelName: string; prompt: string },
  fn: () => Promise<{ result: T; usage?: { promptTokens?: number; completionTokens?: number; totalTokens?: number } }>
): Promise<T> {
  const start = Date.now();
  const promptHash = hashPrompt(params.prompt);

  try {
    const { result, usage } = await fn();
    emitSpan({
      correlationId: params.correlationId,
      agentId: params.agentId,
      modelName: params.modelName,
      promptHash,
      latencyMs: Date.now() - start,
      status: 'ok',
      promptTokens: usage?.promptTokens,
      completionTokens: usage?.completionTokens,
      totalTokens: usage?.totalTokens,
      timestamp: new Date().toISOString(),
    });
    return result;
  } catch (error) {
    emitSpan({
      correlationId: params.correlationId,
      agentId: params.agentId,
      modelName: params.modelName,
      promptHash,
      latencyMs: Date.now() - start,
      status: 'error',
      errorMessage: error instanceof Error ? error.message : String(error),
      timestamp: new Date().toISOString(),
    });
    throw error;
  }
}

export function getTraceSpans(limit = 100): LLMSpan[] {
  return spans.slice(0, Math.min(limit, MAX_SPANS));
}

export function getTraceSpansForCorrelation(correlationId: string): LLMSpan[] {
  return spans.filter(s => s.correlationId === correlationId);
}
