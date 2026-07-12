// ─── LLM Observability / Tracing (real OpenTelemetry) ──────────────────────
// Round 2 upgrade: this now uses the actual OTel SDK (@opentelemetry/api +
// @opentelemetry/sdk-trace-node) instead of a hand-rolled span emitter.
// Spans are exported to the console by default (zero external dependencies
// needed for the demo) and additionally to an OTLP collector when
// OTEL_EXPORTER_OTLP_ENDPOINT is configured. Every call site (`traceLLMCall`)
// is unchanged from Round 1 — only the implementation swapped.
import crypto from 'node:crypto';
import { NodeTracerProvider, ConsoleSpanExporter, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-node';
import { BatchSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from '@opentelemetry/semantic-conventions';
import { trace, SpanStatusCode, context as otelContext } from '@opentelemetry/api';
import type { DecisionSource } from './metrics.js';

export interface LLMSpan {
  correlationId: string;
  agentId: string;
  modelName: string;
  promptHash: string;
  latencyMs: number;
  status: 'ok' | 'error';
  source?: DecisionSource | 'rule-only-degraded';
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  errorMessage?: string;
  timestamp: string;
  traceId?: string;
  spanId?: string;
}

const MAX_SPANS = Number(process.env.MAX_TRACE_SPANS ?? 500);
const spans: LLMSpan[] = [];

// ── OTel provider setup ─────────────────────────────────────────────────────
// Console exporter is the always-on fallback (acceptable for demo per PRD);
// an OTLP exporter is added on top when an endpoint is configured, so traces
// can additionally be shipped to a real collector (Honeycomb, Jaeger, etc.)
// without any code changes.
async function buildSpanProcessors() {
  const processors: Array<SimpleSpanProcessor | BatchSpanProcessor> = [new SimpleSpanProcessor(new ConsoleSpanExporter())];
  const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT;
  if (otlpEndpoint) {
    try {
      // Dynamic import (this module is ESM) avoids paying the cost when no
      // collector is configured, and keeps the console exporter as a
      // guaranteed fallback if the OTLP package/endpoint fails.
      const { OTLPTraceExporter } = await import('@opentelemetry/exporter-trace-otlp-http');
      processors.push(new BatchSpanProcessor(new OTLPTraceExporter({ url: otlpEndpoint })));
      console.log(`[Tracing] OTLP exporter enabled → ${otlpEndpoint}`);
    } catch (err) {
      console.warn('[Tracing] Failed to initialise OTLP exporter, continuing with console exporter only:', err instanceof Error ? err.message : err);
    }
  }
  return processors;
}

const provider = new NodeTracerProvider({
  resource: resourceFromAttributes({
    [ATTR_SERVICE_NAME]: 'sentinelx',
    [ATTR_SERVICE_VERSION]: '2.0.0',
  }),
  spanProcessors: await buildSpanProcessors(),
});

provider.register();
const tracer = trace.getTracer('sentinelx-llm-pipeline', '2.0.0');

function hashPrompt(prompt: string): string {
  return crypto.createHash('sha256').update(prompt).digest('hex').slice(0, 16);
}

function recordSpan(span: LLMSpan): void {
  spans.unshift(span);
  if (spans.length > MAX_SPANS) spans.length = MAX_SPANS;
  console.log(
    `[Trace] corr=${span.correlationId} agent=${span.agentId} model=${span.modelName} ` +
    `promptHash=${span.promptHash} latencyMs=${span.latencyMs} tokens=${span.totalTokens ?? 'n/a'} ` +
    `source=${span.source ?? 'n/a'} status=${span.status}`
  );
}

/**
 * Wrap an agent.generate() call (or any LLM call) with a real OTel span.
 * Captures token usage/latency/model version/decision-source and propagates
 * the request's correlation id, so every LLM call across the 5-agent
 * pipeline is traceable end-to-end from a single `x-correlation-id`.
 */
export async function traceLLMCall<T>(
  params: { correlationId: string; agentId: string; modelName: string; prompt: string; source?: DecisionSource },
  fn: () => Promise<{ result: T; usage?: { promptTokens?: number; completionTokens?: number; totalTokens?: number } }>
): Promise<T> {
  const start = Date.now();
  const promptHash = hashPrompt(params.prompt);

  const span = tracer.startSpan(`llm.${params.agentId}`, {
    attributes: {
      'sentinelx.correlation_id': params.correlationId,
      'sentinelx.agent_id': params.agentId,
      'llm.model_name': params.modelName,
      'llm.prompt_hash': promptHash,
      'sentinelx.decision_source': params.source ?? 'llm',
    },
  });

  try {
    const { result, usage } = await otelContext.with(trace.setSpan(otelContext.active(), span), fn);
    const spanContext = span.spanContext();
    span.setAttribute('llm.prompt_tokens', usage?.promptTokens ?? 0);
    span.setAttribute('llm.completion_tokens', usage?.completionTokens ?? 0);
    span.setAttribute('llm.total_tokens', usage?.totalTokens ?? 0);
    span.setStatus({ code: SpanStatusCode.OK });
    recordSpan({
      correlationId: params.correlationId,
      agentId: params.agentId,
      modelName: params.modelName,
      promptHash,
      latencyMs: Date.now() - start,
      status: 'ok',
      source: params.source ?? 'llm',
      promptTokens: usage?.promptTokens,
      completionTokens: usage?.completionTokens,
      totalTokens: usage?.totalTokens,
      timestamp: new Date().toISOString(),
      traceId: spanContext.traceId,
      spanId: spanContext.spanId,
    });
    return result;
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    span.recordException(error instanceof Error ? error : new Error(errorMessage));
    span.setStatus({ code: SpanStatusCode.ERROR, message: errorMessage });
    const spanContext = span.spanContext();
    recordSpan({
      correlationId: params.correlationId,
      agentId: params.agentId,
      modelName: params.modelName,
      promptHash,
      latencyMs: Date.now() - start,
      status: 'error',
      source: params.source ?? 'llm',
      errorMessage,
      timestamp: new Date().toISOString(),
      traceId: spanContext.traceId,
      spanId: spanContext.spanId,
    });
    throw error;
  } finally {
    span.end();
  }
}

export function getTraceSpans(limit = 100): LLMSpan[] {
  return spans.slice(0, Math.min(limit, MAX_SPANS));
}

export function getTraceSpansForCorrelation(correlationId: string): LLMSpan[] {
  return spans.filter(s => s.correlationId === correlationId);
}

export { hashPrompt };
