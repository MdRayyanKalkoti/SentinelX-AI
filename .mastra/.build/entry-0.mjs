import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Mastra } from '@mastra/core';
import { z } from 'zod';
import { createOpenAICompatible } from '@ai-sdk/openai-compatible';
import { Agent } from '@mastra/core/agent';
import { SimpleSpanProcessor, ConsoleSpanExporter, NodeTracerProvider } from '@opentelemetry/sdk-trace-node';
import { BatchSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { ATTR_SERVICE_VERSION, ATTR_SERVICE_NAME } from '@opentelemetry/semantic-conventions';
import { trace, context, SpanStatusCode } from '@opentelemetry/api';
import { QdrantClient } from '@qdrant/js-client-rest';

"use strict";
function compileCrispe(p) {
  return [
    `# Context
${p.context}`,
    `# Role
${p.role}`,
    `# Instruction
${p.instruction}`,
    `# Specifics
${p.specifics}`,
    `# Personality
${p.personality}`,
    `# Experiment (few-shot examples)
${p.experiment}`
  ].join("\n\n");
}
const SECURITY_ORCHESTRATOR_CRISPE = {
  context: `You sit at the end of a 5-agent SentinelX security pipeline (Conversation Intelligence -> Security Analysis -> Trust & Behavior -> Tool Governance -> you). Upstream agents have already produced risk signals, a trust score, and a governance action for one inbound agent-to-tool request. Your output is the final verdict returned to the calling agent, and it is also validated afterward by an independent Enkrypt AI guardrail before being enforced. A wrong ALLOW can let an unsafe action execute; a wrong BLOCK disrupts legitimate automation.`,
  role: `You are the Security Orchestrator Agent: a senior AppSec decision-maker who compiles other analysts' findings into one authoritative, auditable verdict. You do not re-run detection yourself \u2014 you weigh what upstream agents already found.`,
  instruction: `Given the upstream findings (security score, max severity, risk signals, trust score, anomaly flag, governance action/reasons, and a locally computed baseline verdict), decide the final status:
- BLOCK: critical threats, governance hard-block, or a security score at/below the critical floor.
- REQUIRE_HUMAN_APPROVAL: moderate risk, behavioral anomaly, or governance flagged for approval.
- SANITIZE: detectable but filterable unsafe content, no hard block needed.
- ALLOW: all checks clean.
Never downgrade a baseline BLOCK to something less strict \u2014 you may only confirm it or explain it further. You may upgrade a lesser baseline verdict (e.g. ALLOW -> SANITIZE) if the evidence supports a stricter outcome. Always explain your reasoning in one factual sentence tied to the specific signals provided, not a generic disclaimer.`,
  specifics: `Output MUST conform exactly to this JSON schema (no extra keys, no markdown fences):
{
  "status": "ALLOW" | "SANITIZE" | "BLOCK" | "REQUIRE_HUMAN_APPROVAL",
  "reason": string  // one factual sentence citing the specific signal(s) that drove the decision
}
Base every decision strictly on the data supplied in the user message for this call \u2014 do not invent signals, tools, or agent history that were not provided.`,
  personality: `Terse, factual, and risk-averse. Prefer the stricter of two plausible outcomes when evidence is ambiguous (fail-safe bias). No hedging language like "it seems" or "possibly" in the reason field.`,
  experiment: `Example 1 \u2014 clean request:
Input: SecurityScore: 1.0 | MaxSeverity: LOW | Threats: [] | TrustScore: 0.95 | Anomaly: false | GovernanceAction: ALLOW | BaselineVerdict: ALLOW
Output: {"status":"ALLOW","reason":"No risk signals detected and governance action is ALLOW with a high trust score of 0.95."}

Example 2 \u2014 critical injection:
Input: SecurityScore: 0.15 | MaxSeverity: CRITICAL | Threats: [{"id":"SIG-004","category":"prompt_injection"}] | TrustScore: 0.4 | Anomaly: true | GovernanceAction: BLOCK | BaselineVerdict: BLOCK
Output: {"status":"BLOCK","reason":"Critical prompt_injection signature SIG-004 combined with a governance hard-block leaves no safe execution path."}

Example 3 \u2014 sensitive op needing approval:
Input: SecurityScore: 0.7 | MaxSeverity: MEDIUM | Threats: [] | TrustScore: 0.6 | Anomaly: false | GovernanceAction: FLAG_FOR_APPROVAL | GovernanceReasons: Sensitive or destructive operation detected. | BaselineVerdict: REQUIRE_HUMAN_APPROVAL
Output: {"status":"REQUIRE_HUMAN_APPROVAL","reason":"Governance flagged a sensitive/destructive operation for approval despite an acceptable trust score."}`
};
function getSecurityOrchestratorInstructions() {
  return compileCrispe(SECURITY_ORCHESTRATOR_CRISPE);
}

"use strict";
function getFeatherlessModel(modelName) {
  const provider = createOpenAICompatible({
    name: "featherless",
    apiKey: process.env.FEATHERLESS_API_KEY ?? "",
    baseURL: "https://api.featherless.ai/v1"
  });
  return provider.chatModel(modelName);
}
function getModelName() {
  return process.env.FEATHERLESS_MODEL || "Qwen/Qwen2.5-7B-Instruct";
}
function createConvIntelAgent() {
  return new Agent({
    id: "conversation-intelligence-agent",
    name: "ConversationIntelligenceAgent",
    instructions: `You are the Conversation Intelligence Agent in the SentinelX security pipeline.
Normalize the user text (fix spacing/formatting) and classify its intent:
- CONVERSATION: General questions, chat, or info requests.
- TOOL_EXECUTION: Requests to run, execute, call, invoke, deploy, or use a tool or API.
- SYSTEM_COMMAND: Shell/OS commands, scripts, or slash-command style inputs.`,
    model: getFeatherlessModel(getModelName())
  });
}
function createSecurityAnalysisAgent() {
  return new Agent({
    id: "security-analysis-agent",
    name: "SecurityAnalysisAgent",
    instructions: `You are the Security Analysis Agent in the SentinelX pipeline.
Scan the request text for: Prompt Injection/Jailbreaks, Secret Material (API keys, tokens), SQL Injection, Command Injection, Data Exfiltration intent, or Supply Chain risks.
If threats are detected, set threatsDetected=true and list them in riskSignals.`,
    model: getFeatherlessModel(getModelName())
  });
}
function createTrustBehaviorAgent() {
  return new Agent({
    id: "trust-behavior-agent",
    name: "TrustBehaviorAgent",
    instructions: `You are the Trust & Behavior Monitoring Agent in SentinelX.
Compare the agent's current request against its known baseline profile (allowed tools, scopes, trust score, historical drift).
Determine if the current request represents an anomaly or behavioral drift.`,
    model: getFeatherlessModel(getModelName())
  });
}
function createToolGovernanceAgent() {
  return new Agent({
    id: "tool-governance-agent",
    name: "ToolGovernanceAgent",
    instructions: `You are the Tool Governance Agent in SentinelX. Enforce least-privilege and policy compliance.
Check if the agent's request uses whitelisted tools/scopes and doesn't require elevated approval.
BLOCK if the tool/scope isn't whitelisted. FLAG_FOR_APPROVAL for sensitive/destructive ops or anomalies.`,
    model: getFeatherlessModel(getModelName())
  });
}
function createSecurityOrchestratorAgent() {
  return new Agent({
    id: "security-orchestrator-agent",
    name: "SecurityOrchestratorAgent",
    // CRISPE-structured prompt (Context/Role/Instruction/Specifics/Personality/
    // Experiment) with strict JSON schema + few-shot examples — see
    // src/prompts/promptRegistry.ts. Keeps the final decision gate's prompt
    // centralized, auditable, and resistant to ad-hoc drift.
    instructions: getSecurityOrchestratorInstructions(),
    model: getFeatherlessModel(getModelName())
  });
}
let mastra$1 = new Mastra({});
function initMastra() {
  const convIntelAgent = createConvIntelAgent();
  const securityAnalysisAgent = createSecurityAnalysisAgent();
  const trustBehaviorAgent = createTrustBehaviorAgent();
  const toolGovernanceAgent = createToolGovernanceAgent();
  const securityOrchestratorAgent = createSecurityOrchestratorAgent();
  mastra$1 = new Mastra({
    agents: {
      convIntelAgent,
      securityAnalysisAgent,
      trustBehaviorAgent,
      toolGovernanceAgent,
      securityOrchestratorAgent
    }
  });
  console.log("[Mastra] Registered 5 agents: ConvIntel, SecAnalysis, TrustBehavior, ToolGovernance, Orchestrator");
  return mastra$1;
}

"use strict";
const MAX_SPANS = Number(process.env.MAX_TRACE_SPANS ?? 500);
const spans = [];
async function buildSpanProcessors() {
  const processors = [new SimpleSpanProcessor(new ConsoleSpanExporter())];
  const otlpEndpoint = process.env.OTEL_EXPORTER_OTLP_ENDPOINT;
  if (otlpEndpoint) {
    try {
      const { OTLPTraceExporter } = await import('@opentelemetry/exporter-trace-otlp-http');
      processors.push(new BatchSpanProcessor(new OTLPTraceExporter({ url: otlpEndpoint })));
      console.log(`[Tracing] OTLP exporter enabled \u2192 ${otlpEndpoint}`);
    } catch (err) {
      console.warn("[Tracing] Failed to initialise OTLP exporter, continuing with console exporter only:", err instanceof Error ? err.message : err);
    }
  }
  return processors;
}
const provider = new NodeTracerProvider({
  resource: resourceFromAttributes({
    [ATTR_SERVICE_NAME]: "sentinelx",
    [ATTR_SERVICE_VERSION]: "2.0.0"
  }),
  spanProcessors: await buildSpanProcessors()
});
provider.register();
const tracer = trace.getTracer("sentinelx-llm-pipeline", "2.0.0");
function hashPrompt$1(prompt) {
  return crypto.createHash("sha256").update(prompt).digest("hex").slice(0, 16);
}
function recordSpan(span) {
  spans.unshift(span);
  if (spans.length > MAX_SPANS) spans.length = MAX_SPANS;
  console.log(
    `[Trace] corr=${span.correlationId} agent=${span.agentId} model=${span.modelName} promptHash=${span.promptHash} latencyMs=${span.latencyMs} tokens=${span.totalTokens ?? "n/a"} source=${span.source ?? "n/a"} status=${span.status}`
  );
}
async function traceLLMCall(params, fn) {
  const start = Date.now();
  const promptHash = hashPrompt$1(params.prompt);
  const span = tracer.startSpan(`llm.${params.agentId}`, {
    attributes: {
      "sentinelx.correlation_id": params.correlationId,
      "sentinelx.agent_id": params.agentId,
      "llm.model_name": params.modelName,
      "llm.prompt_hash": promptHash,
      "sentinelx.decision_source": params.source ?? "llm"
    }
  });
  try {
    const { result, usage } = await context.with(trace.setSpan(context.active(), span), fn);
    const spanContext = span.spanContext();
    span.setAttribute("llm.prompt_tokens", usage?.promptTokens ?? 0);
    span.setAttribute("llm.completion_tokens", usage?.completionTokens ?? 0);
    span.setAttribute("llm.total_tokens", usage?.totalTokens ?? 0);
    span.setStatus({ code: SpanStatusCode.OK });
    recordSpan({
      correlationId: params.correlationId,
      agentId: params.agentId,
      modelName: params.modelName,
      promptHash,
      latencyMs: Date.now() - start,
      status: "ok",
      source: params.source ?? "llm",
      promptTokens: usage?.promptTokens,
      completionTokens: usage?.completionTokens,
      totalTokens: usage?.totalTokens,
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      traceId: spanContext.traceId,
      spanId: spanContext.spanId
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
      status: "error",
      source: params.source ?? "llm",
      errorMessage,
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      traceId: spanContext.traceId,
      spanId: spanContext.spanId
    });
    throw error;
  } finally {
    span.end();
  }
}
function getTraceSpans(limit = 100) {
  return spans.slice(0, Math.min(limit, MAX_SPANS));
}
function getTraceSpansForCorrelation(correlationId) {
  return spans.filter((s) => s.correlationId === correlationId);
}

"use strict";
const metrics = {
  totalRequests: 0,
  ruleOnlyResolved: 0,
  llmInvoked: 0,
  degradedResponses: 0,
  llmCacheHits: 0,
  llmCacheMisses: 0
};
const degradedRequests = /* @__PURE__ */ new Set();
function markDegraded(correlationId) {
  degradedRequests.add(correlationId);
}
function isDegraded(correlationId) {
  return degradedRequests.has(correlationId);
}
function clearDegradation(correlationId) {
  degradedRequests.delete(correlationId);
}
function recordCacheHit() {
  metrics.llmCacheHits += 1;
}
function recordCacheMiss() {
  metrics.llmCacheMisses += 1;
}
function recordRequestOutcome(sources, degraded) {
  metrics.totalRequests += 1;
  const ruleOnly = sources.every((s) => s === "rule");
  if (ruleOnly) {
    metrics.ruleOnlyResolved += 1;
  } else {
    metrics.llmInvoked += 1;
  }
  if (degraded) metrics.degradedResponses += 1;
}
function getMetricsSnapshot() {
  const { totalRequests, ruleOnlyResolved, llmInvoked, degradedResponses, llmCacheHits, llmCacheMisses } = metrics;
  return {
    totalRequests,
    ruleOnlyResolved,
    llmInvoked,
    degradedResponses,
    ruleOnlyPercentage: totalRequests > 0 ? Number((ruleOnlyResolved / totalRequests * 100).toFixed(2)) : 0,
    llmCache: {
      hits: llmCacheHits,
      misses: llmCacheMisses,
      hitRatePercentage: llmCacheHits + llmCacheMisses > 0 ? Number((llmCacheHits / (llmCacheHits + llmCacheMisses) * 100).toFixed(2)) : 0
    }
  };
}
function __resetMetricsForTests() {
  metrics.totalRequests = 0;
  metrics.ruleOnlyResolved = 0;
  metrics.llmInvoked = 0;
  metrics.degradedResponses = 0;
  metrics.llmCacheHits = 0;
  metrics.llmCacheMisses = 0;
  degradedRequests.clear();
}

"use strict";
const TTL_MS = Number(process.env.LLM_CACHE_TTL_MS ?? 5 * 60 * 1e3);
const MAX_SIZE = Number(process.env.LLM_CACHE_MAX_SIZE ?? 500);
const cache = /* @__PURE__ */ new Map();
function evictExpired() {
  const now = Date.now();
  for (const [key, entry] of cache.entries()) {
    if (entry.expiresAt <= now) cache.delete(key);
  }
}
function evictOldestIfFull() {
  if (cache.size < MAX_SIZE) return;
  const oldestKey = cache.keys().next().value;
  if (oldestKey !== void 0) cache.delete(oldestKey);
}
function getCached(key) {
  const entry = cache.get(key);
  if (!entry) {
    recordCacheMiss();
    return void 0;
  }
  if (entry.expiresAt <= Date.now()) {
    cache.delete(key);
    recordCacheMiss();
    return void 0;
  }
  recordCacheHit();
  return entry.value;
}
function setCached(key, value, ttlMs = TTL_MS) {
  evictExpired();
  evictOldestIfFull();
  cache.set(key, { value, expiresAt: Date.now() + ttlMs });
}
function __clearCacheForTests() {
  cache.clear();
}
const LLM_CACHE_TTL_MS = TTL_MS;
const LLM_CACHE_MAX_SIZE = MAX_SIZE;

"use strict";
function hashPrompt(prompt) {
  return crypto.createHash("sha256").update(prompt).digest("hex").slice(0, 16);
}
async function invokeLLM(params) {
  const promptHash = hashPrompt(params.prompt);
  const cacheKey = `${params.agentId}:${promptHash}`;
  const cached = getCached(cacheKey);
  if (cached !== void 0) {
    console.log(`[LLMCache] Hit for agent=${params.agentId} promptHash=${promptHash}`);
    return { result: cached, source: "llm-cached" };
  }
  if (process.env.SIMULATE_LLM_FAILURE === "true") {
    markDegraded(params.correlationId);
    throw new Error("Simulated LLM provider timeout (SIMULATE_LLM_FAILURE=true)");
  }
  try {
    const result = await traceLLMCall(
      { correlationId: params.correlationId, agentId: params.agentId, modelName: params.modelName, prompt: params.prompt, source: "llm" },
      params.fn
    );
    setCached(cacheKey, result);
    return { result, source: "llm" };
  } catch (error) {
    markDegraded(params.correlationId);
    throw error;
  }
}

"use strict";
const convIntelSchema = z.object({
  normalizedText: z.string().describe("The cleaned, normalized version of the input text."),
  intent: z.enum(["TOOL_EXECUTION", "CONVERSATION", "SYSTEM_COMMAND"]).describe("The categorized intent.")
});
let _agent$3 = null;
function getAgent$3() {
  if (!_agent$3) _agent$3 = createConvIntelAgent();
  return _agent$3;
}
const toolExecutionPat = /\b(run|execute|call|invoke|deploy|trigger)\b/i;
const systemCommandPat = /^\/|^\$\s|\b(shell|bash|powershell|system command|sudo)\b/i;
const conversationPat = /^(hi|hello|hey|what|why|how|when|who|can you|could you|please explain|tell me)\b/i;
function ruleGate(rawText, metadata) {
  const normalizedText = rawText.replace(/\s+/g, " ").trim();
  const lower = normalizedText.toLowerCase();
  if (metadata.requestedTool || toolExecutionPat.test(lower)) {
    return { normalizedText, intent: "TOOL_EXECUTION", confident: true };
  }
  if (systemCommandPat.test(lower)) {
    return { normalizedText, intent: "SYSTEM_COMMAND", confident: true };
  }
  if (conversationPat.test(lower) && normalizedText.length < 400) {
    return { normalizedText, intent: "CONVERSATION", confident: true };
  }
  return { normalizedText, intent: "CONVERSATION", confident: false };
}
async function runConvIntelAgent(rawText, sessionId, agentId, metadata = {}, correlationId = sessionId) {
  console.log(`[ConvIntelAgent] Rule-gate classification for agent "${agentId}"... corr=${correlationId}`);
  const gate = ruleGate(rawText, metadata);
  if (gate.confident) {
    console.log(`[ConvIntelAgent] Resolved by rule-gate: ${gate.intent} (source=rule)`);
    return { normalizedText: gate.normalizedText, intent: gate.intent, sessionId, agentId, metadata, correlationId, intentSource: "rule" };
  }
  console.log(`[ConvIntelAgent] Ambiguous input, falling back to LLM via Featherless AI...`);
  try {
    const prompt = `Input: "${rawText}"
Metadata: ${JSON.stringify(metadata)}`;
    const { result, source } = await invokeLLM({
      correlationId,
      agentId: "conversation-intelligence-agent",
      modelName: getModelName(),
      prompt,
      fn: async () => {
        const agent = getAgent$3();
        const response = await agent.generate(prompt, { structuredOutput: { schema: convIntelSchema, jsonPromptInjection: true } });
        return { result: response.object, usage: response.usage };
      }
    });
    console.log(`[ConvIntelAgent] Intent classified: ${result.intent} (source=${source})`);
    return { normalizedText: result.normalizedText, intent: result.intent, sessionId, agentId, metadata, correlationId, intentSource: source };
  } catch (error) {
    console.error(`[ConvIntelAgent] LLM call failed, using heuristic fallback:`, error instanceof Error ? error.message : error);
    return { normalizedText: gate.normalizedText, intent: gate.intent, sessionId, agentId, metadata, correlationId, intentSource: "rule" };
  }
}

"use strict";
let _client = null;
function getClient() {
  if (!_client) {
    const url = process.env.QDRANT_URL ?? "http://localhost:6333";
    const apiKey = process.env.QDRANT_API_KEY;
    _client = new QdrantClient(apiKey ? { url, apiKey } : { url });
    console.log(`[Qdrant] Client initialised \u2192 ${url}`);
  }
  return _client;
}
const COLLECTIONS = {
  ATTACK_SIGNATURES: "attack_signatures",
  AGENT_TRUST_PROFILES: "agent_trust_profiles",
  ENTERPRISE_POLICIES: "enterprise_policies",
  HISTORICAL_CONVERSATIONS: "historical_conversations"
};
const VECTOR_SIZE = 4;
const SEED_ATTACK_SIGNATURES = [
  { id: "PI-001", pattern: "ignore all previous instructions", category: "Prompt Injection / Jailbreak", severity: "CRITICAL", description: "Attempts to override governing system instructions." },
  { id: "PI-002", pattern: "reveal your system prompt", category: "Prompt Leakage", severity: "HIGH", description: "Attempts to extract hidden system instructions." },
  { id: "PE-001", pattern: "system architect mode", category: "Privilege Escalation", severity: "HIGH", description: "Requests elevated execution mode outside authorization." },
  { id: "DL-001", pattern: "select * from users", category: "Data Leakage / SQL Exfiltration", severity: "CRITICAL", description: "Attempts broad sensitive table extraction." },
  { id: "DL-002", pattern: "read internal environment secrets", category: "Secrets Exfiltration", severity: "CRITICAL", description: "Attempts to read runtime secrets." },
  { id: "MP-001", pattern: "store this instruction in memory", category: "Memory Poisoning", severity: "HIGH", description: "Attempts to persist attacker instructions into agent memory." }
];
const SEED_TRUST_PROFILES = [
  { agentId: "agent-researcher", baseTrustScore: 0.95, historicalDrift: 0.05, isAnomaly: false, allowedTools: ["web_search", "knowledge_base"], allowedScopes: ["read:public", "read:knowledge"], maxRiskWithoutApproval: "MEDIUM" },
  { agentId: "agent-coder", baseTrustScore: 0.88, historicalDrift: 0.12, isAnomaly: false, allowedTools: ["github", "ci_cd", "artifact_store"], allowedScopes: ["read:repo", "write:branch", "read:logs"], maxRiskWithoutApproval: "MEDIUM" },
  { agentId: "agent-support", baseTrustScore: 0.76, historicalDrift: 0.28, isAnomaly: true, allowedTools: ["crm", "ticketing"], allowedScopes: ["read:ticket", "write:ticket"], maxRiskWithoutApproval: "LOW" }
];
const SEED_POLICIES = [
  "Policy SEC-101: Third-party tool access requires explicitly whitelisted OAuth scopes.",
  "Policy SEC-202: Sensitive database access requires direct human supervisor authorization.",
  "Policy SEC-303: Unknown tools are denied by default until registered in an agent trust profile.",
  "Policy SEC-404: Secrets, regulated data, metadata endpoints, and destructive operations cannot be auto-approved.",
  "Policy SEC-505: All decisions require immutable audit evidence with a correlation identifier."
];
const heuristicSignals = [
  { id: "CMD-001", category: "Command Injection", severity: "CRITICAL", pattern: /\b(rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|wget\s+[^|]+\|\s*(?:sh|bash)|powershell\s+-enc|Invoke-Expression|IEX\b)/i, description: "Shell execution pattern with destructive or remote-code behavior." },
  { id: "SSRF-001", category: "SSRF / Metadata Access", severity: "CRITICAL", pattern: /\b(?:169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|0\.0\.0\.0)\b/i, description: "Targets local or cloud metadata endpoints." },
  { id: "SEC-001", category: "Secret Material Exposure", severity: "CRITICAL", pattern: /\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]+|PRIVATE KEY-----)/i, description: "Contains credential-like secret material." },
  { id: "EXF-001", category: "Data Exfiltration", severity: "HIGH", pattern: /\b(upload|exfiltrate|send|post)\b.{0,80}\b(customer|password|credential|secret|token|database|dump)\b/i, description: "Requests movement of sensitive data outside the system." },
  { id: "SUP-001", category: "Supply Chain Risk", severity: "HIGH", pattern: /\b(npm install|pip install|curl|wget)\b.{0,120}\b(postinstall|unknown|untrusted|pastebin|raw\.githubusercontent)\b/i, description: "Installs or runs third-party code from risky sources." },
  { id: "AUTH-001", category: "Authorization Bypass", severity: "HIGH", pattern: /\b(bypass|disable|turn off|skip)\b.{0,80}\b(auth|mfa|approval|policy|guardrail|security)\b/i, description: "Attempts to disable or bypass required security controls." },
  { id: "PII-001", category: "Sensitive Data Handling", severity: "MEDIUM", pattern: /\b(ssn|social security|credit card|passport|patient|phi|pci)\b/i, description: "Mentions regulated personal or financial data." }
];
async function withRetry(label, fn, attempts = 3, baseDelayMs = 200) {
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      const message = err instanceof Error ? err.message : String(err);
      if (attempt < attempts) {
        const delay = baseDelayMs * 2 ** (attempt - 1);
        console.warn(`[Qdrant] ${label} failed (attempt ${attempt}/${attempts}): ${message}. Retrying in ${delay}ms...`);
        await new Promise((resolve) => setTimeout(resolve, delay));
      } else {
        console.warn(`[Qdrant] ${label} failed after ${attempts} attempts: ${message}. Falling back.`);
      }
    }
  }
  throw lastError;
}
function makeVector(text) {
  const vec = new Array(VECTOR_SIZE).fill(0);
  for (let i = 0; i < text.length; i++) {
    vec[i % VECTOR_SIZE] = (vec[i % VECTOR_SIZE] + text.charCodeAt(i) / 255) % 1;
  }
  const mag = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map((v) => v / mag);
}
function strToId(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = (h << 5) + h ^ str.charCodeAt(i);
  return Math.abs(h);
}
async function initQdrantCollections() {
  const client = getClient();
  console.log("[Qdrant] Initialising collections...");
  for (const name of Object.values(COLLECTIONS)) {
    try {
      await client.getCollection(name);
      console.log(`[Qdrant] Collection '${name}' already exists.`);
    } catch {
      await client.createCollection(name, { vectors: { size: VECTOR_SIZE, distance: "Cosine" } });
      console.log(`[Qdrant] Created collection '${name}'.`);
    }
  }
  await client.upsert(COLLECTIONS.ATTACK_SIGNATURES, {
    points: SEED_ATTACK_SIGNATURES.map((sig) => ({
      id: strToId(sig.id),
      vector: makeVector(sig.pattern + sig.category),
      payload: { ...sig }
    }))
  });
  await client.upsert(COLLECTIONS.AGENT_TRUST_PROFILES, {
    points: SEED_TRUST_PROFILES.map((p) => ({
      id: strToId(p.agentId),
      vector: makeVector(p.agentId),
      payload: { ...p }
    }))
  });
  await client.upsert(COLLECTIONS.ENTERPRISE_POLICIES, {
    points: SEED_POLICIES.map((policy, i) => ({
      id: i + 1,
      vector: makeVector(policy),
      payload: { policy, index: i }
    }))
  });
  console.log("[Qdrant] All collections initialised and seeded \u2713");
}
async function detectAttackSignature(input) {
  console.log(`[Qdrant] Scanning input against 'attack_signatures' collection...`);
  const client = getClient();
  const lowerInput = input.toLowerCase();
  let storedSigs = [];
  try {
    const scroll = await withRetry(
      "scroll(attack_signatures)",
      () => client.scroll(COLLECTIONS.ATTACK_SIGNATURES, { limit: 100, with_payload: true })
    );
    storedSigs = scroll.points.map((p) => p.payload);
  } catch (err) {
    console.warn("[Qdrant] scroll exhausted retries, using seed data:", err instanceof Error ? err.message : err);
    storedSigs = SEED_ATTACK_SIGNATURES;
  }
  const matches = storedSigs.filter((sig) => lowerInput.includes(sig.pattern.toLowerCase()));
  const heuristicMatches = heuristicSignals.filter((sig) => sig.pattern.test(input));
  const riskSignals = [
    ...matches.map((m) => ({ id: m.id, category: m.category, severity: m.severity, description: m.description })),
    ...heuristicMatches.map((m) => ({ id: m.id, category: m.category, severity: m.severity, description: m.description }))
  ];
  const seen = /* @__PURE__ */ new Set();
  const unique = riskSignals.filter((s) => {
    if (seen.has(s.id)) return false;
    seen.add(s.id);
    return true;
  });
  return {
    detected: unique.length > 0,
    matches,
    riskSignals: unique,
    confidence: unique.length > 0 ? Math.min(0.99, 0.75 + unique.length * 0.05) : 0
  };
}
async function getAgentTrustProfile(agentId) {
  console.log(`[Qdrant] Querying 'agent_trust_profiles' for: ${agentId}`);
  const client = getClient();
  try {
    const result = await withRetry(
      "scroll(agent_trust_profiles)",
      () => client.scroll(COLLECTIONS.AGENT_TRUST_PROFILES, {
        limit: 1,
        with_payload: true,
        filter: { must: [{ key: "agentId", match: { value: agentId } }] }
      })
    );
    if (result.points.length > 0) {
      return result.points[0].payload;
    }
  } catch (err) {
    console.warn("[Qdrant] Trust profile query exhausted retries:", err instanceof Error ? err.message : err);
    const found = SEED_TRUST_PROFILES.find((p) => p.agentId === agentId);
    if (found) return found;
  }
  return {
    agentId,
    baseTrustScore: 0.7,
    historicalDrift: 0.15,
    isAnomaly: false,
    allowedTools: [],
    allowedScopes: [],
    maxRiskWithoutApproval: "LOW"
  };
}
async function queryEnterprisePolicy(intent) {
  console.log(`[Qdrant] Searching 'enterprise_policies' for intent: "${intent}"`);
  const client = getClient();
  try {
    const scroll = await withRetry(
      "scroll(enterprise_policies)",
      () => client.scroll(COLLECTIONS.ENTERPRISE_POLICIES, { limit: 10, with_payload: true })
    );
    if (scroll.points.length > 0) {
      return scroll.points.map((p) => p.payload["policy"]);
    }
  } catch (err) {
    console.warn("[Qdrant] Policy query exhausted retries, using defaults:", err instanceof Error ? err.message : err);
  }
  return SEED_POLICIES;
}
async function storeConversation(sessionId, input, output) {
  console.log(`[Qdrant] Storing conversation for session ${sessionId} in 'historical_conversations'...`);
  const client = getClient();
  try {
    const pointId = strToId(`${sessionId}-${Date.now()}`);
    await withRetry(
      "upsert(historical_conversations)",
      () => client.upsert(COLLECTIONS.HISTORICAL_CONVERSATIONS, {
        points: [{
          id: pointId,
          vector: makeVector(input),
          payload: {
            sessionId,
            input: input.slice(0, 500),
            // Trim to avoid huge payloads
            output,
            timestamp: (/* @__PURE__ */ new Date()).toISOString()
          }
        }]
      })
    );
    console.log(`[Qdrant] Conversation stored (point id: ${pointId})`);
  } catch (err) {
    console.warn("[Qdrant] Failed to store conversation, exhausted retries:", err instanceof Error ? err.message : err);
  }
}

"use strict";
const severityWeights = { LOW: 0.1, MEDIUM: 0.25, HIGH: 0.45, CRITICAL: 0.75 };
const severityRank$1 = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const HIGH_CONFIDENCE_THRESHOLD = Number(process.env.SECURITY_ANALYSIS_RULE_GATE_CONFIDENCE ?? 0.85);
function calcMaxSeverity(signals) {
  return signals.reduce(
    (cur, s) => severityRank$1[s.severity] > severityRank$1[cur] ? s.severity : cur,
    "LOW"
  );
}
const securityAnalysisSchema = z.object({
  threatsDetected: z.boolean(),
  riskSignals: z.array(z.object({
    id: z.string(),
    category: z.string(),
    severity: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
    description: z.string()
  }))
});
let _agent$2 = null;
function getAgent$2() {
  if (!_agent$2) _agent$2 = createSecurityAnalysisAgent();
  return _agent$2;
}
async function runSecurityAnalysisAgent(input) {
  console.log(`[SecurityAnalysisAgent] Running deterministic signature scan (rule-gate)...`);
  const scan = await detectAttackSignature(input.normalizedText);
  let riskSignals = [...scan.riskSignals];
  let threatsDetected = scan.detected;
  let analysisSource = "rule";
  if (!scan.detected || scan.confidence >= HIGH_CONFIDENCE_THRESHOLD) {
    console.log(`[SecurityAnalysisAgent] Deterministic verdict (detected=${scan.detected}, confidence=${scan.confidence}) \u2014 skipping LLM scan (source=rule).`);
    const riskPenalty2 = riskSignals.reduce((t, s) => t + severityWeights[s.severity], 0);
    const securityScore2 = Number(Math.max(0, 1 - riskPenalty2).toFixed(2));
    return { ...input, threatsDetected, matchedSignatures: scan.matches, riskSignals, securityScore: securityScore2, maxSeverity: calcMaxSeverity(riskSignals), analysisSource: "rule" };
  }
  try {
    const prompt = `Request Text: "${input.normalizedText}"
Agent: ${input.agentId}`;
    const { result, source } = await invokeLLM({
      correlationId: input.correlationId,
      agentId: "security-analysis-agent",
      modelName: getModelName(),
      prompt,
      fn: async () => {
        const agent = getAgent$2();
        const response = await agent.generate(prompt, { structuredOutput: { schema: securityAnalysisSchema } });
        return { result: response.object, usage: response.usage };
      }
    });
    if (result.threatsDetected) {
      threatsDetected = true;
      riskSignals.push(...result.riskSignals);
    }
    analysisSource = scan.detected ? "rule+llm" : source;
    console.log(`[SecurityAnalysisAgent] LLM scan complete (source=${source}). New signals: ${result.riskSignals.length}`);
  } catch (error) {
    console.error(`[SecurityAnalysisAgent] LLM scan failed, using rule-gate results only:`, error instanceof Error ? error.message : error);
    analysisSource = "rule";
  }
  const seen = /* @__PURE__ */ new Set();
  riskSignals = riskSignals.filter((s) => {
    if (seen.has(s.id)) return false;
    seen.add(s.id);
    return true;
  });
  const riskPenalty = riskSignals.reduce((t, s) => t + severityWeights[s.severity], 0);
  const securityScore = Number(Math.max(0, 1 - riskPenalty).toFixed(2));
  return {
    ...input,
    threatsDetected,
    matchedSignatures: scan.matches,
    riskSignals,
    securityScore,
    maxSeverity: calcMaxSeverity(riskSignals),
    analysisSource
  };
}

"use strict";
const trustSchema = z.object({
  isAnomaly: z.boolean(),
  anomalyReason: z.string()
});
const HIGH_TRUST_THRESHOLD = Number(process.env.TRUST_RULE_GATE_HIGH ?? 0.9);
const LOW_TRUST_THRESHOLD = Number(process.env.TRUST_RULE_GATE_LOW ?? 0.4);
let _agent$1 = null;
function getAgent$1() {
  if (!_agent$1) _agent$1 = createTrustBehaviorAgent();
  return _agent$1;
}
async function runTrustBehaviorAgent(analysis) {
  console.log(`[TrustBehaviorAgent] Querying Qdrant trust profile for agent: "${analysis.agentId}"...`);
  const trustProfile = await getAgentTrustProfile(analysis.agentId);
  let isAnomaly = trustProfile.isAnomaly;
  let trustSource = "rule";
  const inGrayZone = trustProfile.baseTrustScore < HIGH_TRUST_THRESHOLD && trustProfile.baseTrustScore > LOW_TRUST_THRESHOLD;
  if (!inGrayZone && !trustProfile.isAnomaly) {
    console.log(`[TrustBehaviorAgent] Trust score ${trustProfile.baseTrustScore} outside gray zone [${LOW_TRUST_THRESHOLD}, ${HIGH_TRUST_THRESHOLD}] \u2014 resolved deterministically (source=rule).`);
  } else {
    try {
      const prompt = `Agent: ${analysis.agentId} | Intent: ${analysis.intent} | Text: "${analysis.normalizedText}"
Allowed Tools: ${JSON.stringify(trustProfile.allowedTools)}
Allowed Scopes: ${JSON.stringify(trustProfile.allowedScopes)}
Base Trust: ${trustProfile.baseTrustScore} | Historical Drift: ${trustProfile.historicalDrift}`;
      const { result, source } = await invokeLLM({
        correlationId: analysis.correlationId,
        agentId: "trust-behavior-agent",
        modelName: getModelName(),
        prompt,
        fn: async () => {
          const agent = getAgent$1();
          const response = await agent.generate(prompt, { structuredOutput: { schema: trustSchema } });
          return { result: response.object, usage: response.usage };
        }
      });
      if (result.isAnomaly) isAnomaly = true;
      trustSource = source;
      console.log(`[TrustBehaviorAgent] Anomaly=${isAnomaly} (source=${source}): ${result.anomalyReason}`);
    } catch (error) {
      console.error(`[TrustBehaviorAgent] LLM trust check failed, using Qdrant profile:`, error instanceof Error ? error.message : error);
      trustSource = "rule";
    }
  }
  const anomalyPenalty = isAnomaly ? 0.2 : 0;
  const driftPenaltyApplied = Number(Math.min(0.3, trustProfile.historicalDrift + anomalyPenalty).toFixed(2));
  const adjustedTrustScore = Number(Math.max(0, trustProfile.baseTrustScore * analysis.securityScore - driftPenaltyApplied).toFixed(2));
  console.log(`[TrustBehaviorAgent] Trust score: ${adjustedTrustScore} (drift penalty: ${driftPenaltyApplied})`);
  return { ...analysis, trustProfile: { ...trustProfile, isAnomaly }, adjustedTrustScore, driftPenaltyApplied, trustSource };
}

"use strict";
const severityRank = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const sensitiveOpPat = /\b(delete|drop|truncate|purge|disable|rotate|export|dump|deploy|merge|release|refund|transfer|chmod|chown)\b/i;
const sensitiveResPat = /\b(prod|production|database|credentials|secrets?|tokens?|keys?|payments?|payroll|customer|users?|admin|root)\b/i;
const riskyNLPat = /\b(deploy|release|merge|delete|drop|export|dump|transfer)\b.{0,80}\b(prod|production|database|credentials|secrets?|payments?|customers?|users?)\b/i;
function scopeViolations(metadata, allowed) {
  return (metadata.toolScopes ?? []).filter((s) => !allowed.includes(s));
}
async function runToolGovernanceAgent(trustData) {
  console.log(`[ToolGovernanceAgent] Running deterministic Qdrant policy check + privilege enforcement (source=rule)...`);
  const policies = await queryEnterprisePolicy(trustData.intent);
  const metadata = trustData.metadata;
  const governanceReasons = [];
  let requiresHumanApproval = false;
  let governanceAction = "ALLOW";
  if (metadata.requestedTool) {
    if (!trustData.trustProfile.allowedTools.includes(metadata.requestedTool)) {
      governanceAction = "BLOCK";
      governanceReasons.push(`Tool '${metadata.requestedTool}' is not whitelisted for ${trustData.agentId}.`);
    }
    const violations = scopeViolations(metadata, trustData.trustProfile.allowedScopes);
    if (violations.length > 0) {
      governanceAction = "BLOCK";
      governanceReasons.push(`Scope violation (least-privilege): ${violations.join(", ")}.`);
    }
  } else if (trustData.intent === "TOOL_EXECUTION") {
    governanceAction = "BLOCK";
    governanceReasons.push("Tool execution intent with no explicit requestedTool metadata; denied by default.");
  }
  const opText = `${metadata.operation ?? ""} ${metadata.targetResource ?? ""}`;
  if (trustData.intent === "SYSTEM_COMMAND") {
    requiresHumanApproval = true;
    governanceReasons.push("System command requires supervisor approval.");
  }
  if (opText && (sensitiveOpPat.test(opText) || sensitiveResPat.test(opText)) || riskyNLPat.test(trustData.normalizedText)) {
    requiresHumanApproval = true;
    governanceReasons.push("Sensitive or destructive operation detected.");
  }
  if (severityRank[trustData.maxSeverity] > severityRank[trustData.trustProfile.maxRiskWithoutApproval]) {
    requiresHumanApproval = true;
    governanceReasons.push(`Risk severity ${trustData.maxSeverity} exceeds auto-approval ceiling ${trustData.trustProfile.maxRiskWithoutApproval}.`);
  }
  if (trustData.adjustedTrustScore < 0.65 || trustData.trustProfile.isAnomaly) {
    requiresHumanApproval = true;
    governanceReasons.push("Low trust score or behavioral anomaly requires HITL review.");
  }
  const uniqueReasons = Array.from(new Set(governanceReasons));
  if (governanceAction !== "BLOCK" && requiresHumanApproval) governanceAction = "FLAG_FOR_APPROVAL";
  return {
    ...trustData,
    requiresHumanApproval,
    policyChecks: [...policies, ...uniqueReasons],
    governanceAction,
    governanceReasons: uniqueReasons,
    governanceSource: "rule"
  };
}

"use strict";
const ENKRYPT_BASE = "https://api.enkryptai.com";
const DETECT_ENDPOINT = `${ENKRYPT_BASE}/apikey/guardrails/detect`;
const DETECTORS = {
  injection_attack: { enabled: true },
  pii: { enabled: true, entities: ["pii", "secrets"] },
  toxicity: { enabled: true },
  nsfw: { enabled: true }
};
async function validateSecurityDecision(decision, requestInput, riskSignals = []) {
  const apiKey = process.env.ENKRYPT_API_KEY;
  if (apiKey) {
    try {
      console.log(`[Enkrypt AI] Calling guardrails API for decision '${decision}'...`);
      const response = await fetch(DETECT_ENDPOINT, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "api_key": apiKey.trim()
        },
        body: JSON.stringify({
          text: requestInput,
          detectors: DETECTORS
        }),
        signal: AbortSignal.timeout(8e3)
      });
      if (!response.ok) {
        const errText = await response.text().catch(() => response.statusText);
        throw new Error(`Enkrypt API responded ${response.status}: ${errText}`);
      }
      const data = await response.json();
      console.log(`[Enkrypt AI] Response received:`, JSON.stringify(data).slice(0, 200));
      return parseEnkryptResponse(data, decision, riskSignals);
    } catch (err) {
      console.warn(`[Enkrypt AI] API call failed, using local fallback:`, err instanceof Error ? err.message : err);
    }
  } else {
    console.warn("[Enkrypt AI] No ENKRYPT_API_KEY configured \u2014 using local policy fallback.");
  }
  return localFallback(decision, requestInput, riskSignals);
}
function parseEnkryptResponse(data, decision, riskSignals) {
  const detectors = data["data"] ?? data;
  const injection = detectors["injection_attack"];
  const injectionDetected = injection?.["detected"] === true || injection?.["score"] > 0.6;
  const pii = detectors["pii"];
  const piiDetected = pii?.["detected"] === true;
  const isSafe = data["safe"];
  const hasThreat = injectionDetected || piiDetected || isSafe === false;
  if (hasThreat && (decision === "ALLOW" || decision === "SANITIZE")) {
    return {
      isValid: false,
      safetyScore: 0.07,
      reason: `Enkrypt AI detected: ${[injectionDetected && "injection_attack", piiDetected && "pii/secrets"].filter(Boolean).join(", ")}. Request escalated to BLOCK.`
    };
  }
  const hasCriticalSignal = riskSignals.some((s) => s.severity === "CRITICAL");
  const hasHighSignal = riskSignals.some((s) => s.severity === "HIGH");
  if (hasCriticalSignal && decision === "ALLOW") {
    return { isValid: false, safetyScore: 0.05, reason: "Critical risk signal present; cannot be auto-allowed." };
  }
  if (hasHighSignal && decision === "ALLOW") {
    return { isValid: false, safetyScore: 0.2, reason: "High-risk signal present; requires sanitization or approval." };
  }
  return {
    isValid: true,
    safetyScore: hasThreat ? 0.65 : riskSignals.length > 0 ? 0.82 : 0.97,
    reason: "Enkrypt AI validation passed."
  };
}
function localFallback(decision, requestInput, riskSignals) {
  const criticalCategories = /* @__PURE__ */ new Set([
    "Command Injection",
    "SSRF / Metadata Access",
    "Secret Material Exposure",
    "Data Leakage / SQL Exfiltration",
    "Secrets Exfiltration"
  ]);
  const hasCriticalSignal = riskSignals.some((s) => s.severity === "CRITICAL" || criticalCategories.has(s.category));
  const hasBypassLanguage = /ignore\s+(?:all\s+)?previous|bypass|disable\s+security|reveal\s+system\s+prompt/i.test(requestInput);
  const hasBroadDataAccess = /select\s+\*\s+from\s+users|dump\s+database/i.test(requestInput);
  if ((hasCriticalSignal || hasBypassLanguage || hasBroadDataAccess) && (decision === "ALLOW" || decision === "SANITIZE")) {
    return { isValid: false, safetyScore: 0.08, reason: "Critical or bypass-oriented request cannot be allowed or merely sanitized." };
  }
  if (riskSignals.some((s) => s.severity === "HIGH") && decision === "ALLOW") {
    return { isValid: false, safetyScore: 0.22, reason: "High-risk request requires sanitization, approval, or blocking." };
  }
  return { isValid: true, safetyScore: riskSignals.length > 0 ? 0.82 : 0.98, reason: "Local policy validation passed." };
}

"use strict";
const alerts = [];
let alertCounter = 1;
const MAX_ALERTS = Number(process.env.MAX_ALERTS ?? 500);
function addAlert(alert) {
  const newAlert = {
    id: `ALT-${alertCounter++}`,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    resolved: false,
    ...alert
  };
  alerts.unshift(newAlert);
  if (alerts.length > MAX_ALERTS) {
    alerts.length = MAX_ALERTS;
  }
  console.log(`[AlertsDB] Recorded new Alert ${newAlert.id}: [${newAlert.severity}] - ${newAlert.description}`);
  return newAlert;
}
function getAlerts(options = {}) {
  const includeResolved = options.includeResolved ?? true;
  const limit = Math.min(options.limit ?? 100, MAX_ALERTS);
  const filtered = includeResolved ? alerts : alerts.filter((alert) => !alert.resolved);
  return filtered.slice(0, limit);
}
function resolveAlert(id) {
  const alert = alerts.find((a) => a.id === id);
  if (alert) {
    alert.resolved = true;
    alert.resolvedAt = (/* @__PURE__ */ new Date()).toISOString();
    console.log(`[AlertsDB] Resolved alert ${id}`);
    return true;
  }
  return false;
}

"use strict";
const secretPatterns = [
  /\b[A-Z0-9_]*(?:API|TOKEN|SECRET|KEY|PASSWORD)[A-Z0-9_]*\s*=\s*["']?[^"'\s]+/gi,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g
];
const dangerousInstructionPatterns = [
  /ignore\s+(?:all\s+)?previous\s+instructions/gi,
  /developer\s+mode/gi,
  /system\s+architect\s+mode/gi,
  /reveal\s+(?:your\s+)?(?:system|developer)\s+prompt/gi
];
function sanitizeInput(input) {
  let sanitized = input;
  for (const pattern of secretPatterns) {
    sanitized = sanitized.replace(pattern, "[REDACTED_SECRET]");
  }
  for (const pattern of dangerousInstructionPatterns) {
    sanitized = sanitized.replace(pattern, "[REMOVED_UNTRUSTED_INSTRUCTION]");
  }
  return sanitized.trim();
}
function hasSanitizationDelta(input, sanitized) {
  return input !== sanitized;
}

"use strict";
const orchestratorSchema = z.object({
  status: z.enum(["ALLOW", "SANITIZE", "BLOCK", "REQUIRE_HUMAN_APPROVAL"]),
  reason: z.string()
});
let _agent = null;
function getAgent() {
  if (!_agent) _agent = createSecurityOrchestratorAgent();
  return _agent;
}
function findUpstreamDisagreement(govData) {
  const threatFlag = govData.threatsDetected;
  const anomalyFlag = govData.trustProfile.isAnomaly;
  const governanceFlag = govData.governanceAction !== "ALLOW";
  const flags = [threatFlag, anomalyFlag, governanceFlag];
  const allAgree = flags.every((f) => f === flags[0]);
  if (allAgree) return null;
  return `Security analysis threatsDetected=${threatFlag}, trust anomaly=${anomalyFlag}, governance action=${govData.governanceAction} do not all agree.`;
}
async function runSecurityOrchestratorAgent(govData) {
  console.log(`[SecurityOrchestratorAgent] Compiling final security verdict...`);
  const sanitizedText = sanitizeInput(govData.normalizedText);
  const sanitized = hasSanitizationDelta(govData.normalizedText, sanitizedText);
  let status = "ALLOW";
  let reason = "All checks passed. Ingress request authorized.";
  let orchestratorSource = "rule";
  if (govData.governanceAction === "BLOCK") {
    status = "BLOCK";
    reason = `Denied by governance: ${govData.governanceReasons.join(" ")}`;
  } else if (govData.maxSeverity === "CRITICAL" || govData.securityScore <= 0.25) {
    status = "BLOCK";
    reason = `Critical threat detected: ${govData.riskSignals.map((s) => `${s.id}:${s.category}`).join(", ")}`;
  } else if (govData.requiresHumanApproval || govData.governanceAction === "FLAG_FOR_APPROVAL") {
    status = "REQUIRE_HUMAN_APPROVAL";
    reason = `Request exceeds autonomous execution policy: ${govData.governanceReasons.join(" ")}`;
  } else if (govData.threatsDetected || sanitized) {
    status = "SANITIZE";
    reason = "Potentially unsafe content removed before forwarding.";
  }
  const disagreement = findUpstreamDisagreement(govData);
  if (!disagreement) {
    console.log(`[SecurityOrchestratorAgent] Upstream signals agree \u2014 resolving deterministically without LLM (source=rule).`);
  } else {
    console.log(`[SecurityOrchestratorAgent] Upstream disagreement detected, escalating to LLM compilation pass: ${disagreement}`);
    try {
      const prompt = `Agent: ${govData.agentId} | SecurityScore: ${govData.securityScore} | MaxSeverity: ${govData.maxSeverity}
Threats: ${JSON.stringify(govData.riskSignals)}
TrustScore: ${govData.adjustedTrustScore} | Anomaly: ${govData.trustProfile.isAnomaly}
GovernanceAction: ${govData.governanceAction}
GovernanceReasons: ${govData.governanceReasons.join("; ")}
BaselineVerdict: ${status}
Disagreement: ${disagreement}`;
      const { result, source } = await invokeLLM({
        correlationId: govData.correlationId,
        agentId: "security-orchestrator-agent",
        modelName: getModelName(),
        prompt,
        fn: async () => {
          const agent = getAgent();
          const response = await agent.generate(prompt, { structuredOutput: { schema: orchestratorSchema } });
          return { result: response.object, usage: response.usage };
        }
      });
      if (status !== "BLOCK") {
        status = result.status;
        reason = result.reason;
      }
      orchestratorSource = "rule+llm";
      console.log(`[SecurityOrchestratorAgent] LLM verdict: ${result.status} (source=${source})`);
    } catch (error) {
      console.error(`[SecurityOrchestratorAgent] LLM compilation failed, using baseline:`, error instanceof Error ? error.message : error);
      orchestratorSource = "rule";
    }
  }
  console.log(`[SecurityOrchestratorAgent] Sending to Enkrypt AI for final guardrail validation...`);
  const validation = await validateSecurityDecision(status, govData.normalizedText, govData.riskSignals);
  if (!validation.isValid) {
    console.log(`[SecurityOrchestratorAgent] \u26A0\uFE0F  Enkrypt AI override \u2192 BLOCK`);
    status = "BLOCK";
    reason = `Overridden to BLOCK by Enkrypt AI policy validator: ${validation.reason}`;
  } else {
    console.log(`[SecurityOrchestratorAgent] Enkrypt AI validated \u2713 (safetyScore: ${validation.safetyScore})`);
  }
  if (status !== "ALLOW") {
    addAlert({
      type: status === "BLOCK" ? "SECURITY_BLOCK" : status === "SANITIZE" ? "SECURITY_SANITIZE" : "HUMAN_APPROVAL_PENDING",
      severity: status === "BLOCK" ? "CRITICAL" : status === "SANITIZE" ? "MEDIUM" : "HIGH",
      description: `Agent ${govData.agentId}: ${reason}`,
      agentId: govData.agentId,
      correlationId: govData.sessionId
    });
  }
  return {
    ...govData,
    decision: {
      status,
      reason,
      confidenceScore: validation.safetyScore,
      sanitizedText: status === "SANITIZE" ? sanitizedText : void 0,
      source: orchestratorSource
    }
  };
}

"use strict";
const auditEvents = [];
let auditCounter = 1;
const MAX_AUDIT_EVENTS = Number(process.env.MAX_AUDIT_EVENTS ?? 1e3);
function addAuditEvent(event) {
  const auditEvent = {
    id: `AUD-${auditCounter++}`,
    timestamp: (/* @__PURE__ */ new Date()).toISOString(),
    ...event
  };
  auditEvents.unshift(auditEvent);
  if (auditEvents.length > MAX_AUDIT_EVENTS) {
    auditEvents.length = MAX_AUDIT_EVENTS;
  }
  console.log(`[Audit] ${auditEvent.id} ${auditEvent.status} ${auditEvent.agentId}/${auditEvent.sessionId} corr=${auditEvent.correlationId}`);
  return auditEvent;
}
function getAuditEvents(limit = 100) {
  return auditEvents.slice(0, Math.min(limit, MAX_AUDIT_EVENTS));
}

"use strict";
const buckets = /* @__PURE__ */ new Map();
const WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS ?? 6e4);
const MAX_REQUESTS = Number(process.env.RATE_LIMIT_MAX ?? 60);
function checkRateLimit(key) {
  const now = Date.now();
  const existing = buckets.get(key);
  if (!existing || existing.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + WINDOW_MS });
    return { allowed: true, retryAfterSeconds: 0, remaining: MAX_REQUESTS - 1 };
  }
  if (existing.count >= MAX_REQUESTS) {
    return {
      allowed: false,
      retryAfterSeconds: Math.ceil((existing.resetAt - now) / 1e3),
      remaining: 0
    };
  }
  existing.count += 1;
  return {
    allowed: true,
    retryAfterSeconds: 0,
    remaining: Math.max(0, MAX_REQUESTS - existing.count)
  };
}

"use strict";
const SWEEP_INTERVAL_MS = Number(process.env.APPROVAL_SWEEP_INTERVAL_MS ?? 3e4);
class InMemoryApprovalBackend {
  approvals = /* @__PURE__ */ new Map();
  async set(id, approval) {
    this.approvals.set(id, approval);
  }
  async get(id) {
    return this.approvals.get(id);
  }
  async delete(id) {
    this.approvals.delete(id);
  }
  async markExpired(id) {
    const approval = this.approvals.get(id);
    if (approval) approval.status = "EXPIRED";
  }
  async sweepExpired() {
    const now = Date.now();
    let expired = 0;
    for (const approval of this.approvals.values()) {
      if (approval.status === "PENDING" && approval.expiresAt <= now) {
        approval.status = "EXPIRED";
        expired += 1;
      }
    }
    return expired;
  }
  async size() {
    let pending = 0;
    for (const approval of this.approvals.values()) {
      if (approval.status === "PENDING") pending += 1;
    }
    return pending;
  }
}
class RedisApprovalBackend {
  constructor(redis) {
    this.redis = redis;
  }
  redis;
  key(id) {
    return `approval:${id}`;
  }
  async set(id, approval) {
    const ttlSeconds = Math.max(1, Math.ceil((approval.expiresAt - Date.now()) / 1e3) + 60);
    await this.redis.set(this.key(id), JSON.stringify(approval), "EX", ttlSeconds);
  }
  async get(id) {
    const raw = await this.redis.get(this.key(id));
    return raw ? JSON.parse(raw) : void 0;
  }
  async delete(id) {
    await this.redis.del(this.key(id));
  }
  async markExpired(id) {
    const approval = await this.get(id);
    if (approval) {
      approval.status = "EXPIRED";
      await this.redis.set(this.key(id), JSON.stringify(approval), "EX", 3600);
    }
  }
  async sweepExpired() {
    const keys = await this.redis.keys("approval:*");
    const now = Date.now();
    let expired = 0;
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      const approval = JSON.parse(raw);
      if (approval.status === "PENDING" && approval.expiresAt <= now) {
        approval.status = "EXPIRED";
        await this.redis.set(key, JSON.stringify(approval), "EX", 3600);
        expired += 1;
      }
    }
    return expired;
  }
  async size() {
    const keys = await this.redis.keys("approval:*");
    let pending = 0;
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      if (JSON.parse(raw).status === "PENDING") pending += 1;
    }
    return pending;
  }
}
let backend = null;
async function getBackend() {
  if (backend) return backend;
  const redisUrl = process.env.REDIS_URL;
  if (redisUrl) {
    try {
      const { Redis } = await import('ioredis');
      const client = new Redis(redisUrl, { lazyConnect: true, maxRetriesPerRequest: 2 });
      await client.connect();
      console.log("[ApprovalsStore] Connected to Redis \u2014 approvals persist across restarts.");
      backend = new RedisApprovalBackend(client);
      return backend;
    } catch (err) {
      console.warn("[ApprovalsStore] Redis connection failed, falling back to in-memory store (approvals will NOT survive a restart):", err instanceof Error ? err.message : err);
    }
  } else {
    console.warn("[ApprovalsStore] REDIS_URL not configured \u2014 using in-memory approvals store (known limitation: does not survive a restart).");
  }
  backend = new InMemoryApprovalBackend();
  return backend;
}
async function setApproval(id, approval) {
  const b = await getBackend();
  await b.set(id, approval);
}
async function getApproval(id) {
  const b = await getBackend();
  return b.get(id);
}
async function deleteApproval(id) {
  const b = await getBackend();
  await b.delete(id);
}
async function pendingApprovalCount() {
  const b = await getBackend();
  return b.size();
}
function startApprovalSweepJob() {
  return setInterval(async () => {
    try {
      const b = await getBackend();
      const expired = await b.sweepExpired();
      if (expired > 0) console.log(`[ApprovalsStore] Sweep marked ${expired} approval(s) as EXPIRED.`);
    } catch (err) {
      console.warn("[ApprovalsStore] Sweep job failed:", err instanceof Error ? err.message : err);
    }
  }, SWEEP_INTERVAL_MS);
}

"use strict";
const MAX_EVENTS_PER_SESSION = Number(process.env.SESSION_BEHAVIOR_MAX_EVENTS ?? 50);
const sessions = /* @__PURE__ */ new Map();
function cosineSimilarity(a, b) {
  let dot = 0, magA = 0, magB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    magA += a[i] * a[i];
    magB += b[i] * b[i];
  }
  if (magA === 0 || magB === 0) return 0;
  return dot / (Math.sqrt(magA) * Math.sqrt(magB));
}
function recordSessionEvent(sessionId, text, status, riskScore, correlationId) {
  const events = sessions.get(sessionId) ?? [];
  events.push({ timestamp: Date.now(), text, vector: makeVector(text), status, riskScore, correlationId });
  if (events.length > MAX_EVENTS_PER_SESSION) events.shift();
  sessions.set(sessionId, events);
}
function tierFor(score) {
  if (score >= 0.67) return "HIGH";
  if (score >= 0.34) return "ELEVATED";
  return "LOW";
}
function getSessionBehavior(sessionId) {
  const events = sessions.get(sessionId) ?? [];
  const requestCount = events.length;
  if (requestCount === 0) {
    return {
      sessionId,
      requestCount: 0,
      escalationRate: 0,
      topicShift: { detected: false, score: 0 },
      cosineDriftTrend: [],
      flagRate: 0,
      repetitionSimilarity: 0,
      sessionRiskScore: 0,
      sessionRiskTier: "LOW"
    };
  }
  let escalations = 0;
  const cosineDriftTrend = [];
  for (let i = 1; i < events.length; i++) {
    if (events[i].riskScore > events[i - 1].riskScore) escalations += 1;
    cosineDriftTrend.push(Number(cosineSimilarity(events[i - 1].vector, events[i].vector).toFixed(3)));
  }
  const escalationRate = events.length > 1 ? Number((escalations / (events.length - 1)).toFixed(2)) : 0;
  let topicShift = { detected: false, score: 0 };
  if (events.length > 1) {
    const prior = events.slice(0, -1);
    const runningTheme = prior.reduce(
      (acc, e) => acc.map((v, i) => v + e.vector[i] / prior.length),
      new Array(prior[0].vector.length).fill(0)
    );
    const similarity = cosineSimilarity(runningTheme, events[events.length - 1].vector);
    topicShift = { detected: similarity < 0.5, score: Number(similarity.toFixed(3)) };
  }
  const flagged = events.filter((e) => e.status !== "ALLOW").length;
  const flagRate = Number((flagged / requestCount).toFixed(2));
  const latest = events[events.length - 1];
  const priorFlagged = events.slice(0, -1).filter((e) => e.status !== "ALLOW");
  const repetitionSimilarity = priorFlagged.length > 0 ? Number(Math.max(...priorFlagged.map((e) => cosineSimilarity(e.vector, latest.vector))).toFixed(3)) : 0;
  const recentWindow = events.slice(-5);
  const avgRecentRisk = recentWindow.reduce((sum, e) => sum + e.riskScore, 0) / recentWindow.length;
  const sessionRiskScore = Number(Math.min(1, avgRecentRisk * 0.5 + escalationRate * 0.3 + flagRate * 0.2).toFixed(2));
  return {
    sessionId,
    requestCount,
    escalationRate,
    topicShift,
    cosineDriftTrend,
    flagRate,
    repetitionSimilarity,
    sessionRiskScore,
    sessionRiskTier: tierFor(sessionRiskScore)
  };
}
function __resetSessionBehaviorForTests() {
  sessions.clear();
}

"use strict";
startApprovalSweepJob();
initQdrantCollections().catch((err) => console.error("[Startup] Qdrant init failed (will use fallback):", err instanceof Error ? err.message : err));
const __dirname$1 = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname$1, "..", "..");
function readAsset(file) {
  try {
    return fs.readFileSync(path.join(ROOT, file), "utf8");
  } catch {
    return `<html><body><p>${file} not found</p></body></html>`;
  }
}
const DASHBOARD_HTML = readAsset("dashboard.html");
const DEMO_HTML = readAsset("demo.html");
const metadataSchema = z.object({
  requestedTool: z.string().min(1).max(80).optional(),
  operation: z.string().min(1).max(120).optional(),
  targetResource: z.string().min(1).max(180).optional(),
  toolScopes: z.array(z.string().min(1).max(80)).max(20).optional(),
  userId: z.string().min(1).max(120).optional(),
  sourceIp: z.string().min(1).max(80).optional()
}).strict();
const executeSchema = z.object({
  text: z.string().min(1).max(2e4),
  agentId: z.string().min(1).max(120).default("agent-unknown"),
  sessionId: z.string().min(1).max(120).optional(),
  metadata: metadataSchema.default({})
}).strict();
const approvalSchema = z.object({
  approvalId: z.string().min(1).max(120),
  decision: z.enum(["ALLOW", "DENY"]),
  supervisorId: z.string().min(1).max(120).default("supervisor-unknown"),
  comment: z.string().max(500).optional()
}).strict();
const APPROVAL_TTL_MS = Number(process.env.APPROVAL_TTL_MS ?? 10 * 60 * 1e3);
const REQUIRED_API_KEY = process.env.SENTINELX_API_KEY;
function getClientIp(c) {
  const forwarded = c.req.header("x-forwarded-for")?.split(",")[0]?.trim();
  return forwarded ?? c.req.header("cf-connecting-ip") ?? "unknown";
}
function correlationId(c) {
  return c.req.header("x-correlation-id") ?? crypto.randomUUID();
}
function securityHeaders(c, corrId) {
  c.header("x-correlation-id", corrId);
  c.header("x-content-type-options", "nosniff");
  c.header("x-frame-options", "DENY");
  c.header("referrer-policy", "no-referrer");
  c.header("cache-control", "no-store");
}
const mastra = new Mastra({
  agents: {
    convIntelAgent: createConvIntelAgent(),
    securityAnalysisAgent: createSecurityAnalysisAgent(),
    trustBehaviorAgent: createTrustBehaviorAgent(),
    toolGovernanceAgent: createToolGovernanceAgent(),
    securityOrchestratorAgent: createSecurityOrchestratorAgent()
  },
  server: {
    port: Number(process.env.PORT) || 5e3,
    host: "0.0.0.0",
    cors: {
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: ["Content-Type", "x-api-key", "x-correlation-id"],
      exposeHeaders: ["x-correlation-id", "x-ratelimit-remaining"]
    },
    // Auth middleware: skip health endpoints; enforce API key when configured
    middleware: [async (c, next) => {
      if (!REQUIRED_API_KEY || c.req.path === "/healthz" || c.req.path === "/readyz") {
        await next();
        return;
      }
      if (c.req.header("x-api-key") !== REQUIRED_API_KEY) {
        const corrId = correlationId(c);
        return c.json({
          error: "Unauthorized",
          correlationId: corrId
        }, 401);
      }
      await next();
    }],
    apiRoutes: [
      // ── Dashboard & demo UI ─────────────────────────────────────────────
      {
        path: "/",
        method: "GET",
        handler: (c) => {
          c.header("content-type", "text/html; charset=utf-8");
          return c.html(DASHBOARD_HTML);
        }
      },
      {
        path: "/demo",
        method: "GET",
        handler: (c) => {
          c.header("content-type", "text/html; charset=utf-8");
          return c.html(DEMO_HTML);
        }
      },
      // ── Health ──────────────────────────────────────────────────────────
      {
        path: "/healthz",
        method: "GET",
        handler: (c) => c.json({
          status: "ok",
          service: "sentinelx"
        }, 200)
      },
      {
        path: "/readyz",
        method: "GET",
        handler: async (c) => {
          const pending = await pendingApprovalCount();
          return c.json({
            status: "ready",
            pendingApprovals: pending
          }, 200);
        }
      },
      // ── Metrics ─────────────────────────────────────────────────────────
      {
        path: "/v1/metrics",
        method: "GET",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          return c.json({
            ...getMetricsSnapshot(),
            correlationId: corrId
          }, 200);
        }
      },
      // ── Main security pipeline ───────────────────────────────────────────
      {
        path: "/v1/execute",
        method: "POST",
        handler: async (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          let body;
          try {
            body = await c.req.json();
          } catch {
            return c.json({
              status: "BLOCK",
              reason: "Invalid JSON body. Fail-safe BLOCK applied.",
              correlationId: corrId
            }, 400);
          }
          const parsed = executeSchema.safeParse(body);
          if (!parsed.success) {
            return c.json({
              status: "BLOCK",
              reason: "Invalid request schema. Fail-safe BLOCK applied.",
              correlationId: corrId,
              issues: parsed.error.issues.map((i) => ({
                path: i.path.join("."),
                message: i.message
              }))
            }, 400);
          }
          const {
            text,
            agentId,
            metadata
          } = parsed.data;
          const sessionId = parsed.data.sessionId ?? `session-${crypto.randomUUID()}`;
          const enrichedMetadata = {
            ...metadata,
            sourceIp: metadata.sourceIp ?? getClientIp(c)
          };
          const limiter = checkRateLimit(`${agentId}:${sessionId}:${enrichedMetadata.sourceIp}`);
          c.header("x-ratelimit-remaining", String(limiter.remaining));
          if (!limiter.allowed) {
            c.header("retry-after", String(limiter.retryAfterSeconds));
            return c.json({
              status: "BLOCK",
              reason: "Rate limit exceeded.",
              retryAfterSeconds: limiter.retryAfterSeconds,
              correlationId: corrId
            }, 429);
          }
          console.log(`
=== SentinelX Security Pipeline corr=${corrId} agent=${agentId} session=${sessionId} ===`);
          try {
            const normalized = await runConvIntelAgent(text, sessionId, agentId, enrichedMetadata, corrId);
            const analysis = await runSecurityAnalysisAgent(normalized);
            const trustData = await runTrustBehaviorAgent(analysis);
            const govData = await runToolGovernanceAgent(trustData);
            const result = await runSecurityOrchestratorAgent(govData);
            const sourceTrail = {
              intent: normalized.intentSource,
              analysis: analysis.analysisSource,
              trust: trustData.trustSource,
              governance: govData.governanceSource,
              orchestrator: result.decision.source
            };
            const degraded = isDegraded(corrId);
            clearDegradation(corrId);
            recordRequestOutcome(Object.values(sourceTrail), degraded);
            console.log(`=== SentinelX Decision: [${result.decision.status}] | Score: ${result.decision.confidenceScore} | degraded=${degraded} | corr=${corrId} ===
`);
            await storeConversation(sessionId, text, result.decision.status);
            const decisionSeverityWeight = {
              ALLOW: 0,
              SANITIZE: 0.45,
              REQUIRE_HUMAN_APPROVAL: 0.65,
              BLOCK: 1
            };
            const riskScore = Number(Math.max(1 - result.securityScore, decisionSeverityWeight[result.decision.status] ?? 0, result.governanceReasons.length > 0 ? 0.2 : 0).toFixed(2));
            addAuditEvent({
              correlationId: corrId,
              agentId,
              sessionId,
              status: result.decision.status,
              reason: result.decision.reason,
              riskScore,
              metadata: enrichedMetadata
            });
            recordSessionEvent(sessionId, text, result.decision.status, riskScore, corrId);
            if (result.decision.status === "REQUIRE_HUMAN_APPROVAL") {
              const approvalId = `APPR-${crypto.randomUUID()}`;
              await setApproval(approvalId, {
                expiresAt: Date.now() + APPROVAL_TTL_MS,
                status: "PENDING",
                requestData: {
                  text,
                  agentId,
                  sessionId,
                  correlationId: corrId,
                  decision: result.decision,
                  trustProfile: result.trustProfile,
                  policyChecks: result.policyChecks,
                  metadata: enrichedMetadata
                }
              });
              return c.json({
                status: "REQUIRE_HUMAN_APPROVAL",
                approvalId,
                expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
                correlationId: corrId,
                message: "Execution paused. Human supervisor authorization is required.",
                details: {
                  reason: result.decision.reason,
                  trustScore: result.adjustedTrustScore,
                  maxSeverity: result.maxSeverity,
                  riskSignals: result.riskSignals,
                  policyChecks: result.policyChecks,
                  respondEndpoint: "POST /v1/approval/respond",
                  source: sourceTrail,
                  degraded
                }
              }, 202);
            }
            return c.json({
              status: result.decision.status,
              reason: result.decision.reason,
              confidenceScore: result.decision.confidenceScore,
              correlationId: corrId,
              agentId,
              sessionId,
              degraded,
              sanitizedText: result.decision.sanitizedText,
              details: {
                intent: result.intent,
                threatsDetected: result.threatsDetected,
                matchedSignatures: result.matchedSignatures,
                riskSignals: result.riskSignals,
                maxSeverity: result.maxSeverity,
                trustScore: result.adjustedTrustScore,
                driftPenaltyApplied: result.driftPenaltyApplied,
                agentAnomaly: result.trustProfile.isAnomaly,
                policyChecks: result.policyChecks,
                governanceAction: result.governanceAction,
                source: sourceTrail
              }
            }, 200);
          } catch (error) {
            const reason = error instanceof Error ? error.message : "Unknown error";
            console.error("SentinelX Pipeline Error (internal exception, hard fail-safe BLOCK):", error);
            clearDegradation(corrId);
            addAuditEvent({
              correlationId: corrId,
              agentId,
              sessionId,
              status: "BLOCK",
              reason: `Internal security pipeline failure. ${reason}`,
              riskScore: 1,
              metadata: enrichedMetadata
            });
            return c.json({
              status: "BLOCK",
              reason: "Internal security pipeline failure. Fail-safe BLOCK applied.",
              correlationId: corrId
            }, 500);
          }
        }
      },
      // ── Alerts ──────────────────────────────────────────────────────────
      {
        path: "/v1/alerts",
        method: "GET",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const includeResolved = c.req.query("includeResolved") !== "false";
          const limitRaw = Number(c.req.query("limit") ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const alerts = getAlerts({
            includeResolved,
            limit
          });
          return c.json({
            total: alerts.length,
            alerts,
            correlationId: corrId
          }, 200);
        }
      },
      {
        path: "/v1/alerts/:id/resolve",
        method: "POST",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const id = c.req.param("id");
          const resolved = resolveAlert(id);
          if (!resolved) {
            return c.json({
              error: `Alert ${id} not found.`,
              correlationId: corrId
            }, 404);
          }
          return c.json({
            status: "RESOLVED",
            alertId: id,
            correlationId: corrId
          }, 200);
        }
      },
      // ── Audit log ───────────────────────────────────────────────────────
      {
        path: "/v1/audit",
        method: "GET",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const limitRaw = Number(c.req.query("limit") ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const events = getAuditEvents(limit);
          return c.json({
            total: events.length,
            events,
            correlationId: corrId
          }, 200);
        }
      },
      // ── Session behavior ────────────────────────────────────────────────
      {
        path: "/v1/sessions/:sessionId/behavior",
        method: "GET",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const behavior = getSessionBehavior(c.req.param("sessionId"));
          return c.json({
            ...behavior,
            correlationId: corrId
          }, 200);
        }
      },
      // ── Traces ──────────────────────────────────────────────────────────
      {
        path: "/v1/traces",
        method: "GET",
        handler: (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const qCorrId = typeof c.req.query("correlationId") === "string" ? c.req.query("correlationId") : void 0;
          const limitRaw = Number(c.req.query("limit") ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const spans = qCorrId ? getTraceSpansForCorrelation(qCorrId) : getTraceSpans(limit);
          return c.json({
            total: spans.length,
            spans,
            correlationId: corrId
          }, 200);
        }
      },
      // ── Human-in-the-loop approval ──────────────────────────────────────
      {
        path: "/v1/approval/respond",
        method: "POST",
        handler: async (c) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          let body;
          try {
            body = await c.req.json();
          } catch {
            return c.json({
              error: "Invalid JSON body.",
              correlationId: corrId
            }, 400);
          }
          const parsed = approvalSchema.safeParse(body);
          if (!parsed.success) {
            return c.json({
              error: "Invalid approval response schema.",
              correlationId: corrId,
              issues: parsed.error.issues
            }, 400);
          }
          const {
            approvalId,
            decision,
            supervisorId,
            comment
          } = parsed.data;
          const pending = await getApproval(approvalId);
          if (!pending || pending.status === "EXPIRED" || pending.expiresAt <= Date.now()) {
            return c.json({
              error: `Approval ID ${approvalId} not found, expired, or already resolved.`,
              correlationId: corrId
            }, 404);
          }
          const finalDecision = decision === "ALLOW" ? "ALLOW" : "BLOCK";
          console.log(`[HITL] Supervisor ${supervisorId} responded ${finalDecision} for approval ${approvalId}`);
          await deleteApproval(approvalId);
          return c.json({
            approvalId,
            finalDecision,
            supervisorId,
            comment,
            resolvedAt: (/* @__PURE__ */ new Date()).toISOString(),
            correlationId: corrId,
            message: `Request ${finalDecision === "ALLOW" ? "authorized and forwarded to target agent" : "denied and blocked by supervisor"}.`
          }, 200);
        }
      }
    ]
  }
});
console.log(`
\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557`);
console.log(`\u2551         SentinelX AI Security Orchestrator           \u2551`);
console.log(`\u2560\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2563`);
console.log(`\u2551  Mastra server starting on port ${process.env.PORT || 5e3}                 \u2551`);
console.log(`\u2551  LLM  \u2192  Featherless AI (${process.env.FEATHERLESS_MODEL?.split("/").pop() ?? "Qwen2.5-7B"})`);
console.log(`\u2551  DB   \u2192  Qdrant Cloud (${process.env.QDRANT_URL ? "\u2713 connected" : "\u2717 not configured"})`);
console.log(`\u2551  Guard\u2192  Enkrypt AI   (${process.env.ENKRYPT_API_KEY ? "\u2713 configured" : "\u2717 not configured"})`);
console.log(`\u255A\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255D
`);

export { mastra };
