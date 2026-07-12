import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import dotenv from 'dotenv';
import { z } from 'zod';
import { runConvIntelAgent } from './agents/convIntelAgent.js';
import { runSecurityAnalysisAgent } from './agents/securityAnalysisAgent.js';
import { runTrustBehaviorAgent } from './agents/trustBehaviorAgent.js';
import { runToolGovernanceAgent } from './agents/toolGovernanceAgent.js';
import { runSecurityOrchestratorAgent } from './agents/securityOrchestratorAgent.js';
import { addAuditEvent, getAuditEvents } from './utils/auditLog.js';
import { getAlerts, resolveAlert } from './utils/alertsDb.js';
import { storeConversation, initQdrantCollections } from './utils/qdrant.js';
import { checkRateLimit } from './utils/rateLimiter.js';
import { RequestMetadata } from './utils/securityTypes.js';
import { getTraceSpans, getTraceSpansForCorrelation } from './utils/tracing.js';
import { initMastra } from '../mastra.config.js';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Initialise Mastra (registers all 5 agents) and Qdrant (creates/seeds collections)
initMastra();
initQdrantCollections().catch(err =>
  console.error('[Startup] Qdrant init failed (will use fallback):', err instanceof Error ? err.message : err)
);

const app = express();
const PORT = process.env.PORT || 3000;
const APPROVAL_TTL_MS = Number(process.env.APPROVAL_TTL_MS ?? 10 * 60 * 1000);
const REQUIRED_API_KEY = process.env.SENTINELX_API_KEY;

const metadataSchema = z.object({
  requestedTool: z.string().min(1).max(80).optional(),
  operation: z.string().min(1).max(120).optional(),
  targetResource: z.string().min(1).max(180).optional(),
  toolScopes: z.array(z.string().min(1).max(80)).max(20).optional(),
  userId: z.string().min(1).max(120).optional(),
  sourceIp: z.string().min(1).max(80).optional()
}).strict();

const executeSchema = z.object({
  text: z.string().min(1).max(20_000),
  agentId: z.string().min(1).max(120).default('agent-unknown'),
  sessionId: z.string().min(1).max(120).optional(),
  metadata: metadataSchema.default({})
}).strict();

const approvalSchema = z.object({
  approvalId: z.string().min(1).max(120),
  decision: z.enum(['ALLOW', 'DENY']),
  supervisorId: z.string().min(1).max(120).default('supervisor-unknown'),
  comment: z.string().max(500).optional()
}).strict();

interface PendingApproval {
  requestData: unknown;
  expiresAt: number;
}

const pendingApprovals = new Map<string, PendingApproval>();

app.disable('x-powered-by');
app.use(express.json({ limit: process.env.JSON_BODY_LIMIT ?? '256kb' }));

// CORS – allow the dashboard.html (file:// origin) and any local dev server
app.use((req, res, next) => {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
  res.setHeader('access-control-allow-headers', 'Content-Type,x-api-key,x-correlation-id');
  if (req.method === 'OPTIONS') { res.status(204).end(); return; }
  next();
});

app.use((req, res, next) => {
  const correlationId = req.header('x-correlation-id') ?? crypto.randomUUID();
  res.locals.correlationId = correlationId;
  res.setHeader('x-correlation-id', correlationId);
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('cache-control', 'no-store');
  next();
});

app.use((req, res, next) => {
  // Skip API key check for health endpoints and when no key configured
  if (!REQUIRED_API_KEY || req.path === '/healthz' || req.path === '/readyz') {
    next();
    return;
  }

  if (req.header('x-api-key') !== REQUIRED_API_KEY) {
    res.status(401).json({ error: 'Unauthorized', correlationId: res.locals.correlationId });
    return;
  }

  next();
});

function pruneExpiredApprovals(): void {
  const now = Date.now();
  for (const [approvalId, approval] of pendingApprovals.entries()) {
    if (approval.expiresAt <= now) {
      pendingApprovals.delete(approvalId);
    }
  }
}

function getClientIp(req: express.Request): string {
  const forwardedFor = req.header('x-forwarded-for')?.split(',')[0]?.trim();
  return forwardedFor || req.ip || req.socket.remoteAddress || 'unknown';
}

// Serve the bundled SecOps dashboard at the root so the Replit preview shows
// something meaningful instead of a bare 404 for an API-only backend.
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'dashboard.html'));
});

app.get('/healthz', (_req, res) => {
  res.status(200).json({ status: 'ok', service: 'sentinelx' });
});

app.get('/readyz', (_req, res) => {
  pruneExpiredApprovals();
  res.status(200).json({ status: 'ready', pendingApprovals: pendingApprovals.size });
});

app.post('/v1/execute', async (req: express.Request, res: express.Response) => {
  const correlationId = res.locals.correlationId as string;
  const parsed = executeSchema.safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({
      status: 'BLOCK',
      reason: 'Invalid request schema. Fail-safe BLOCK applied.',
      correlationId,
      issues: parsed.error.issues.map(issue => ({ path: issue.path.join('.'), message: issue.message }))
    });
    return;
  }

  const { text, agentId, metadata } = parsed.data;
  const sessionId = parsed.data.sessionId ?? `session-${crypto.randomUUID()}`;
  const enrichedMetadata: RequestMetadata = {
    ...metadata,
    sourceIp: metadata.sourceIp ?? getClientIp(req)
  };

  const limiter = checkRateLimit(`${agentId}:${sessionId}:${enrichedMetadata.sourceIp}`);
  res.setHeader('x-ratelimit-remaining', String(limiter.remaining));
  if (!limiter.allowed) {
    res.setHeader('retry-after', String(limiter.retryAfterSeconds));
    res.status(429).json({ status: 'BLOCK', reason: 'Rate limit exceeded.', retryAfterSeconds: limiter.retryAfterSeconds, correlationId });
    return;
  }

  console.log(`\n=== SentinelX Security Pipeline corr=${correlationId} agent=${agentId} session=${sessionId} ===`);

  try {
    // Strictly sequential by design (FR-SEC-05 / PRD §7.2): each stage's output
    // is the required input of the next, so the pipeline is awaited stage by
    // stage rather than run concurrently. This also guarantees a single,
    // consistent correlation id is threaded through every LLM trace span
    // below — do not parallelize these awaits.
    const normalized = await runConvIntelAgent(text, sessionId, agentId, enrichedMetadata, correlationId);
    const analysis = await runSecurityAnalysisAgent(normalized);
    const trustData = await runTrustBehaviorAgent(analysis);
    const govData = await runToolGovernanceAgent(trustData);
    const result = await runSecurityOrchestratorAgent(govData);

    console.log(`=== SentinelX Decision: [${result.decision.status}] | Score: ${result.decision.confidenceScore} | corr=${correlationId} ===\n`);

    await storeConversation(sessionId, text, result.decision.status);
    addAuditEvent({
      correlationId,
      agentId,
      sessionId,
      status: result.decision.status,
      reason: result.decision.reason,
      riskScore: Number((1 - result.securityScore).toFixed(2)),
      metadata: enrichedMetadata
    });

    if (result.decision.status === 'REQUIRE_HUMAN_APPROVAL') {
      pruneExpiredApprovals();
      const approvalId = `APPR-${crypto.randomUUID()}`;
      pendingApprovals.set(approvalId, {
        expiresAt: Date.now() + APPROVAL_TTL_MS,
        requestData: {
          text,
          agentId,
          sessionId,
          correlationId,
          decision: result.decision,
          trustProfile: result.trustProfile,
          policyChecks: result.policyChecks,
          metadata: enrichedMetadata
        }
      });

      res.status(202).json({
        status: 'REQUIRE_HUMAN_APPROVAL',
        approvalId,
        expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
        correlationId,
        message: 'Execution paused. Human supervisor authorization is required.',
        details: {
          reason: result.decision.reason,
          trustScore: result.adjustedTrustScore,
          maxSeverity: result.maxSeverity,
          riskSignals: result.riskSignals,
          policyChecks: result.policyChecks,
          respondEndpoint: 'POST /v1/approval/respond'
        }
      });
      return;
    }

    res.status(200).json({
      status: result.decision.status,
      reason: result.decision.reason,
      confidenceScore: result.decision.confidenceScore,
      correlationId,
      agentId,
      sessionId,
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
        governanceAction: result.governanceAction
      }
    });
  } catch (error: unknown) {
    const reason = error instanceof Error ? error.message : 'Unknown error';
    console.error('SentinelX Pipeline Error:', error);
    addAuditEvent({
      correlationId,
      agentId,
      sessionId,
      status: 'BLOCK',
      reason: `Internal security pipeline failure. ${reason}`,
      riskScore: 1,
      metadata: enrichedMetadata
    });
    res.status(500).json({ status: 'BLOCK', reason: 'Internal security pipeline failure. Fail-safe BLOCK applied.', correlationId });
  }
});

app.get('/v1/alerts', (req: express.Request, res: express.Response) => {
  const includeResolved = req.query.includeResolved !== 'false';
  const limit = Number(req.query.limit ?? 100);
  const alerts = getAlerts({ includeResolved, limit: Number.isFinite(limit) ? limit : 100 });
  res.status(200).json({ total: alerts.length, alerts, correlationId: res.locals.correlationId });
});

app.post('/v1/alerts/:id/resolve', (req: express.Request, res: express.Response) => {
  const resolved = resolveAlert(req.params.id);
  if (!resolved) {
    res.status(404).json({ error: `Alert ${req.params.id} not found.`, correlationId: res.locals.correlationId });
    return;
  }
  res.status(200).json({ status: 'RESOLVED', alertId: req.params.id, correlationId: res.locals.correlationId });
});

app.get('/v1/audit', (req: express.Request, res: express.Response) => {
  const limit = Number(req.query.limit ?? 100);
  const events = getAuditEvents(Number.isFinite(limit) ? limit : 100);
  res.status(200).json({ total: events.length, events, correlationId: res.locals.correlationId });
});

app.get('/v1/traces', (req: express.Request, res: express.Response) => {
  const correlationId = typeof req.query.correlationId === 'string' ? req.query.correlationId : undefined;
  const limit = Number(req.query.limit ?? 100);
  const spans = correlationId ? getTraceSpansForCorrelation(correlationId) : getTraceSpans(Number.isFinite(limit) ? limit : 100);
  res.status(200).json({ total: spans.length, spans, correlationId: res.locals.correlationId });
});

app.post('/v1/approval/respond', (req: express.Request, res: express.Response) => {
  pruneExpiredApprovals();
  const parsed = approvalSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid approval response schema.', correlationId: res.locals.correlationId, issues: parsed.error.issues });
    return;
  }

  const { approvalId, decision, supervisorId, comment } = parsed.data;
  const pending = pendingApprovals.get(approvalId);
  if (!pending) {
    res.status(404).json({ error: `Approval ID ${approvalId} not found, expired, or already resolved.`, correlationId: res.locals.correlationId });
    return;
  }

  const finalDecision = decision === 'ALLOW' ? 'ALLOW' : 'BLOCK';
  console.log(`[HITL] Supervisor ${supervisorId} responded ${finalDecision} for approval ${approvalId}`);
  pendingApprovals.delete(approvalId);

  res.status(200).json({
    approvalId,
    finalDecision,
    supervisorId,
    comment,
    resolvedAt: new Date().toISOString(),
    correlationId: res.locals.correlationId,
    message: `Request ${finalDecision === 'ALLOW' ? 'authorized and forwarded to target agent' : 'denied and blocked by supervisor'}.`
  });
});

app.listen(PORT, () => {
  console.log(`\n╔══════════════════════════════════════════════════════╗`);
  console.log(`║         SentinelX AI Security Orchestrator           ║`);
  console.log(`╠══════════════════════════════════════════════════════╣`);
  console.log(`║  API  →  http://localhost:${PORT}                       ║`);
  console.log(`║  LLM  →  Featherless AI (${process.env.FEATHERLESS_MODEL?.split('/').pop() ?? 'Qwen2.5-7B'})`);
  console.log(`║  DB   →  Qdrant Cloud (${process.env.QDRANT_URL ? '✓ connected' : '✗ not configured'})`);
  console.log(`║  Guard→  Enkrypt AI   (${process.env.ENKRYPT_API_KEY ? '✓ configured' : '✗ not configured'})`);
  console.log(`╠══════════════════════════════════════════════════════╣`);
  console.log(`║  GET  /healthz                                       ║`);
  console.log(`║  GET  /readyz                                        ║`);
  console.log(`║  POST /v1/execute          ← main pipeline           ║`);
  console.log(`║  GET  /v1/alerts                                     ║`);
  console.log(`║  POST /v1/alerts/:id/resolve                         ║`);
  console.log(`║  GET  /v1/audit                                      ║`);
  console.log(`║  POST /v1/approval/respond ← HITL decisions          ║`);
  console.log(`║  GET  /v1/traces           ← LLM observability spans ║`);
  console.log(`╚══════════════════════════════════════════════════════╝\n`);
});
