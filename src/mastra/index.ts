import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Mastra } from '@mastra/core';
import { z } from 'zod';

import {
  createConvIntelAgent,
  createSecurityAnalysisAgent,
  createTrustBehaviorAgent,
  createToolGovernanceAgent,
  createSecurityOrchestratorAgent,
} from '../../mastra.config.js';
import { runConvIntelAgent } from '../agents/convIntelAgent.js';
import { runSecurityAnalysisAgent } from '../agents/securityAnalysisAgent.js';
import { runTrustBehaviorAgent } from '../agents/trustBehaviorAgent.js';
import { runToolGovernanceAgent } from '../agents/toolGovernanceAgent.js';
import { runSecurityOrchestratorAgent } from '../agents/securityOrchestratorAgent.js';
import { addAuditEvent, getAuditEvents } from '../utils/auditLog.js';
import { getAlerts, resolveAlert } from '../utils/alertsDb.js';
import { storeConversation, initQdrantCollections } from '../utils/qdrant.js';
import { checkRateLimit } from '../utils/rateLimiter.js';
import type { RequestMetadata } from '../utils/securityTypes.js';
import { getTraceSpans, getTraceSpansForCorrelation } from '../utils/tracing.js';
import {
  getMetricsSnapshot,
  isDegraded,
  clearDegradation,
  recordRequestOutcome,
} from '../utils/metrics.js';
import {
  setApproval,
  getApproval,
  deleteApproval,
  pendingApprovalCount,
  startApprovalSweepJob,
} from '../utils/approvalsStore.js';
import { recordSessionEvent, getSessionBehavior } from '../utils/sessionBehavior.js';

// ── Startup side-effects ────────────────────────────────────────────────────
startApprovalSweepJob();
initQdrantCollections().catch((err) =>
  console.error(
    '[Startup] Qdrant init failed (will use fallback):',
    err instanceof Error ? err.message : err,
  ),
);

// ── Static assets (read once at startup) ───────────────────────────────────
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..', '..');

function readAsset(file: string): string {
  try {
    return fs.readFileSync(path.join(ROOT, file), 'utf8');
  } catch {
    return `<html><body><p>${file} not found</p></body></html>`;
  }
}

const DASHBOARD_HTML = readAsset('dashboard.html');
const DEMO_HTML = readAsset('demo.html');

// ── Validation schemas ──────────────────────────────────────────────────────
const metadataSchema = z
  .object({
    requestedTool: z.string().min(1).max(80).optional(),
    operation: z.string().min(1).max(120).optional(),
    targetResource: z.string().min(1).max(180).optional(),
    toolScopes: z.array(z.string().min(1).max(80)).max(20).optional(),
    userId: z.string().min(1).max(120).optional(),
    sourceIp: z.string().min(1).max(80).optional(),
  })
  .strict();

const executeSchema = z
  .object({
    text: z.string().min(1).max(20_000),
    agentId: z.string().min(1).max(120).default('agent-unknown'),
    sessionId: z.string().min(1).max(120).optional(),
    metadata: metadataSchema.default({}),
  })
  .strict();

const approvalSchema = z
  .object({
    approvalId: z.string().min(1).max(120),
    decision: z.enum(['ALLOW', 'DENY']),
    supervisorId: z.string().min(1).max(120).default('supervisor-unknown'),
    comment: z.string().max(500).optional(),
  })
  .strict();

const APPROVAL_TTL_MS = Number(process.env.APPROVAL_TTL_MS ?? 10 * 60 * 1000);
const REQUIRED_API_KEY = process.env.SENTINELX_API_KEY;

// ── Helpers ─────────────────────────────────────────────────────────────────
function getClientIp(c: any): string {
  const forwarded = c.req.header('x-forwarded-for')?.split(',')[0]?.trim();
  return forwarded ?? c.req.header('cf-connecting-ip') ?? 'unknown';
}

function correlationId(c: any): string {
  return c.req.header('x-correlation-id') ?? crypto.randomUUID();
}

function securityHeaders(c: any, corrId: string) {
  c.header('x-correlation-id', corrId);
  c.header('x-content-type-options', 'nosniff');
  c.header('x-frame-options', 'DENY');
  c.header('referrer-policy', 'no-referrer');
  c.header('cache-control', 'no-store');
}

// ── Mastra instance ─────────────────────────────────────────────────────────
export const mastra = new Mastra({
  agents: {
    convIntelAgent: createConvIntelAgent(),
    securityAnalysisAgent: createSecurityAnalysisAgent(),
    trustBehaviorAgent: createTrustBehaviorAgent(),
    toolGovernanceAgent: createToolGovernanceAgent(),
    securityOrchestratorAgent: createSecurityOrchestratorAgent(),
  },

  server: {
    port: Number(process.env.PORT) || 5000,
    host: '0.0.0.0',

    cors: {
      origin: '*',
      allowMethods: ['GET', 'POST', 'OPTIONS'],
      allowHeaders: ['Content-Type', 'x-api-key', 'x-correlation-id'],
      exposeHeaders: ['x-correlation-id', 'x-ratelimit-remaining'],
    },

    // Auth middleware: skip health endpoints; enforce API key when configured
    middleware: [
      async (c: any, next: any) => {
        if (!REQUIRED_API_KEY || c.req.path === '/healthz' || c.req.path === '/readyz') {
          await next();
          return;
        }
        if (c.req.header('x-api-key') !== REQUIRED_API_KEY) {
          const corrId = correlationId(c);
          return c.json({ error: 'Unauthorized', correlationId: corrId }, 401);
        }
        await next();
      },
    ],

    apiRoutes: [
      // ── Dashboard & demo UI ─────────────────────────────────────────────
      {
        path: '/',
        method: 'GET',
        handler: (c: any) => {
          c.header('content-type', 'text/html; charset=utf-8');
          return c.html(DASHBOARD_HTML);
        },
      },
      {
        path: '/demo',
        method: 'GET',
        handler: (c: any) => {
          c.header('content-type', 'text/html; charset=utf-8');
          return c.html(DEMO_HTML);
        },
      },

      // ── Health ──────────────────────────────────────────────────────────
      {
        path: '/healthz',
        method: 'GET',
        handler: (c: any) => c.json({ status: 'ok', service: 'sentinelx' }, 200),
      },
      {
        path: '/readyz',
        method: 'GET',
        handler: async (c: any) => {
          const pending = await pendingApprovalCount();
          return c.json({ status: 'ready', pendingApprovals: pending }, 200);
        },
      },

      // ── Metrics ─────────────────────────────────────────────────────────
      {
        path: '/v1/metrics',
        method: 'GET',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          return c.json({ ...getMetricsSnapshot(), correlationId: corrId }, 200);
        },
      },

      // ── Main security pipeline ───────────────────────────────────────────
      {
        path: '/v1/execute',
        method: 'POST',
        handler: async (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);

          let body: unknown;
          try {
            body = await c.req.json();
          } catch {
            return c.json(
              { status: 'BLOCK', reason: 'Invalid JSON body. Fail-safe BLOCK applied.', correlationId: corrId },
              400,
            );
          }

          const parsed = executeSchema.safeParse(body);
          if (!parsed.success) {
            return c.json(
              {
                status: 'BLOCK',
                reason: 'Invalid request schema. Fail-safe BLOCK applied.',
                correlationId: corrId,
                issues: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
              },
              400,
            );
          }

          const { text, agentId, metadata } = parsed.data;
          const sessionId = parsed.data.sessionId ?? `session-${crypto.randomUUID()}`;
          const enrichedMetadata: RequestMetadata = {
            ...metadata,
            sourceIp: metadata.sourceIp ?? getClientIp(c),
          };

          const limiter = checkRateLimit(`${agentId}:${sessionId}:${enrichedMetadata.sourceIp}`);
          c.header('x-ratelimit-remaining', String(limiter.remaining));
          if (!limiter.allowed) {
            c.header('retry-after', String(limiter.retryAfterSeconds));
            return c.json(
              { status: 'BLOCK', reason: 'Rate limit exceeded.', retryAfterSeconds: limiter.retryAfterSeconds, correlationId: corrId },
              429,
            );
          }

          console.log(
            `\n=== SentinelX Security Pipeline corr=${corrId} agent=${agentId} session=${sessionId} ===`,
          );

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
              orchestrator: result.decision.source,
            };
            const degraded = isDegraded(corrId);
            clearDegradation(corrId);
            recordRequestOutcome(Object.values(sourceTrail), degraded);

            console.log(
              `=== SentinelX Decision: [${result.decision.status}] | Score: ${result.decision.confidenceScore} | degraded=${degraded} | corr=${corrId} ===\n`,
            );

            await storeConversation(sessionId, text, result.decision.status);

            const decisionSeverityWeight: Record<string, number> = {
              ALLOW: 0,
              SANITIZE: 0.45,
              REQUIRE_HUMAN_APPROVAL: 0.65,
              BLOCK: 1,
            };
            const riskScore = Number(
              Math.max(
                1 - result.securityScore,
                decisionSeverityWeight[result.decision.status] ?? 0,
                result.governanceReasons.length > 0 ? 0.2 : 0,
              ).toFixed(2),
            );

            addAuditEvent({
              correlationId: corrId,
              agentId,
              sessionId,
              status: result.decision.status,
              reason: result.decision.reason,
              riskScore,
              metadata: enrichedMetadata,
            });
            recordSessionEvent(sessionId, text, result.decision.status, riskScore, corrId);

            if (result.decision.status === 'REQUIRE_HUMAN_APPROVAL') {
              const approvalId = `APPR-${crypto.randomUUID()}`;
              await setApproval(approvalId, {
                expiresAt: Date.now() + APPROVAL_TTL_MS,
                status: 'PENDING',
                requestData: {
                  text,
                  agentId,
                  sessionId,
                  correlationId: corrId,
                  decision: result.decision,
                  trustProfile: result.trustProfile,
                  policyChecks: result.policyChecks,
                  metadata: enrichedMetadata,
                },
              });

              return c.json(
                {
                  status: 'REQUIRE_HUMAN_APPROVAL',
                  approvalId,
                  expiresAt: new Date(Date.now() + APPROVAL_TTL_MS).toISOString(),
                  correlationId: corrId,
                  message: 'Execution paused. Human supervisor authorization is required.',
                  details: {
                    reason: result.decision.reason,
                    trustScore: result.adjustedTrustScore,
                    maxSeverity: result.maxSeverity,
                    riskSignals: result.riskSignals,
                    policyChecks: result.policyChecks,
                    respondEndpoint: 'POST /v1/approval/respond',
                    source: sourceTrail,
                    degraded,
                  },
                },
                202,
              );
            }

            return c.json(
              {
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
                  source: sourceTrail,
                },
              },
              200,
            );
          } catch (error: unknown) {
            const reason = error instanceof Error ? error.message : 'Unknown error';
            console.error('SentinelX Pipeline Error (internal exception, hard fail-safe BLOCK):', error);
            clearDegradation(corrId);
            addAuditEvent({
              correlationId: corrId,
              agentId,
              sessionId,
              status: 'BLOCK',
              reason: `Internal security pipeline failure. ${reason}`,
              riskScore: 1,
              metadata: enrichedMetadata,
            });
            return c.json(
              { status: 'BLOCK', reason: 'Internal security pipeline failure. Fail-safe BLOCK applied.', correlationId: corrId },
              500,
            );
          }
        },
      },

      // ── Alerts ──────────────────────────────────────────────────────────
      {
        path: '/v1/alerts',
        method: 'GET',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const includeResolved = c.req.query('includeResolved') !== 'false';
          const limitRaw = Number(c.req.query('limit') ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const alerts = getAlerts({ includeResolved, limit });
          return c.json({ total: alerts.length, alerts, correlationId: corrId }, 200);
        },
      },
      {
        path: '/v1/alerts/:id/resolve',
        method: 'POST',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const id = c.req.param('id');
          const resolved = resolveAlert(id);
          if (!resolved) {
            return c.json({ error: `Alert ${id} not found.`, correlationId: corrId }, 404);
          }
          return c.json({ status: 'RESOLVED', alertId: id, correlationId: corrId }, 200);
        },
      },

      // ── Audit log ───────────────────────────────────────────────────────
      {
        path: '/v1/audit',
        method: 'GET',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const limitRaw = Number(c.req.query('limit') ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const events = getAuditEvents(limit);
          return c.json({ total: events.length, events, correlationId: corrId }, 200);
        },
      },

      // ── Session behavior ────────────────────────────────────────────────
      {
        path: '/v1/sessions/:sessionId/behavior',
        method: 'GET',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const behavior = getSessionBehavior(c.req.param('sessionId'));
          return c.json({ ...behavior, correlationId: corrId }, 200);
        },
      },

      // ── Traces ──────────────────────────────────────────────────────────
      {
        path: '/v1/traces',
        method: 'GET',
        handler: (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);
          const qCorrId =
            typeof c.req.query('correlationId') === 'string' ? c.req.query('correlationId') : undefined;
          const limitRaw = Number(c.req.query('limit') ?? 100);
          const limit = Number.isFinite(limitRaw) ? limitRaw : 100;
          const spans = qCorrId ? getTraceSpansForCorrelation(qCorrId) : getTraceSpans(limit);
          return c.json({ total: spans.length, spans, correlationId: corrId }, 200);
        },
      },

      // ── Human-in-the-loop approval ──────────────────────────────────────
      {
        path: '/v1/approval/respond',
        method: 'POST',
        handler: async (c: any) => {
          const corrId = correlationId(c);
          securityHeaders(c, corrId);

          let body: unknown;
          try {
            body = await c.req.json();
          } catch {
            return c.json({ error: 'Invalid JSON body.', correlationId: corrId }, 400);
          }

          const parsed = approvalSchema.safeParse(body);
          if (!parsed.success) {
            return c.json(
              { error: 'Invalid approval response schema.', correlationId: corrId, issues: parsed.error.issues },
              400,
            );
          }

          const { approvalId, decision, supervisorId, comment } = parsed.data;
          const pending = await getApproval(approvalId);
          if (!pending || pending.status === 'EXPIRED' || pending.expiresAt <= Date.now()) {
            return c.json(
              { error: `Approval ID ${approvalId} not found, expired, or already resolved.`, correlationId: corrId },
              404,
            );
          }

          const finalDecision = decision === 'ALLOW' ? 'ALLOW' : 'BLOCK';
          console.log(`[HITL] Supervisor ${supervisorId} responded ${finalDecision} for approval ${approvalId}`);
          await deleteApproval(approvalId);

          return c.json(
            {
              approvalId,
              finalDecision,
              supervisorId,
              comment,
              resolvedAt: new Date().toISOString(),
              correlationId: corrId,
              message: `Request ${finalDecision === 'ALLOW' ? 'authorized and forwarded to target agent' : 'denied and blocked by supervisor'}.`,
            },
            200,
          );
        },
      },
    ],
  },
});

console.log(`\n╔══════════════════════════════════════════════════════╗`);
console.log(`║         SentinelX AI Security Orchestrator           ║`);
console.log(`╠══════════════════════════════════════════════════════╣`);
console.log(`║  Mastra server starting on port ${process.env.PORT || 5000}                 ║`);
console.log(`║  LLM  →  Featherless AI (${process.env.FEATHERLESS_MODEL?.split('/').pop() ?? 'Qwen2.5-7B'})`);
console.log(`║  DB   →  Qdrant Cloud (${process.env.QDRANT_URL ? '✓ connected' : '✗ not configured'})`);
console.log(`║  Guard→  Enkrypt AI   (${process.env.ENKRYPT_API_KEY ? '✓ configured' : '✗ not configured'})`);
console.log(`╚══════════════════════════════════════════════════════╝\n`);
