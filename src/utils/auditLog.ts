import { DecisionStatus, RequestMetadata } from './securityTypes.js';

export interface AuditEvent {
  id: string;
  timestamp: string;
  correlationId: string;
  agentId: string;
  sessionId: string;
  status: DecisionStatus;
  reason: string;
  riskScore: number;
  metadata?: RequestMetadata;
}

// Known limitation (Task 5): audit events remain in-memory (unlike
// approvals, which are Redis-backed when REDIS_URL is set — see
// approvalsStore.ts). They do not survive a restart; a compliance-grade
// audit trail should eventually move to durable storage (Redis/Postgres).
const auditEvents: AuditEvent[] = [];
let auditCounter = 1;
const MAX_AUDIT_EVENTS = Number(process.env.MAX_AUDIT_EVENTS ?? 1000);

export function addAuditEvent(event: Omit<AuditEvent, 'id' | 'timestamp'>): AuditEvent {
  const auditEvent: AuditEvent = {
    id: `AUD-${auditCounter++}`,
    timestamp: new Date().toISOString(),
    ...event
  };

  auditEvents.unshift(auditEvent);
  if (auditEvents.length > MAX_AUDIT_EVENTS) {
    auditEvents.length = MAX_AUDIT_EVENTS;
  }

  console.log(`[Audit] ${auditEvent.id} ${auditEvent.status} ${auditEvent.agentId}/${auditEvent.sessionId} corr=${auditEvent.correlationId}`);
  return auditEvent;
}

export function getAuditEvents(limit = 100): AuditEvent[] {
  return auditEvents.slice(0, Math.min(limit, MAX_AUDIT_EVENTS));
}
