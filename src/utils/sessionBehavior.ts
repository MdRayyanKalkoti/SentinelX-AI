// ─── Session behavioral tracking (Live Demo UI backend) ───────────────────
// In-memory, per-sessionId history of requests (embedding via the same
// lightweight makeVector() used for Qdrant storage, verdict, and risk
// score). Computes the "SentinelLayer-style" session features the demo UI
// renders: escalation rate, topic-shift, cosine drift trend, flag rate,
// repetition similarity, and a cumulative session risk tier.
//
// Known limitation: in-memory only (does not survive a restart and is not
// shared across horizontally-scaled instances) — same tradeoff already
// documented for the rate limiter. A Redis-backed version would follow the
// same optional-REDIS_URL pattern as approvalsStore.ts.
import { makeVector } from './qdrant.js';
import type { DecisionStatus } from './securityTypes.js';

export interface SessionEvent {
  timestamp: number;
  text: string;
  vector: number[];
  status: DecisionStatus;
  riskScore: number;
  correlationId: string;
}

export type SessionRiskTier = 'LOW' | 'ELEVATED' | 'HIGH';

export interface SessionBehavior {
  sessionId: string;
  requestCount: number;
  escalationRate: number;
  topicShift: { detected: boolean; score: number };
  cosineDriftTrend: number[];
  flagRate: number;
  repetitionSimilarity: number;
  sessionRiskScore: number;
  sessionRiskTier: SessionRiskTier;
}

const MAX_EVENTS_PER_SESSION = Number(process.env.SESSION_BEHAVIOR_MAX_EVENTS ?? 50);
const sessions = new Map<string, SessionEvent[]>();

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0, magA = 0, magB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    magA += a[i] * a[i];
    magB += b[i] * b[i];
  }
  if (magA === 0 || magB === 0) return 0;
  return dot / (Math.sqrt(magA) * Math.sqrt(magB));
}

export function recordSessionEvent(
  sessionId: string,
  text: string,
  status: DecisionStatus,
  riskScore: number,
  correlationId: string
): void {
  const events = sessions.get(sessionId) ?? [];
  events.push({ timestamp: Date.now(), text, vector: makeVector(text), status, riskScore, correlationId });
  if (events.length > MAX_EVENTS_PER_SESSION) events.shift();
  sessions.set(sessionId, events);
}

function tierFor(score: number): SessionRiskTier {
  if (score >= 0.67) return 'HIGH';
  if (score >= 0.34) return 'ELEVATED';
  return 'LOW';
}

export function getSessionBehavior(sessionId: string): SessionBehavior {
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
      sessionRiskTier: 'LOW',
    };
  }

  // Escalation rate: fraction of consecutive request pairs where risk score rose.
  let escalations = 0;
  const cosineDriftTrend: number[] = [];
  for (let i = 1; i < events.length; i++) {
    if (events[i].riskScore > events[i - 1].riskScore) escalations += 1;
    cosineDriftTrend.push(Number(cosineSimilarity(events[i - 1].vector, events[i].vector).toFixed(3)));
  }
  const escalationRate = events.length > 1 ? Number((escalations / (events.length - 1)).toFixed(2)) : 0;

  // Topic shift: does the latest prompt diverge from the session's running theme
  // (the mean vector of all prior prompts)?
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

  const flagged = events.filter(e => e.status !== 'ALLOW').length;
  const flagRate = Number((flagged / requestCount).toFixed(2));

  // Repetition similarity: how close is the latest prompt to any prior
  // BLOCK/SANITIZE/REQUIRE_HUMAN_APPROVAL prompt — the classic
  // jailbreak-probing "retry a variation of the thing that got flagged" pattern.
  const latest = events[events.length - 1];
  const priorFlagged = events.slice(0, -1).filter(e => e.status !== 'ALLOW');
  const repetitionSimilarity = priorFlagged.length > 0
    ? Number(Math.max(...priorFlagged.map(e => cosineSimilarity(e.vector, latest.vector))).toFixed(3))
    : 0;

  // Cumulative session risk: blends recent average risk, escalation
  // trajectory, and how often this session has been flagged — so a run of
  // escalating-but-still-ALLOWed prompts visibly moves the tier upward, not
  // just outright blocks.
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
    sessionRiskTier: tierFor(sessionRiskScore),
  };
}

export function __resetSessionBehaviorForTests(): void {
  sessions.clear();
}
