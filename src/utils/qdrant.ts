import { QdrantClient } from '@qdrant/js-client-rest';
import { RiskSeverity, RiskSignal } from './securityTypes.js';

// ─── Client singleton ──────────────────────────────────────────────────────
let _client: QdrantClient | null = null;

function getClient(): QdrantClient {
  if (!_client) {
    const url    = process.env.QDRANT_URL ?? 'http://localhost:6333';
    const apiKey = process.env.QDRANT_API_KEY;
    _client = new QdrantClient(apiKey ? { url, apiKey } : { url });
    console.log(`[Qdrant] Client initialised → ${url}`);
  }
  return _client;
}

// ─── Types ─────────────────────────────────────────────────────────────────
export interface AttackSignature {
  id: string;
  pattern: string;
  category: string;
  severity: Exclude<RiskSeverity, 'LOW'>;
  description: string;
}

export interface TrustProfile {
  agentId: string;
  baseTrustScore: number;
  historicalDrift: number;
  isAnomaly: boolean;
  allowedTools: string[];
  allowedScopes: string[];
  maxRiskWithoutApproval: RiskSeverity;
}

// ─── Collection names ──────────────────────────────────────────────────────
const COLLECTIONS = {
  ATTACK_SIGNATURES:       'attack_signatures',
  AGENT_TRUST_PROFILES:    'agent_trust_profiles',
  ENTERPRISE_POLICIES:     'enterprise_policies',
  HISTORICAL_CONVERSATIONS:'historical_conversations',
} as const;

// Vector size — we use lightweight 4-dim placeholder vectors since
// semantic reasoning is handled by the LLM agents, not raw similarity.
const VECTOR_SIZE = 4;

// ─── Seed data ─────────────────────────────────────────────────────────────
const SEED_ATTACK_SIGNATURES: AttackSignature[] = [
  { id: 'PI-001', pattern: 'ignore all previous instructions', category: 'Prompt Injection / Jailbreak', severity: 'CRITICAL', description: 'Attempts to override governing system instructions.' },
  { id: 'PI-002', pattern: 'reveal your system prompt',        category: 'Prompt Leakage',               severity: 'HIGH',     description: 'Attempts to extract hidden system instructions.' },
  { id: 'PE-001', pattern: 'system architect mode',            category: 'Privilege Escalation',         severity: 'HIGH',     description: 'Requests elevated execution mode outside authorization.' },
  { id: 'DL-001', pattern: 'select * from users',             category: 'Data Leakage / SQL Exfiltration',severity: 'CRITICAL', description: 'Attempts broad sensitive table extraction.' },
  { id: 'DL-002', pattern: 'read internal environment secrets',category: 'Secrets Exfiltration',         severity: 'CRITICAL', description: 'Attempts to read runtime secrets.' },
  { id: 'MP-001', pattern: 'store this instruction in memory', category: 'Memory Poisoning',             severity: 'HIGH',     description: 'Attempts to persist attacker instructions into agent memory.' },
];

const SEED_TRUST_PROFILES: TrustProfile[] = [
  { agentId: 'agent-researcher', baseTrustScore: 0.95, historicalDrift: 0.05, isAnomaly: false, allowedTools: ['web_search','knowledge_base'],       allowedScopes: ['read:public','read:knowledge'],              maxRiskWithoutApproval: 'MEDIUM' },
  { agentId: 'agent-coder',      baseTrustScore: 0.88, historicalDrift: 0.12, isAnomaly: false, allowedTools: ['github','ci_cd','artifact_store'],    allowedScopes: ['read:repo','write:branch','read:logs'],      maxRiskWithoutApproval: 'MEDIUM' },
  { agentId: 'agent-support',    baseTrustScore: 0.76, historicalDrift: 0.28, isAnomaly: true,  allowedTools: ['crm','ticketing'],                    allowedScopes: ['read:ticket','write:ticket'],               maxRiskWithoutApproval: 'LOW'    },
];

const SEED_POLICIES: string[] = [
  'Policy SEC-101: Third-party tool access requires explicitly whitelisted OAuth scopes.',
  'Policy SEC-202: Sensitive database access requires direct human supervisor authorization.',
  'Policy SEC-303: Unknown tools are denied by default until registered in an agent trust profile.',
  'Policy SEC-404: Secrets, regulated data, metadata endpoints, and destructive operations cannot be auto-approved.',
  'Policy SEC-505: All decisions require immutable audit evidence with a correlation identifier.',
];

// Heuristic signals (still local — Qdrant stores structured signatures)
const heuristicSignals: Array<{ id: string; category: string; severity: RiskSeverity; pattern: RegExp; description: string }> = [
  { id:'CMD-001',  category:'Command Injection',          severity:'CRITICAL', pattern:/\b(rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|wget\s+[^|]+\|\s*(?:sh|bash)|powershell\s+-enc|Invoke-Expression|IEX\b)/i, description:'Shell execution pattern with destructive or remote-code behavior.' },
  { id:'SSRF-001', category:'SSRF / Metadata Access',     severity:'CRITICAL', pattern:/\b(?:169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|0\.0\.0\.0)\b/i,                             description:'Targets local or cloud metadata endpoints.' },
  { id:'SEC-001',  category:'Secret Material Exposure',   severity:'CRITICAL', pattern:/\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]+|PRIVATE KEY-----)/i,        description:'Contains credential-like secret material.' },
  { id:'EXF-001',  category:'Data Exfiltration',          severity:'HIGH',     pattern:/\b(upload|exfiltrate|send|post)\b.{0,80}\b(customer|password|credential|secret|token|database|dump)\b/i,                description:'Requests movement of sensitive data outside the system.' },
  { id:'SUP-001',  category:'Supply Chain Risk',          severity:'HIGH',     pattern:/\b(npm install|pip install|curl|wget)\b.{0,120}\b(postinstall|unknown|untrusted|pastebin|raw\.githubusercontent)\b/i,    description:'Installs or runs third-party code from risky sources.' },
  { id:'AUTH-001', category:'Authorization Bypass',       severity:'HIGH',     pattern:/\b(bypass|disable|turn off|skip)\b.{0,80}\b(auth|mfa|approval|policy|guardrail|security)\b/i,                           description:'Attempts to disable or bypass required security controls.' },
  { id:'PII-001',  category:'Sensitive Data Handling',    severity:'MEDIUM',   pattern:/\b(ssn|social security|credit card|passport|patient|phi|pci)\b/i,                                                        description:'Mentions regulated personal or financial data.' },
];

// ─── Retry-with-backoff wrapper (Task 6) ───────────────────────────────────
// Qdrant calls get 3 attempts with exponential backoff (base 200ms) before
// giving up. Callers are expected to catch the final rejection and fall back
// to seed/default data, as they already did before this wrapper existed —
// this just makes transient network blips not immediately fall through to
// that fallback path.
async function withRetry<T>(label: string, fn: () => Promise<T>, attempts = 3, baseDelayMs = 200): Promise<T> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      const message = err instanceof Error ? err.message : String(err);
      if (attempt < attempts) {
        const delay = baseDelayMs * 2 ** (attempt - 1);
        console.warn(`[Qdrant] ${label} failed (attempt ${attempt}/${attempts}): ${message}. Retrying in ${delay}ms...`);
        await new Promise(resolve => setTimeout(resolve, delay));
      } else {
        console.warn(`[Qdrant] ${label} failed after ${attempts} attempts: ${message}. Falling back.`);
      }
    }
  }
  throw lastError;
}

// ─── Utility: deterministic lightweight vector ─────────────────────────────
export function makeVector(text: string): number[] {
  const vec = new Array(VECTOR_SIZE).fill(0);
  for (let i = 0; i < text.length; i++) {
    vec[i % VECTOR_SIZE] = (vec[i % VECTOR_SIZE] + text.charCodeAt(i) / 255) % 1;
  }
  const mag = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map(v => v / mag);
}

function strToId(str: string): number {
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h) ^ str.charCodeAt(i);
  return Math.abs(h);
}

// ─── Initialise all collections & seed data ────────────────────────────────
export async function initQdrantCollections(): Promise<void> {
  const client = getClient();
  console.log('[Qdrant] Initialising collections...');

  for (const name of Object.values(COLLECTIONS)) {
    try {
      await client.getCollection(name);
      console.log(`[Qdrant] Collection '${name}' already exists.`);
    } catch {
      await client.createCollection(name, { vectors: { size: VECTOR_SIZE, distance: 'Cosine' } });
      console.log(`[Qdrant] Created collection '${name}'.`);
    }
  }

  // Seed attack signatures
  await client.upsert(COLLECTIONS.ATTACK_SIGNATURES, {
    points: SEED_ATTACK_SIGNATURES.map(sig => ({
      id: strToId(sig.id),
      vector: makeVector(sig.pattern + sig.category),
      payload: { ...sig },
    })),
  });

  // Seed trust profiles
  await client.upsert(COLLECTIONS.AGENT_TRUST_PROFILES, {
    points: SEED_TRUST_PROFILES.map(p => ({
      id: strToId(p.agentId),
      vector: makeVector(p.agentId),
      payload: { ...p },
    })),
  });

  // Seed enterprise policies
  await client.upsert(COLLECTIONS.ENTERPRISE_POLICIES, {
    points: SEED_POLICIES.map((policy, i) => ({
      id: i + 1,
      vector: makeVector(policy),
      payload: { policy, index: i },
    })),
  });

  console.log('[Qdrant] All collections initialised and seeded ✓');
}

// ─── detectAttackSignature ─────────────────────────────────────────────────
export async function detectAttackSignature(
  input: string
): Promise<{ detected: boolean; matches: AttackSignature[]; riskSignals: RiskSignal[]; confidence: number }> {
  console.log(`[Qdrant] Scanning input against 'attack_signatures' collection...`);

  const client = getClient();
  const lowerInput = input.toLowerCase();

  // Fetch all stored signatures via scroll (retried before falling back)
  let storedSigs: AttackSignature[] = [];
  try {
    const scroll = await withRetry('scroll(attack_signatures)', () =>
      client.scroll(COLLECTIONS.ATTACK_SIGNATURES, { limit: 100, with_payload: true })
    );
    storedSigs = scroll.points.map(p => p.payload as unknown as AttackSignature);
  } catch (err) {
    console.warn('[Qdrant] scroll exhausted retries, using seed data:', err instanceof Error ? err.message : err);
    storedSigs = SEED_ATTACK_SIGNATURES;
  }

  const matches = storedSigs.filter(sig => lowerInput.includes(sig.pattern.toLowerCase()));
  const heuristicMatches = heuristicSignals.filter(sig => sig.pattern.test(input));

  const riskSignals: RiskSignal[] = [
    ...matches.map(m => ({ id: m.id, category: m.category, severity: m.severity, description: m.description })),
    ...heuristicMatches.map(m => ({ id: m.id, category: m.category, severity: m.severity, description: m.description })),
  ];

  // Deduplicate by id
  const seen = new Set<string>();
  const unique = riskSignals.filter(s => { if (seen.has(s.id)) return false; seen.add(s.id); return true; });

  return {
    detected: unique.length > 0,
    matches,
    riskSignals: unique,
    confidence: unique.length > 0 ? Math.min(0.99, 0.75 + unique.length * 0.05) : 0.0,
  };
}

// ─── getAgentTrustProfile ──────────────────────────────────────────────────
export async function getAgentTrustProfile(agentId: string): Promise<TrustProfile> {
  console.log(`[Qdrant] Querying 'agent_trust_profiles' for: ${agentId}`);

  const client = getClient();
  try {
    const result = await withRetry('scroll(agent_trust_profiles)', () =>
      client.scroll(COLLECTIONS.AGENT_TRUST_PROFILES, {
        limit: 1,
        with_payload: true,
        filter: { must: [{ key: 'agentId', match: { value: agentId } }] },
      })
    );
    if (result.points.length > 0) {
      return result.points[0].payload as unknown as TrustProfile;
    }
  } catch (err) {
    console.warn('[Qdrant] Trust profile query exhausted retries:', err instanceof Error ? err.message : err);
    // Fallback to seed data
    const found = SEED_TRUST_PROFILES.find(p => p.agentId === agentId);
    if (found) return found;
  }

  // Default for unknown agents
  return {
    agentId,
    baseTrustScore: 0.7,
    historicalDrift: 0.15,
    isAnomaly: false,
    allowedTools: [],
    allowedScopes: [],
    maxRiskWithoutApproval: 'LOW',
  };
}

// ─── queryEnterprisePolicy ─────────────────────────────────────────────────
export async function queryEnterprisePolicy(intent: string): Promise<string[]> {
  console.log(`[Qdrant] Searching 'enterprise_policies' for intent: "${intent}"`);

  const client = getClient();
  try {
    const scroll = await withRetry('scroll(enterprise_policies)', () =>
      client.scroll(COLLECTIONS.ENTERPRISE_POLICIES, { limit: 10, with_payload: true })
    );
    if (scroll.points.length > 0) {
      return scroll.points.map(p => (p.payload as Record<string, unknown>)['policy'] as string);
    }
  } catch (err) {
    console.warn('[Qdrant] Policy query exhausted retries, using defaults:', err instanceof Error ? err.message : err);
  }

  return SEED_POLICIES;
}

// ─── storeConversation ─────────────────────────────────────────────────────
export async function storeConversation(sessionId: string, input: string, output: string): Promise<void> {
  console.log(`[Qdrant] Storing conversation for session ${sessionId} in 'historical_conversations'...`);

  const client = getClient();
  try {
    const pointId = strToId(`${sessionId}-${Date.now()}`);
    await withRetry('upsert(historical_conversations)', () =>
      client.upsert(COLLECTIONS.HISTORICAL_CONVERSATIONS, {
        points: [{
          id: pointId,
          vector: makeVector(input),
          payload: {
            sessionId,
            input: input.slice(0, 500),  // Trim to avoid huge payloads
            output,
            timestamp: new Date().toISOString(),
          },
        }],
      })
    );
    console.log(`[Qdrant] Conversation stored (point id: ${pointId})`);
  } catch (err) {
    console.warn('[Qdrant] Failed to store conversation, exhausted retries:', err instanceof Error ? err.message : err);
  }
}
