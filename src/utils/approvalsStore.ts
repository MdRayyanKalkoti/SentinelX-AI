// ─── Persistent approvals store (Task 5) ───────────────────────────────────
// Backed by Redis when REDIS_URL is configured (key pattern `approval:{id}`),
// so pending human-in-the-loop approvals survive a server restart. Falls
// back to the original in-memory Map when no REDIS_URL is set, so the
// project still runs zero-config for local/demo use — this is a known
// limitation documented in the README, not a silent failure.
import type { RiskSeverity } from './securityTypes.js';

export interface PendingApproval {
  requestData: unknown;
  expiresAt: number;
  status: 'PENDING' | 'EXPIRED';
}

const SWEEP_INTERVAL_MS = Number(process.env.APPROVAL_SWEEP_INTERVAL_MS ?? 30_000);

interface ApprovalBackend {
  set(id: string, approval: PendingApproval): Promise<void>;
  get(id: string): Promise<PendingApproval | undefined>;
  delete(id: string): Promise<void>;
  markExpired(id: string): Promise<void>;
  sweepExpired(): Promise<number>;
  size(): Promise<number>;
}

class InMemoryApprovalBackend implements ApprovalBackend {
  private approvals = new Map<string, PendingApproval>();

  async set(id: string, approval: PendingApproval): Promise<void> {
    this.approvals.set(id, approval);
  }
  async get(id: string): Promise<PendingApproval | undefined> {
    return this.approvals.get(id);
  }
  async delete(id: string): Promise<void> {
    this.approvals.delete(id);
  }
  async markExpired(id: string): Promise<void> {
    const approval = this.approvals.get(id);
    if (approval) approval.status = 'EXPIRED';
  }
  async sweepExpired(): Promise<number> {
    const now = Date.now();
    let expired = 0;
    for (const approval of this.approvals.values()) {
      if (approval.status === 'PENDING' && approval.expiresAt <= now) {
        approval.status = 'EXPIRED';
        expired += 1;
      }
    }
    return expired;
  }
  async size(): Promise<number> {
    let pending = 0;
    for (const approval of this.approvals.values()) {
      if (approval.status === 'PENDING') pending += 1;
    }
    return pending;
  }
}

class RedisApprovalBackend implements ApprovalBackend {
  constructor(private redis: import('ioredis').Redis) {}

  private key(id: string): string {
    return `approval:${id}`;
  }

  async set(id: string, approval: PendingApproval): Promise<void> {
    const ttlSeconds = Math.max(1, Math.ceil((approval.expiresAt - Date.now()) / 1000) + 60);
    await this.redis.set(this.key(id), JSON.stringify(approval), 'EX', ttlSeconds);
  }
  async get(id: string): Promise<PendingApproval | undefined> {
    const raw = await this.redis.get(this.key(id));
    return raw ? (JSON.parse(raw) as PendingApproval) : undefined;
  }
  async delete(id: string): Promise<void> {
    await this.redis.del(this.key(id));
  }
  async markExpired(id: string): Promise<void> {
    const approval = await this.get(id);
    if (approval) {
      approval.status = 'EXPIRED';
      await this.redis.set(this.key(id), JSON.stringify(approval), 'EX', 3600);
    }
  }
  async sweepExpired(): Promise<number> {
    const keys = await this.redis.keys('approval:*');
    const now = Date.now();
    let expired = 0;
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      const approval = JSON.parse(raw) as PendingApproval;
      if (approval.status === 'PENDING' && approval.expiresAt <= now) {
        approval.status = 'EXPIRED';
        await this.redis.set(key, JSON.stringify(approval), 'EX', 3600);
        expired += 1;
      }
    }
    return expired;
  }
  async size(): Promise<number> {
    const keys = await this.redis.keys('approval:*');
    let pending = 0;
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      if ((JSON.parse(raw) as PendingApproval).status === 'PENDING') pending += 1;
    }
    return pending;
  }
}

let backend: ApprovalBackend | null = null;

async function getBackend(): Promise<ApprovalBackend> {
  if (backend) return backend;

  const redisUrl = process.env.REDIS_URL;
  if (redisUrl) {
    try {
      const { Redis } = await import('ioredis');
      const client = new Redis(redisUrl, { lazyConnect: true, maxRetriesPerRequest: 2 });
      await client.connect();
      console.log('[ApprovalsStore] Connected to Redis — approvals persist across restarts.');
      backend = new RedisApprovalBackend(client);
      return backend;
    } catch (err) {
      console.warn('[ApprovalsStore] Redis connection failed, falling back to in-memory store (approvals will NOT survive a restart):', err instanceof Error ? err.message : err);
    }
  } else {
    console.warn('[ApprovalsStore] REDIS_URL not configured — using in-memory approvals store (known limitation: does not survive a restart).');
  }

  backend = new InMemoryApprovalBackend();
  return backend;
}

export async function setApproval(id: string, approval: PendingApproval): Promise<void> {
  const b = await getBackend();
  await b.set(id, approval);
}

export async function getApproval(id: string): Promise<PendingApproval | undefined> {
  const b = await getBackend();
  return b.get(id);
}

export async function deleteApproval(id: string): Promise<void> {
  const b = await getBackend();
  await b.delete(id);
}

export async function pendingApprovalCount(): Promise<number> {
  const b = await getBackend();
  return b.size();
}

/** Background sweep job (Task 5 acceptance criterion): expires stale approvals instead of leaving them pending forever. */
export function startApprovalSweepJob(): NodeJS.Timeout {
  return setInterval(async () => {
    try {
      const b = await getBackend();
      const expired = await b.sweepExpired();
      if (expired > 0) console.log(`[ApprovalsStore] Sweep marked ${expired} approval(s) as EXPIRED.`);
    } catch (err) {
      console.warn('[ApprovalsStore] Sweep job failed:', err instanceof Error ? err.message : err);
    }
  }, SWEEP_INTERVAL_MS);
}

export type { RiskSeverity };
