export interface Alert {
  id: string;
  timestamp: string;
  type: string;
  severity: 'INFO' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
  agentId: string;
  resolved: boolean;
  correlationId?: string;
  resolvedAt?: string;
}

// Known limitation (Task 5): alerts remain in-memory (unlike approvals,
// which are Redis-backed when REDIS_URL is set — see approvalsStore.ts).
// They do not survive a restart. Promoting this to the same optional-Redis
// pattern is a natural follow-up once alert volume/retention needs it.
const alerts: Alert[] = [];
let alertCounter = 1;
const MAX_ALERTS = Number(process.env.MAX_ALERTS ?? 500);

export function addAlert(alert: Omit<Alert, 'id' | 'timestamp' | 'resolved'>): Alert {
  const newAlert: Alert = {
    id: `ALT-${alertCounter++}`,
    timestamp: new Date().toISOString(),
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

export function getAlerts(options: { includeResolved?: boolean; limit?: number } = {}): Alert[] {
  const includeResolved = options.includeResolved ?? true;
  const limit = Math.min(options.limit ?? 100, MAX_ALERTS);
  const filtered = includeResolved ? alerts : alerts.filter(alert => !alert.resolved);
  return filtered.slice(0, limit);
}

export function resolveAlert(id: string): boolean {
  const alert = alerts.find(a => a.id === id);
  if (alert) {
    alert.resolved = true;
    alert.resolvedAt = new Date().toISOString();
    console.log(`[AlertsDB] Resolved alert ${id}`);
    return true;
  }
  return false;
}
