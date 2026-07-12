import { z } from 'zod';

// ─── Enterprise integration webhook schemas ────────────────────────────────
// Concrete, validated payload contracts for the enterprise tools SentinelX
// notifies (Jira, GitHub). These are the schemas an enterprise's Jira/GitHub
// webhook config must match to interoperate with SentinelX's HITL and
// governance workflows (PRD §5.2 Tool Governance, FR-SEC-07).

export const JiraWebhookPayloadSchema = z.object({
  event: z.enum(['ticket.created', 'ticket.updated', 'ticket.resolved']),
  ticketId: z.string().min(1),
  summary: z.string().min(1).max(255),
  description: z.string().max(4000).optional(),
  assignee: z.string().min(1),
  deadline: z.string().datetime().optional(),
  correlationId: z.string().min(1).describe('SentinelX correlation id that triggered this ticket, for end-to-end traceability'),
}).strict();
export type JiraWebhookPayload = z.infer<typeof JiraWebhookPayloadSchema>;

export const GitHubWebhookPayloadSchema = z.object({
  event: z.enum(['issue.opened', 'issue.closed', 'issue.assigned']),
  repo: z.string().regex(/^[\w.-]+\/[\w.-]+$/, 'expected "owner/repo" format'),
  issueNumber: z.number().int().positive().optional(),
  title: z.string().min(1).max(255),
  assignee: z.string().min(1),
  correlationId: z.string().min(1),
}).strict();
export type GitHubWebhookPayload = z.infer<typeof GitHubWebhookPayloadSchema>;

export interface ToolActivity {
  commitsCount: number;
  ticketsUpdated: boolean;
  slackDiscussionsCount: number;
  healthStatus: "HEALTHY" | "BLOCKED" | "INACTIVE";
}

export async function createJiraTicket(summary: string, description: string, assignee: string, deadline: string): Promise<string> {
  const ticketId = `JIRA-${Math.floor(Math.random() * 9000) + 1000}`;
  console.log(`[Jira] Created ticket ${ticketId}: "${summary}" assigned to ${assignee} (Deadline: ${deadline})`);
  return ticketId;
}

export async function createGitHubIssue(repo: string, title: string, assignee: string): Promise<string> {
  const issueNumber = Math.floor(Math.random() * 500) + 1;
  console.log(`[GitHub] Created issue #${issueNumber} in ${repo}: "${title}" assigned to ${assignee}`);
  return `https://github.com/${repo}/issues/${issueNumber}`;
}

export async function sendSlackReminder(channel: string, user: string, text: string): Promise<void> {
  console.log(`[Slack] Dispatched reminder to @${user} in #${channel}: "${text}"`);
}

export async function pollToolActivity(taskId: string, assignee: string): Promise<ToolActivity> {
  console.log(`[Integrations] Polling Jira/GitHub/Slack activity for Task ${taskId} assigned to ${assignee}`);
  
  // Return mock tool activity based on task properties
  const mockRandom = Math.random();
  if (mockRandom < 0.3) {
    return {
      commitsCount: 0,
      ticketsUpdated: false,
      slackDiscussionsCount: 0,
      healthStatus: "INACTIVE"
    };
  } else if (mockRandom < 0.6) {
    return {
      commitsCount: 0,
      ticketsUpdated: false,
      slackDiscussionsCount: 4,
      healthStatus: "BLOCKED"
    };
  } else {
    return {
      commitsCount: 3,
      ticketsUpdated: true,
      slackDiscussionsCount: 8,
      healthStatus: "HEALTHY"
    };
  }
}
