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
