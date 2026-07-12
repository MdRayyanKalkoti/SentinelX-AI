export type DecisionStatus = 'ALLOW' | 'SANITIZE' | 'BLOCK' | 'REQUIRE_HUMAN_APPROVAL';

export type RiskSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface RequestMetadata {
  requestedTool?: string;
  operation?: string;
  targetResource?: string;
  toolScopes?: string[];
  userId?: string;
  sourceIp?: string;
}

export interface RiskSignal {
  id: string;
  category: string;
  severity: RiskSeverity;
  description: string;
}
