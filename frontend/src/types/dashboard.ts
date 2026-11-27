/**
 * Core data model for the APIShield dashboard, aligned with the backend
 * SecurityEventResponse, ContextualRiskScoreEngine, and DefaultDecisionEngine.
 */

export type ThreatType =
  | "SQL_INJECTION"
  | "XSS"
  | "REPLAY_ATTACK"
  | "FREQUENCY_ABUSE"
  | "BOT_AUTOMATION";

/**
 * Five-tier decision outcomes produced by com.apishield.decision.DefaultDecisionEngine:
 * ALLOW (< 0.25), MONITOR [0.25, 0.50), CHALLENGE [0.50, 0.65),
 * THROTTLE [0.65, 0.80), BLOCK (>= 0.80).
 */
export type DecisionOutcome = "ALLOW" | "MONITOR" | "CHALLENGE" | "THROTTLE" | "BLOCK";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type ComponentStatus = "OPERATIONAL" | "DEGRADED" | "DOWN" | "UNKNOWN";

export type SecurityPosture = "PROTECTED" | "AT_RISK" | "CRITICAL";

export type TimeRangeOption = "1h" | "24h" | "7d" | "all";

export interface DashboardSummary {
  totalEvents: number;
  sampledEvents: number;
  threatsDetected: number;
  requestsAllowed: number;
  requestsMonitored: number;
  requestsChallenged: number;
  requestsThrottled: number;
  requestsBlocked: number;
  averageRiskScore: number;
  securityPosture: SecurityPosture;
  postureExplanation: string;
}

export interface DashboardThreatSignal {
  detector: string;
  threatType: ThreatType | null;
  detected: boolean;
  severity: number;
  description: string;
}

export interface SecurityEvent {
  id: string;
  requestId: string;
  timestamp: string;
  clientIp: string;
  userId: string | null;
  routeId: string | null;
  method: string;
  endpoint: string;
  threatType: ThreatType | null;
  detectedThreats: ThreatType[];
  threatSignals: DashboardThreatSignal[];
  severity: Severity;
  riskScore: number;
  threatScore: number;
  decision: DecisionOutcome;
  decisionReason: string;
}

export interface ThreatStatistic {
  threatType: ThreatType;
  detector: string;
  count: number;
  percentage: number;
}

export interface TrafficPoint {
  timestamp: string;
  allowed: number;
  monitored: number;
  challenged: number;
  throttled: number;
  blocked: number;
}

export interface RiskPoint {
  timestamp: string;
  averageRiskScore: number;
  eventCount: number;
}

export interface RiskBucketStatistic {
  band: string;
  rangeLabel: string;
  decision: DecisionOutcome;
  count: number;
  percentage: number;
}

export interface DecisionStatistic {
  decision: DecisionOutcome;
  count: number;
  percentage: number;
}

export interface SystemHealth {
  gateway: ComponentStatus;
  securityEventsApi: ComponentStatus;
  actuatorStatus: string | null;
}
