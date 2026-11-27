import {
  DECISION_ORDER,
  DECISION_THRESHOLDS,
  isKnownDecision,
  severityForScore,
  threatTypeForDetector,
} from "../components/security/securityMeta";
import type { SecurityEventRecord } from "../types/apiConsole";
import type {
  ComponentStatus,
  DashboardSummary,
  DashboardThreatSignal,
  DecisionOutcome,
  DecisionStatistic,
  RiskBucketStatistic,
  RiskPoint,
  SecurityEvent,
  SecurityPosture,
  SystemHealth,
  ThreatStatistic,
  ThreatType,
  TimeRangeOption,
  TrafficPoint,
} from "../types/dashboard";
import { SecurityEventApiError, securityEventService } from "./apiRequestService";

const DASHBOARD_FETCH_SIZE = 100;

export interface DashboardSnapshot {
  summary: DashboardSummary;
  threats: ThreatStatistic[];
  events: SecurityEvent[];
  traffic: TrafficPoint[];
  risk: RiskPoint[];
  riskBuckets: RiskBucketStatistic[];
  health: SystemHealth;
  decisions: DecisionStatistic[];
  isPartialSample: boolean;
}

const TIME_RANGE_MS: Record<Exclude<TimeRangeOption, "all">, number> = {
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
};

function mapRecordToDashboardEvent(record: SecurityEventRecord): SecurityEvent {
  const threatSignals: DashboardThreatSignal[] = record.threatSignals.map((signal) => ({
    detector: signal.detector,
    threatType: threatTypeForDetector(signal.detector),
    detected: signal.detected,
    severity: signal.severity,
    description: signal.description,
  }));

  const detectedSignals = threatSignals
    .filter((signal) => signal.detected)
    .sort((a, b) => b.severity - a.severity);

  const detectedThreats: ThreatType[] = [];
  for (const signal of detectedSignals) {
    if (signal.threatType && !detectedThreats.includes(signal.threatType)) {
      detectedThreats.push(signal.threatType);
    }
  }

  const decision: DecisionOutcome = isKnownDecision(record.decision) ? record.decision : "MONITOR";

  return {
    id: record.id,
    requestId: record.requestId,
    timestamp: record.timestamp,
    clientIp: record.clientIp,
    userId: record.userId,
    routeId: record.routeId,
    method: record.method,
    endpoint: record.path,
    threatType: detectedThreats[0] ?? null,
    detectedThreats,
    threatSignals,
    severity: severityForScore(Math.max(record.riskScore, record.threatScore)),
    riskScore: record.riskScore,
    threatScore: record.threatScore,
    decision,
    decisionReason: record.decisionReason,
  };
}

function chooseBucketSizeMs(events: SecurityEvent[]): number {
  if (events.length < 2) return 60 * 60 * 1000;
  const times = events.map((event) => new Date(event.timestamp).getTime());
  const spanMs = Math.max(...times) - Math.min(...times);
  if (spanMs <= 2 * 60 * 60 * 1000) return 5 * 60 * 1000;
  if (spanMs <= 48 * 60 * 60 * 1000) return 60 * 60 * 1000;
  return 24 * 60 * 60 * 1000;
}

function buildTimeSeries(events: SecurityEvent[]): { traffic: TrafficPoint[]; risk: RiskPoint[] } {
  if (events.length === 0) {
    return { traffic: [], risk: [] };
  }

  const bucketSizeMs = chooseBucketSizeMs(events);
  const buckets = new Map<
    number,
    {
      allowed: number;
      monitored: number;
      challenged: number;
      throttled: number;
      blocked: number;
      riskSum: number;
      count: number;
    }
  >();

  for (const event of events) {
    const ms = new Date(event.timestamp).getTime();
    if (!Number.isFinite(ms)) continue;
    const bucketStart = Math.floor(ms / bucketSizeMs) * bucketSizeMs;
    const entry = buckets.get(bucketStart) ?? {
      allowed: 0,
      monitored: 0,
      challenged: 0,
      throttled: 0,
      blocked: 0,
      riskSum: 0,
      count: 0,
    };
    if (event.decision === "ALLOW") entry.allowed += 1;
    else if (event.decision === "MONITOR") entry.monitored += 1;
    else if (event.decision === "CHALLENGE") entry.challenged += 1;
    else if (event.decision === "THROTTLE") entry.throttled += 1;
    else if (event.decision === "BLOCK") entry.blocked += 1;

    entry.riskSum += event.riskScore;
    entry.count += 1;
    buckets.set(bucketStart, entry);
  }

  const sortedStarts = [...buckets.keys()].sort((a, b) => a - b);
  const traffic: TrafficPoint[] = [];
  const risk: RiskPoint[] = [];

  for (const start of sortedStarts) {
    const bucket = buckets.get(start)!;
    const timestamp = new Date(start).toISOString();
    traffic.push({
      timestamp,
      allowed: bucket.allowed,
      monitored: bucket.monitored,
      challenged: bucket.challenged,
      throttled: bucket.throttled,
      blocked: bucket.blocked,
    });
    risk.push({
      timestamp,
      averageRiskScore: bucket.count > 0 ? bucket.riskSum / bucket.count : 0,
      eventCount: bucket.count,
    });
  }

  return { traffic, risk };
}

function buildThreatStatistics(events: SecurityEvent[]): ThreatStatistic[] {
  const counts = new Map<ThreatType, { detector: string; count: number }>();

  for (const event of events) {
    for (const signal of event.threatSignals) {
      if (!signal.detected || !signal.threatType) continue;
      const existing = counts.get(signal.threatType);
      if (existing) {
        existing.count += 1;
      } else {
        counts.set(signal.threatType, { detector: signal.detector, count: 1 });
      }
    }
  }

  const totalDetections = [...counts.values()].reduce((sum, item) => sum + item.count, 0);
  if (totalDetections === 0) return [];

  return [...counts.entries()]
    .map(([threatType, { detector, count }]) => ({
      threatType,
      detector,
      count,
      percentage: (count / totalDetections) * 100,
    }))
    .sort((a, b) => b.count - a.count);
}

function buildRiskBuckets(events: SecurityEvent[]): RiskBucketStatistic[] {
  const bands: {
    band: string;
    rangeLabel: string;
    decision: DecisionOutcome;
    matches: (score: number) => boolean;
  }[] = [
    {
      band: "0–24",
      rangeLabel: "0–24/100",
      decision: "ALLOW",
      matches: (score) => score < DECISION_THRESHOLDS.MONITOR,
    },
    {
      band: "25–49",
      rangeLabel: "25–49/100",
      decision: "MONITOR",
      matches: (score) => score >= DECISION_THRESHOLDS.MONITOR && score < DECISION_THRESHOLDS.CHALLENGE,
    },
    {
      band: "50–64",
      rangeLabel: "50–64/100",
      decision: "CHALLENGE",
      matches: (score) => score >= DECISION_THRESHOLDS.CHALLENGE && score < DECISION_THRESHOLDS.THROTTLE,
    },
    {
      band: "65–79",
      rangeLabel: "65–79/100",
      decision: "THROTTLE",
      matches: (score) => score >= DECISION_THRESHOLDS.THROTTLE && score < DECISION_THRESHOLDS.BLOCK,
    },
    {
      band: "80–100",
      rangeLabel: "80–100/100",
      decision: "BLOCK",
      matches: (score) => score >= DECISION_THRESHOLDS.BLOCK,
    },
  ];

  const total = events.length;
  return bands.map((band) => {
    const count = events.filter((event) => band.matches(event.riskScore)).length;
    return {
      band: band.band,
      rangeLabel: band.rangeLabel,
      decision: band.decision,
      count,
      percentage: total > 0 ? (count / total) * 100 : 0,
    };
  });
}

function buildPosture(
  totalEvents: number,
  threatsDetected: number,
  requestsBlocked: number,
  averageRiskScore: number,
): { securityPosture: SecurityPosture; postureExplanation: string } {
  if (totalEvents === 0) {
    return {
      securityPosture: "PROTECTED",
      postureExplanation:
        "No security events have been recorded yet. Send requests through the API Console to observe live evaluation.",
    };
  }

  const blockShare = requestsBlocked / totalEvents;
  if (averageRiskScore >= DECISION_THRESHOLDS.BLOCK || blockShare >= 0.5) {
    return {
      securityPosture: "CRITICAL",
      postureExplanation: `${requestsBlocked} of ${totalEvents} evaluated events resulted in BLOCK decisions (avg risk ${Math.round(averageRiskScore * 100)}/100).`,
    };
  }

  if (averageRiskScore >= DECISION_THRESHOLDS.MONITOR || threatsDetected > 0) {
    return {
      securityPosture: "AT_RISK",
      postureExplanation: `${threatsDetected} event(s) triggered threat detectors (${requestsBlocked} blocked) across ${totalEvents} evaluated requests.`,
    };
  }

  return {
    securityPosture: "PROTECTED",
    postureExplanation: `All ${totalEvents} evaluated requests passed with no detected threat signals.`,
  };
}

export async function fetchActuatorHealth(signal?: AbortSignal): Promise<{ gateway: ComponentStatus; actuatorStatus: string | null }> {
  try {
    const response = await fetch("/actuator/health", {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
    if (!response.ok) {
      return { gateway: response.status >= 500 ? "DOWN" : "DEGRADED", actuatorStatus: `HTTP ${response.status}` };
    }
    const payload = (await response.json()) as { status?: string };
    const status = typeof payload?.status === "string" ? payload.status.toUpperCase() : "UNKNOWN";
    if (status === "UP") {
      return { gateway: "OPERATIONAL", actuatorStatus: "UP" };
    }
    if (status === "DOWN" || status === "OUT_OF_SERVICE") {
      return { gateway: "DOWN", actuatorStatus: status };
    }
    return { gateway: "DEGRADED", actuatorStatus: status };
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    return { gateway: "DOWN", actuatorStatus: "UNREACHABLE" };
  }
}

export async function fetchDashboardSnapshot(
  accessToken: string,
  timeRange: TimeRangeOption,
  signal?: AbortSignal,
): Promise<DashboardSnapshot> {
  const [page, actuator] = await Promise.all([
    securityEventService.list({ page: 0, size: DASHBOARD_FETCH_SIZE, decision: null }, accessToken, signal),
    fetchActuatorHealth(signal),
  ]);

  const allFetchedEvents = page.content.map(mapRecordToDashboardEvent);

  const cutoffMs = timeRange === "all" ? null : Date.now() - TIME_RANGE_MS[timeRange];
  const events =
    cutoffMs === null
      ? allFetchedEvents
      : allFetchedEvents.filter((event) => {
          const ms = new Date(event.timestamp).getTime();
          return Number.isFinite(ms) && ms >= cutoffMs;
        });

  const isPartialSample = page.totalElements > page.content.length;

  // When viewing all time and DB has >100 records, query exact DB totals per decision.
  let decisionCounts: Record<DecisionOutcome, number>;
  let totalEvents = events.length;

  if (timeRange === "all" && isPartialSample) {
    const countEntries = await Promise.all(
      DECISION_ORDER.map(async (outcome) => {
        const result = await securityEventService.list({ page: 0, size: 1, decision: outcome }, accessToken, signal);
        return [outcome, result.totalElements] as const;
      }),
    );
    decisionCounts = Object.fromEntries(countEntries) as Record<DecisionOutcome, number>;
    totalEvents = page.totalElements;
  } else {
    decisionCounts = { ALLOW: 0, MONITOR: 0, CHALLENGE: 0, THROTTLE: 0, BLOCK: 0 };
    for (const event of events) {
      decisionCounts[event.decision] += 1;
    }
    if (timeRange === "all") {
      totalEvents = page.totalElements;
    }
  }

  const decisionDenominator = DECISION_ORDER.reduce((sum, outcome) => sum + decisionCounts[outcome], 0);
  const decisions: DecisionStatistic[] =
    decisionDenominator === 0
      ? []
      : DECISION_ORDER.map((outcome) => ({
          decision: outcome,
          count: decisionCounts[outcome],
          percentage: (decisionCounts[outcome] / decisionDenominator) * 100,
        }));

  const threatsDetected = events.filter((event) => event.threatSignals.some((s) => s.detected)).length;
  const averageRiskScore =
    events.length > 0 ? events.reduce((sum, event) => sum + event.riskScore, 0) / events.length : 0;

  const { securityPosture, postureExplanation } = buildPosture(
    totalEvents,
    threatsDetected,
    decisionCounts.BLOCK,
    averageRiskScore,
  );

  const summary: DashboardSummary = {
    totalEvents,
    sampledEvents: events.length,
    threatsDetected,
    requestsAllowed: decisionCounts.ALLOW,
    requestsMonitored: decisionCounts.MONITOR,
    requestsChallenged: decisionCounts.CHALLENGE,
    requestsThrottled: decisionCounts.THROTTLE,
    requestsBlocked: decisionCounts.BLOCK,
    averageRiskScore,
    securityPosture,
    postureExplanation,
  };

  const { traffic, risk } = buildTimeSeries(events);
  const threats = buildThreatStatistics(events);
  const riskBuckets = buildRiskBuckets(events);

  const health: SystemHealth = {
    gateway: actuator.gateway,
    securityEventsApi: "OPERATIONAL",
    actuatorStatus: actuator.actuatorStatus,
  };

  return {
    summary,
    threats,
    events,
    traffic,
    risk,
    riskBuckets,
    health,
    decisions,
    isPartialSample,
  };
}

export function isUnauthorizedDashboardError(error: unknown): boolean {
  return error instanceof SecurityEventApiError && error.kind === "UNAUTHORIZED";
}
