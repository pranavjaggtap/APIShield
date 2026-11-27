import { Bot, Database, Gauge, Repeat, ShieldQuestion, SquareCode } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { BadgeColor } from "../common/Badge";
import type { DecisionOutcome, Severity, ThreatType } from "../../types/dashboard";

/**
 * Single source of truth for how each threat type / decision / severity is
 * labeled, iconified, and colored. Every badge, table row, and chart on the
 * dashboard reads from here so the same threat type or decision always looks
 * identical everywhere it appears.
 */

interface ThreatMeta {
  label: string;
  detector: string;
  icon: LucideIcon;
  /** Literal hex, not a Tailwind class - Recharts SVG fill props need a real color value. */
  chartColor: string;
}

export const THREAT_META: Record<ThreatType, ThreatMeta> = {
  SQL_INJECTION: { label: "SQL Injection", detector: "sql-injection", icon: Database, chartColor: "#3b82f6" },
  XSS: { label: "XSS", detector: "xss", icon: SquareCode, chartColor: "#8b5cf6" },
  REPLAY_ATTACK: { label: "Replay Attack", detector: "replay-attack", icon: Repeat, chartColor: "#22d3ee" },
  FREQUENCY_ABUSE: { label: "Frequency Abuse", detector: "frequency-abuse", icon: Gauge, chartColor: "#f97316" },
  BOT_AUTOMATION: { label: "Bot Automation", detector: "bot-automation", icon: Bot, chartColor: "#f59e0b" },
};

export const ALL_THREAT_TYPES: ThreatType[] = [
  "SQL_INJECTION",
  "XSS",
  "BOT_AUTOMATION",
  "FREQUENCY_ABUSE",
  "REPLAY_ATTACK",
];

export const NO_THREAT_META: ThreatMeta = {
  label: "None",
  detector: "none",
  icon: ShieldQuestion,
  chartColor: "#334155",
};

/** Exact normalized [0, 1] thresholds from com.apishield.decision.DefaultDecisionEngine. */
export const DECISION_THRESHOLDS = {
  MONITOR: 0.25,
  CHALLENGE: 0.5,
  THROTTLE: 0.65,
  BLOCK: 0.8,
} as const;

export const DECISION_ORDER: DecisionOutcome[] = ["ALLOW", "MONITOR", "CHALLENGE", "THROTTLE", "BLOCK"];

interface DecisionMeta {
  label: string;
  color: BadgeColor;
  chartColor: string;
  thresholdLabel: string;
  enforcementNote: string;
}

export const DECISION_META: Record<DecisionOutcome, DecisionMeta> = {
  ALLOW: {
    label: "ALLOW",
    color: "success",
    chartColor: "#10b981",
    thresholdLabel: "< 25/100",
    enforcementNote: "Routed normally",
  },
  MONITOR: {
    label: "MONITOR",
    color: "secondary",
    chartColor: "#22d3ee",
    thresholdLabel: "25–49/100",
    enforcementNote: "Routed normally; recorded for review",
  },
  CHALLENGE: {
    label: "CHALLENGE",
    color: "warning",
    chartColor: "#f59e0b",
    thresholdLabel: "50–64/100",
    enforcementNote: "Recorded by decision engine (gateway challenge not yet enforced)",
  },
  THROTTLE: {
    label: "THROTTLE",
    color: "orange",
    chartColor: "#f97316",
    thresholdLabel: "65–79/100",
    enforcementNote: "Recorded by decision engine (gateway throttling not yet enforced)",
  },
  BLOCK: {
    label: "BLOCK",
    color: "danger",
    chartColor: "#ef4444",
    thresholdLabel: ">= 80/100",
    enforcementNote: "Stopped by gateway with HTTP 403",
  },
};

interface SeverityMeta {
  label: string;
  color: BadgeColor;
  dotClassName: string;
}

export const SEVERITY_META: Record<Severity, SeverityMeta> = {
  LOW: { label: "Low", color: "secondary", dotClassName: "bg-secondary" },
  MEDIUM: { label: "Medium", color: "warning", dotClassName: "bg-warning" },
  HIGH: { label: "High", color: "orange", dotClassName: "bg-orange" },
  CRITICAL: { label: "Critical", color: "critical", dotClassName: "bg-critical" },
};

/**
 * Maps a backend detector name (ThreatSignal.detectorName) to its threat type, so persisted
 * signals reuse the same labels and icons as the rest of the dashboard. Returns null for any
 * other name - e.g. a fail-closed detector-failure signal, which is named after the detector class.
 */
const DETECTOR_THREAT_TYPE: Record<string, ThreatType> = {
  "sql-injection": "SQL_INJECTION",
  xss: "XSS",
  "replay-attack": "REPLAY_ATTACK",
  "frequency-abuse": "FREQUENCY_ABUSE",
  "bot-automation": "BOT_AUTOMATION",
};

export function threatTypeForDetector(detectorName: string): ThreatType | null {
  return DETECTOR_THREAT_TYPE[detectorName] ?? null;
}

export function isKnownDecision(decision: string): decision is DecisionOutcome {
  return Object.hasOwn(DECISION_META, decision);
}

/** Uses the exact DefaultDecisionEngine normalized [0, 1] bands. */
export function riskBadgeColor(riskScore: number): BadgeColor {
  if (riskScore >= DECISION_THRESHOLDS.BLOCK) return "danger";
  if (riskScore >= DECISION_THRESHOLDS.THROTTLE) return "orange";
  if (riskScore >= DECISION_THRESHOLDS.CHALLENGE) return "warning";
  if (riskScore >= DECISION_THRESHOLDS.MONITOR) return "secondary";
  return "success";
}

export function severityForScore(score: number): Severity {
  if (score >= DECISION_THRESHOLDS.BLOCK) return "CRITICAL";
  if (score >= DECISION_THRESHOLDS.THROTTLE) return "HIGH";
  if (score >= DECISION_THRESHOLDS.MONITOR) return "MEDIUM";
  return "LOW";
}
