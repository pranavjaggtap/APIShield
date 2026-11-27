import { ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import type { ApiResponseResult, SecurityEventRecord, SecurityInference } from "../../types/apiConsole";
import { formatRiskScore, formatRiskScoreDecimal } from "../../lib/formatters";
import { cn } from "../../lib/cn";
import { Badge } from "../common/Badge";
import { RiskBadge } from "../security/RiskBadge";
import { DECISION_META, THREAT_META, isKnownDecision, threatTypeForDetector } from "../security/securityMeta";
import { EventDecisionBadge } from "./EventDecisionBadge";

interface SecurityResultPanelProps {
  inference: SecurityInference | null;
  response: ApiResponseResult | null;
  matchedEvent: SecurityEventRecord | null;
  hasAccessToken: boolean;
  awaitingEvent: boolean;
}

const INFERENCE_META: Record<
  SecurityInference,
  { label: string; icon: typeof ShieldCheck; color: string; badgeBg: string; explanation: string }
> = {
  BLOCKED: {
    label: "HTTP 403 Blocked",
    icon: ShieldX,
    color: "text-danger",
    badgeBg: "bg-danger/10 border-danger/25",
    explanation:
      "APIShield returned HTTP 403 with its block response before routing to the downstream service.",
  },
  NOT_BLOCKED: {
    label: "Routed (Not Blocked)",
    icon: ShieldCheck,
    color: "text-success",
    badgeBg: "bg-success/10 border-success/25",
    explanation:
      "APIShield did not block this request with HTTP 403. Note that ALLOW, MONITOR, CHALLENGE, and THROTTLE all route downstream today.",
  },
  UNKNOWN: {
    label: "No HTTP Response",
    icon: ShieldQuestion,
    color: "text-text-muted",
    badgeBg: "bg-white/5 border-border-strong",
    explanation: "No HTTP response was received from the gateway.",
  },
};

export function SecurityResultPanel({
  inference,
  response,
  matchedEvent,
  hasAccessToken,
  awaitingEvent,
}: SecurityResultPanelProps) {
  if (!inference && !matchedEvent && !awaitingEvent) {
    return (
      <div className="flex min-h-[140px] items-center justify-center text-center text-sm text-text-muted">
        Send a request or run a Quick Security Test to inspect the HTTP outcome and recorded security event here.
      </div>
    );
  }

  const meta = inference ? INFERENCE_META[inference] : null;
  const Icon = meta?.icon ?? ShieldQuestion;
  const decisionMeta =
    matchedEvent && isKnownDecision(matchedEvent.decision) ? DECISION_META[matchedEvent.decision] : null;

  const allSignals = matchedEvent ? matchedEvent.threatSignals : [];
  const detectedSignals = [...allSignals]
    .filter((signal) => signal.detected)
    .sort((a, b) => b.severity - a.severity);
  const cleanSignals = allSignals.filter((signal) => !signal.detected);

  return (
    <div className="flex flex-col gap-4">
      {meta && (
        <div className="rounded-lg border border-border bg-surface-raised/60 p-3">
          <p className="text-[11px] font-medium uppercase tracking-wider text-text-muted">1. Actual HTTP Response</p>
          <div className="mt-2 flex items-center gap-3">
            <span className={cn("flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border", meta.badgeBg)}>
              <Icon className={cn("h-4 w-4", meta.color)} strokeWidth={1.75} />
            </span>
            <div>
              <p className={cn("text-sm font-semibold", meta.color)}>
                {response ? `HTTP ${response.status} — ${meta.label}` : meta.label}
              </p>
              <p className="text-xs text-text-secondary">{meta.explanation}</p>
            </div>
          </div>
        </div>
      )}

      <div className="rounded-lg border border-border bg-surface-raised/60 p-3">
        <p className="text-[11px] font-medium uppercase tracking-wider text-text-muted">
          {meta ? "2. Recorded Security Evaluation" : "Recorded Security Evaluation"}
        </p>

        {matchedEvent ? (
          <div className="mt-2.5 flex flex-col gap-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-text-secondary">Decision</span>
              <EventDecisionBadge decision={matchedEvent.decision} />
            </div>

            <div className="grid grid-cols-2 gap-2 rounded-md border border-border bg-surface p-2.5">
              <div>
                <p className="text-[11px] text-text-muted">Contextual Risk Score</p>
                <div className="mt-1 flex items-center gap-1.5">
                  <RiskBadge riskScore={matchedEvent.riskScore} />
                  <span className="font-mono text-[11px] text-text-muted">
                    ({formatRiskScoreDecimal(matchedEvent.riskScore)})
                  </span>
                </div>
              </div>
              <div>
                <p className="text-[11px] text-text-muted">Threat Score</p>
                <div className="mt-1 flex items-center gap-1.5">
                  <RiskBadge riskScore={matchedEvent.threatScore} />
                  <span className="font-mono text-[11px] text-text-muted">
                    ({formatRiskScoreDecimal(matchedEvent.threatScore)})
                  </span>
                </div>
              </div>
            </div>

            <div>
              <p className="text-xs leading-relaxed text-text-secondary">{matchedEvent.decisionReason}</p>
              {decisionMeta && <p className="mt-0.5 text-[11px] text-text-muted">{decisionMeta.enforcementNote}</p>}
            </div>

            <div className="border-t border-border pt-2.5">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-medium text-text-primary">Detected Signals</p>
                <span className="font-mono text-[11px] text-text-secondary">
                  Signals Detected: {detectedSignals.length} of {allSignals.length}
                </span>
              </div>

              {allSignals.length === 0 ? (
                <p className="mt-1.5 text-xs text-text-muted">No threat signals returned for this event.</p>
              ) : detectedSignals.length === 0 ? (
                <p className="mt-1.5 text-xs text-text-muted">No threat signals detected.</p>
              ) : (
                <ul className="mt-2 flex flex-col gap-1.5">
                  {detectedSignals.map((signal) => {
                    const threatType = threatTypeForDetector(signal.detector);
                    const label = threatType ? THREAT_META[threatType].label : signal.detector;
                    return (
                      <li
                        key={signal.detector}
                        className="flex flex-col gap-0.5 rounded border border-danger/25 bg-danger/5 px-2.5 py-2 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-text-primary">{label}</span>
                          <span className="font-mono font-semibold text-danger">
                            {formatRiskScore(signal.severity)}
                          </span>
                        </div>
                        <span className="text-[11px] text-text-secondary">{signal.description}</span>
                      </li>
                    );
                  })}
                </ul>
              )}

              {cleanSignals.length > 0 && (
                <div className="mt-2.5">
                  <p className="mb-1.5 text-[11px] text-text-muted">Undetected signals ({cleanSignals.length})</p>
                  <div className="flex flex-wrap gap-1.5">
                    {cleanSignals.map((signal) => {
                      const threatType = threatTypeForDetector(signal.detector);
                      const label = threatType ? THREAT_META[threatType].label : signal.detector;
                      return (
                        <Badge key={signal.detector} color="neutral" title={signal.description}>
                          {label}: {formatRiskScore(signal.severity)}
                        </Badge>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div className="border-t border-border pt-2 text-[11px] text-text-muted">
              Event ID: <span className="break-all font-mono text-text-secondary">{matchedEvent.id}</span>
            </div>
          </div>
        ) : !hasAccessToken ? (
          <p className="mt-2 text-xs leading-relaxed text-text-muted">
            Apply a Bearer JWT in the Security Events panel below to look up the recorded decision, contextual risk
            score, and all five detector signals. HTTP status alone never determines the risk score.
          </p>
        ) : awaitingEvent ? (
          <p className="mt-2 text-xs leading-relaxed text-text-muted">
            Waiting for APIShield&apos;s background event persistence and refreshing…
          </p>
        ) : (
          <p className="mt-2 text-xs leading-relaxed text-text-muted">
            No matching persisted security event was found yet (requests rejected at JWT auth with 401 do not reach the
            security pipeline). Press Refresh below if persistence was delayed.
          </p>
        )}
      </div>
    </div>
  );
}
