import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useDashboardData } from "../hooks/useDashboardData";
import { formatDateTime, formatNumber, formatRiskScore } from "../lib/formatters";
import { TelemetryGate } from "../components/common/TelemetryGate";
import { Card } from "../components/common/Card";
import { EmptyState } from "../components/common/EmptyState";
import { Badge } from "../components/common/Badge";
import { DecisionBadge } from "../components/security/DecisionBadge";
import { RiskBadge } from "../components/security/RiskBadge";
import { ALL_THREAT_TYPES, THREAT_META } from "../components/security/securityMeta";

export function ThreatsPage() {
  const state = useDashboardData("all");

  return (
    <TelemetryGate
      title="Threats"
      description="Detections recorded across APIShield's five backend threat detectors."
      {...state}
      onRefresh={state.refresh}
    >
      {(snapshot) => {
        const threatEvents = snapshot.events.filter((event) => event.threatSignals.some((s) => s.detected));

        const detectorCounts = ALL_THREAT_TYPES.map((type) => {
          const meta = THREAT_META[type];
          const count = threatEvents.reduce(
            (sum, event) => sum + event.threatSignals.filter((s) => s.detected && s.detector === meta.detector).length,
            0,
          );
          return { type, meta, count };
        });

        return (
          <>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
              {detectorCounts.map(({ type, meta, count }) => {
                const Icon = meta.icon;
                return (
                  <div key={type} className="rounded-xl border border-border bg-surface p-4">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-text-secondary">{meta.label}</span>
                      <Icon className="h-4 w-4 text-primary" strokeWidth={1.75} />
                    </div>
                    <p className="mt-2 text-2xl font-semibold text-text-primary">{formatNumber(count)}</p>
                    <p className="mt-1 font-mono text-[11px] text-text-muted">{meta.detector}</p>
                  </div>
                );
              })}
            </div>

            <Card
              title="Detected Threat Events"
              description={`Showing ${formatNumber(threatEvents.length)} event(s) with at least one triggered detector signal (from latest ${formatNumber(snapshot.summary.sampledEvents)} persisted events)`}
              bodyClassName={threatEvents.length > 0 ? "p-0" : undefined}
            >
              {threatEvents.length === 0 ? (
                <EmptyState
                  icon={ShieldCheck}
                  title="No threats detected"
                  description="None of the persisted security events triggered any of the five threat detectors."
                />
              ) : (
                <div className="max-h-[560px] overflow-auto rounded-lg border border-border">
                  <table className="w-full border-collapse text-sm">
                    <thead className="sticky top-0 z-10 bg-surface-raised">
                      <tr>
                        {["Time", "Method", "Path", "Client IP", "Triggered Signals", "Threat Score", "Risk Score", "Decision"].map(
                          (col) => (
                            <th
                              key={col}
                              scope="col"
                              className="whitespace-nowrap border-b border-border px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-text-muted"
                            >
                              {col}
                            </th>
                          ),
                        )}
                      </tr>
                    </thead>
                    <tbody>
                      {threatEvents.map((event) => {
                        const detected = event.threatSignals.filter((s) => s.detected);
                        return (
                          <tr
                            key={event.id}
                            className="border-b border-border/60 transition-colors duration-150 last:border-b-0 hover:bg-surface-hover"
                          >
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-text-secondary">
                              {formatDateTime(event.timestamp)}
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-text-primary">
                              {event.method}
                            </td>
                            <td className="max-w-[200px] truncate whitespace-nowrap px-4 py-2.5 font-mono text-xs text-text-primary" title={event.endpoint}>
                              {event.endpoint}
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-text-secondary">
                              {event.clientIp}
                            </td>
                            <td className="px-4 py-2.5">
                              <div className="flex flex-wrap gap-1">
                                {detected.map((signal) => (
                                  <Badge key={signal.detector} color="danger" icon={<ShieldAlert className="h-3 w-3" />}>
                                    {signal.detector} ({formatRiskScore(signal.severity)})
                                  </Badge>
                                ))}
                              </div>
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5">
                              <RiskBadge riskScore={event.threatScore} />
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5">
                              <RiskBadge riskScore={event.riskScore} />
                            </td>
                            <td className="whitespace-nowrap px-4 py-2.5">
                              <DecisionBadge decision={event.decision} />
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </>
        );
      }}
    </TelemetryGate>
  );
}
