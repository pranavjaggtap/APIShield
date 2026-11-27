import { BarChart3 } from "lucide-react";
import { useDashboardData } from "../hooks/useDashboardData";
import { formatNumber } from "../lib/formatters";
import { TelemetryGate } from "../components/common/TelemetryGate";
import { Card } from "../components/common/Card";
import { EmptyState } from "../components/common/EmptyState";
import { RiskDistributionChart } from "../components/charts/RiskDistributionChart";
import { RiskTrendChart } from "../components/charts/RiskTrendChart";
import { ThreatDistributionChart } from "../components/charts/ThreatDistributionChart";
import { RiskBadge } from "../components/security/RiskBadge";

export function AnalyticsPage() {
  const state = useDashboardData("all");

  return (
    <TelemetryGate
      title="Analytics"
      description="Endpoint risk breakdowns and detector hit rates derived from persisted security events."
      {...state}
      onRefresh={state.refresh}
    >
      {(snapshot) => {
        if (snapshot.events.length === 0) {
          return (
            <Card title="Analytics" description="Derived from persisted security events">
              <EmptyState
                icon={BarChart3}
                title="No analytics available yet"
                description="Send requests through the API Console to populate real risk and detector telemetry."
              />
            </Card>
          );
        }

        const endpointMap = new Map<string, { path: string; count: number; blocked: number; riskSum: number }>();
        for (const event of snapshot.events) {
          const entry = endpointMap.get(event.endpoint) ?? {
            path: event.endpoint,
            count: 0,
            blocked: 0,
            riskSum: 0,
          };
          entry.count += 1;
          if (event.decision === "BLOCK") entry.blocked += 1;
          entry.riskSum += event.riskScore;
          endpointMap.set(event.endpoint, entry);
        }

        const endpoints = [...endpointMap.values()].sort((a, b) => b.count - a.count);

        return (
          <>
            <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
              <Card title="Risk Score Distribution" description="Persisted events by decision risk band (0–100)">
                <RiskDistributionChart data={snapshot.riskBuckets} />
              </Card>
              <Card title="Detector Distribution" description="Triggered signals across all 5 threat detectors">
                <ThreatDistributionChart data={snapshot.threats} />
              </Card>
            </div>

            <Card title="Risk Score Over Time" description="Average contextual risk score across timestamp buckets">
              <RiskTrendChart data={snapshot.risk} />
            </Card>

            <Card
              title="Per-Endpoint Breakdown"
              description={`Aggregated from latest ${formatNumber(snapshot.events.length)} persisted security events`}
              bodyClassName="p-0"
            >
              <div className="overflow-auto rounded-lg border border-border">
                <table className="w-full border-collapse text-sm">
                  <thead className="bg-surface-raised">
                    <tr>
                      {["Endpoint Path", "Evaluated Requests", "Blocked Requests", "Average Risk Score"].map((col) => (
                        <th
                          key={col}
                          scope="col"
                          className="whitespace-nowrap border-b border-border px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-text-muted"
                        >
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {endpoints.map((ep) => (
                      <tr
                        key={ep.path}
                        className="border-b border-border/60 transition-colors duration-150 last:border-b-0 hover:bg-surface-hover"
                      >
                        <td className="px-4 py-2.5 font-mono text-xs text-text-primary">{ep.path}</td>
                        <td className="px-4 py-2.5 font-mono text-xs text-text-secondary">
                          {formatNumber(ep.count)}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-text-secondary">
                          {formatNumber(ep.blocked)}
                        </td>
                        <td className="px-4 py-2.5">
                          <RiskBadge riskScore={ep.riskSum / ep.count} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </>
        );
      }}
    </TelemetryGate>
  );
}
