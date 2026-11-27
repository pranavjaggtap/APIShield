import { Network } from "lucide-react";
import { useDashboardData } from "../hooks/useDashboardData";
import { formatDateTime, formatNumber } from "../lib/formatters";
import { TelemetryGate } from "../components/common/TelemetryGate";
import { Card } from "../components/common/Card";
import { EmptyState } from "../components/common/EmptyState";
import { DecisionBadge } from "../components/security/DecisionBadge";
import { RiskBadge } from "../components/security/RiskBadge";

export function RequestsPage() {
  const state = useDashboardData("all");

  return (
    <TelemetryGate
      title="Requests"
      description="Security-evaluated gateway requests persisted by APIShield."
      {...state}
      onRefresh={state.refresh}
    >
      {(snapshot) => (
        <Card
          title="Evaluated Gateway Requests"
          description={`Showing latest ${formatNumber(snapshot.events.length)} of ${formatNumber(snapshot.summary.totalEvents)} recorded requests. Note: SecurityEventResponse does not include HTTP status codes or evaluation latency.`}
          bodyClassName={snapshot.events.length > 0 ? "p-0" : undefined}
        >
          {snapshot.events.length === 0 ? (
            <EmptyState
              icon={Network}
              title="No requests recorded yet"
              description="Send an authenticated request through the API Console to see evaluated gateway requests here."
            />
          ) : (
            <div className="max-h-[600px] overflow-auto rounded-lg border border-border">
              <table className="w-full border-collapse text-sm">
                <thead className="sticky top-0 z-10 bg-surface-raised">
                  <tr>
                    {["Time", "Request ID", "Method", "Path", "Client IP", "User ID", "Route", "Risk Score", "Decision"].map(
                      (col) => (
                        <th
                          key={col}
                          scope="col"
                          className="whitespace-nowrap border-b border-border px-3 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-text-muted"
                        >
                          {col}
                        </th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {snapshot.events.map((event) => (
                    <tr
                      key={event.id}
                      className="border-b border-border/60 transition-colors duration-150 last:border-b-0 hover:bg-surface-hover"
                    >
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-secondary">
                        {formatDateTime(event.timestamp)}
                      </td>
                      <td className="max-w-[120px] truncate whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-muted" title={event.requestId}>
                        {event.requestId}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-primary">
                        {event.method}
                      </td>
                      <td className="max-w-[200px] truncate whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-primary" title={event.endpoint}>
                        {event.endpoint}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-secondary">
                        {event.clientIp}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-secondary">
                        {event.userId ?? <span className="text-text-muted">—</span>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-text-secondary">
                        {event.routeId ?? <span className="text-text-muted">—</span>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <RiskBadge riskScore={event.riskScore} />
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5">
                        <DecisionBadge decision={event.decision} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </TelemetryGate>
  );
}
