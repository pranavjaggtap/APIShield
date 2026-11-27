import { Activity, Eye, Gauge, ShieldAlert, ShieldBan } from "lucide-react";
import type { DashboardSummary } from "../../types/dashboard";
import { formatNumber, formatRiskScore } from "../../lib/formatters";
import { KpiCard } from "./KpiCard";

interface KpiGridProps {
  summary: DashboardSummary;
}

export function KpiGrid({ summary }: KpiGridProps) {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
      <KpiCard
        icon={Activity}
        label="Total Recorded Events"
        value={formatNumber(summary.totalEvents)}
        supportingText="Persisted events in security_events"
      />
      <KpiCard
        icon={ShieldAlert}
        label="Threat Events"
        value={formatNumber(summary.threatsDetected)}
        supportingText={`Events with >= 1 detected signal (in ${formatNumber(summary.sampledEvents)} shown)`}
      />
      <KpiCard
        icon={ShieldBan}
        label="Blocked Requests"
        value={formatNumber(summary.requestsBlocked)}
        supportingText="Risk >= 80/100; stopped with HTTP 403"
      />
      <KpiCard
        icon={Eye}
        label="Monitored Requests"
        value={formatNumber(summary.requestsMonitored)}
        supportingText="Risk 25–49/100; routed and logged"
      />
      <KpiCard
        icon={Gauge}
        label="Average Risk Score"
        value={formatRiskScore(summary.averageRiskScore)}
        supportingText={`Mean across ${formatNumber(summary.sampledEvents)} evaluated events`}
      />
    </div>
  );
}
