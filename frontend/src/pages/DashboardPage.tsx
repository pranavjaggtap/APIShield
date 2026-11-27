import { useState } from "react";
import { KeyRound } from "lucide-react";
import { useAuth } from "../context/useAuth";
import { useDashboardData } from "../hooks/useDashboardData";
import type { TimeRangeOption } from "../types/dashboard";
import { TopHeader } from "../components/layout/TopHeader";
import { DashboardHeaderControls } from "../components/dashboard/DashboardHeaderControls";
import { SecurityPostureCard } from "../components/dashboard/SecurityPostureCard";
import { KpiGrid } from "../components/dashboard/KpiGrid";
import { TrafficChart } from "../components/charts/TrafficChart";
import { ThreatDistributionChart } from "../components/charts/ThreatDistributionChart";
import { RiskTrendChart } from "../components/charts/RiskTrendChart";
import { RiskDistributionChart } from "../components/charts/RiskDistributionChart";
import { DecisionDistribution } from "../components/dashboard/DecisionDistribution";
import { RecentEventsTable } from "../components/dashboard/RecentEventsTable";
import { LiveActivityFeed } from "../components/dashboard/LiveActivityFeed";
import { SystemHealthPanel } from "../components/dashboard/SystemHealthPanel";
import { AccessTokenInput } from "../components/api-console/AccessTokenInput";
import { Card } from "../components/common/Card";
import { EmptyState } from "../components/common/EmptyState";
import { LoadingPanel } from "../components/common/LoadingState";
import { ErrorState } from "../components/common/ErrorState";

export function DashboardPage() {
  const { accessToken, tokenRejected, setAccessToken, clearAccessToken } = useAuth();
  const [timeRange, setTimeRange] = useState<TimeRangeOption>("all");
  const { data, loading, error, unauthorized, requiresAuth, refresh } = useDashboardData(timeRange);

  if (requiresAuth) {
    return (
      <div className="flex flex-1 flex-col">
        <TopHeader
          title="Security Overview"
          description="Live telemetry from persisted APIShield security events and gateway health."
        />
        <main className="flex flex-1 flex-col justify-center px-8 py-6">
          <div className="mx-auto w-full max-w-2xl">
            <Card
              title="Authentication Required"
              description="Enter a valid Bearer JWT once to load live dashboard telemetry across all pages."
            >
              <div className="flex flex-col gap-5">
                <AccessTokenInput
                  activeToken={accessToken}
                  tokenRejected={tokenRejected}
                  onApply={setAccessToken}
                  onClear={clearAccessToken}
                />
                <EmptyState
                  icon={KeyRound}
                  title="Waiting for Bearer JWT"
                  description="APIShield's /api/security/events endpoint requires JWT authentication. No mock or fabricated statistics are shown."
                  className="py-6"
                />
              </div>
            </Card>
          </div>
        </main>
      </div>
    );
  }

  if (!data && loading) {
    return (
      <div className="flex flex-1 flex-col">
        <TopHeader
          title="Security Overview"
          description="Live telemetry from persisted APIShield security events and gateway health."
        />
        <div className="flex flex-1 items-center justify-center">
          <LoadingPanel />
        </div>
      </div>
    );
  }

  if (!data && error) {
    return (
      <div className="flex flex-1 flex-col">
        <TopHeader
          title="Security Overview"
          description="Live telemetry from persisted APIShield security events and gateway health."
        />
        <main className="flex flex-1 flex-col items-center justify-center gap-6 px-8 py-6">
          {unauthorized && (
            <div className="w-full max-w-xl">
              <Card title="Replace Rejected Token" description="The current JWT was rejected by APIShield (HTTP 401).">
                <AccessTokenInput
                  activeToken={accessToken}
                  tokenRejected={tokenRejected}
                  onApply={setAccessToken}
                  onClear={clearAccessToken}
                />
              </Card>
            </div>
          )}
          <ErrorState message={error} onRetry={refresh} />
        </main>
      </div>
    );
  }

  if (!data) {
    return null;
  }

  return (
    <div className="flex flex-1 flex-col">
      <TopHeader
        title="Security Overview"
        description="Live telemetry from persisted APIShield security events and gateway health."
      >
        <DashboardHeaderControls
          health={data.health}
          timeRange={timeRange}
          onTimeRangeChange={setTimeRange}
          loading={loading}
          onRefresh={refresh}
        />
      </TopHeader>

      <main className="flex flex-1 flex-col gap-5 px-8 py-6">
        {data.isPartialSample && (
          <div className="rounded-lg border border-border bg-surface px-4 py-2.5 text-xs text-text-secondary">
            Showing detailed analytics from the latest 100 of {data.summary.totalEvents} recorded security events
            (total event and decision counts reflect the full database when set to All fetched).
          </div>
        )}

        <SecurityPostureCard summary={data.summary} />

        <KpiGrid summary={data.summary} />

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card
            title="Request Traffic by Decision"
            description="Persisted gateway evaluations grouped by event timestamp"
            className="xl:col-span-2"
          >
            <TrafficChart data={data.traffic} />
          </Card>
          <Card title="Threat Distribution" description="Individual detector signals triggered">
            <ThreatDistributionChart data={data.threats} />
          </Card>
        </div>

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card
            title="Risk Score Trend"
            description="Average contextual risk score (0–100) over event timestamps"
            className="xl:col-span-2"
          >
            <RiskTrendChart data={data.risk} />
          </Card>
          <Card title="Risk Score Distribution" description="Events grouped by decision risk bands (0–100)">
            <RiskDistributionChart data={data.riskBuckets} />
          </Card>
        </div>

        <Card title="Decision Distribution" description="Five-tier gateway decisions recorded on persisted events">
          <DecisionDistribution data={data.decisions} />
        </Card>

        <Card
          title="Recent Security Events"
          description="Most recent requests persisted by AsyncSecurityEventRecorder"
          bodyClassName="p-0"
        >
          <RecentEventsTable events={data.events.slice(0, 20)} />
        </Card>

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card title="Recent Activity Feed" description="Latest evaluated security decisions" className="xl:col-span-2">
            <LiveActivityFeed events={data.events.slice(0, 6)} />
          </Card>
          <Card title="System Health" description="Live gateway and Security Events API checks">
            <SystemHealthPanel health={data.health} />
          </Card>
        </div>
      </main>
    </div>
  );
}
