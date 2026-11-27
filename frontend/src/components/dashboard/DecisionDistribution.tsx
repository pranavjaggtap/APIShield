import type { DecisionStatistic } from "../../types/dashboard";
import { formatNumber, formatPercentage } from "../../lib/formatters";
import { EmptyState } from "../common/EmptyState";
import { DecisionDonutChart } from "../charts/DecisionDonutChart";
import { DECISION_META } from "../security/securityMeta";

interface DecisionDistributionProps {
  data: DecisionStatistic[];
}

export function DecisionDistribution({ data }: DecisionDistributionProps) {
  if (data.length === 0) {
    return <EmptyState title="No decisions recorded" description="Decision outcomes will appear here." />;
  }

  const nonZeroData = data.filter((stat) => stat.count > 0);

  return (
    <div className="flex flex-col items-center gap-4">
      {nonZeroData.length > 0 && <DecisionDonutChart data={nonZeroData} />}
      <div className="grid w-full grid-cols-2 gap-2 sm:grid-cols-5 xl:grid-cols-2 2xl:grid-cols-5">
        {data.map((stat) => {
          const meta = DECISION_META[stat.decision];
          return (
            <div
              key={stat.decision}
              title={`${meta.label} (${meta.thresholdLabel}): ${meta.enforcementNote}`}
              className="flex flex-col items-center gap-1 rounded-lg border border-border bg-surface-raised px-2 py-2.5 text-center"
            >
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: meta.chartColor }} />
              <span className="text-sm font-semibold text-text-primary">{formatNumber(stat.count)}</span>
              <span className="text-[11px] font-medium text-text-secondary">{meta.label}</span>
              <span className="text-[11px] text-text-muted">{formatPercentage(stat.percentage)}</span>
            </div>
          );
        })}
      </div>
      <p className="text-center text-[11px] leading-relaxed text-text-muted">
        All five tiers are evaluated and persisted by DefaultDecisionEngine. Only BLOCK stops requests at the
        gateway (HTTP 403); CHALLENGE and THROTTLE are recorded without gateway enforcement yet.
      </p>
    </div>
  );
}
