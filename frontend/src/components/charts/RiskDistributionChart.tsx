import type { RiskBucketStatistic } from "../../types/dashboard";
import { formatNumber, formatPercentage } from "../../lib/formatters";
import { DECISION_META } from "../security/securityMeta";
import { EmptyState } from "../common/EmptyState";

interface RiskDistributionChartProps {
  data: RiskBucketStatistic[];
}

export function RiskDistributionChart({ data }: RiskDistributionChartProps) {
  const total = data.reduce((sum, bucket) => sum + bucket.count, 0);
  if (total === 0) {
    return (
      <EmptyState
        title="No risk scores recorded"
        description="Risk score distribution across the five decision bands will appear here."
      />
    );
  }

  return (
    <div className="flex flex-col gap-3">
      {data.map((bucket) => {
        const meta = DECISION_META[bucket.decision];
        return (
          <div key={bucket.decision} className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: meta.chartColor }} />
                <span className="font-medium text-text-primary">{bucket.rangeLabel}</span>
                <span className="font-mono text-[11px] text-text-muted">{meta.label}</span>
              </div>
              <div className="flex items-center gap-2 font-mono text-xs">
                <span className="text-text-secondary">{formatNumber(bucket.count)}</span>
                <span className="w-12 text-right text-text-muted">{formatPercentage(bucket.percentage)}</span>
              </div>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-surface-raised">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${Math.max(bucket.count > 0 ? 2 : 0, bucket.percentage)}%`,
                  backgroundColor: meta.chartColor,
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
