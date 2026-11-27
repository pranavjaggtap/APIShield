import { RotateCw } from "lucide-react";
import type { ComponentStatus, SystemHealth, TimeRangeOption } from "../../types/dashboard";
import { StatusDot, type StatusTone } from "../common/StatusDot";
import { cn } from "../../lib/cn";

interface DashboardHeaderControlsProps {
  health: SystemHealth;
  timeRange: TimeRangeOption;
  onTimeRangeChange: (value: TimeRangeOption) => void;
  loading: boolean;
  onRefresh: () => void;
}

const STATUS_TONE: Record<ComponentStatus, StatusTone> = {
  OPERATIONAL: "operational",
  DEGRADED: "degraded",
  DOWN: "down",
  UNKNOWN: "degraded",
};

const TIME_RANGES: { value: TimeRangeOption; label: string }[] = [
  { value: "1h", label: "Last hour" },
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "all", label: "All fetched" },
];

export function DashboardHeaderControls({
  health,
  timeRange,
  onTimeRangeChange,
  loading,
  onRefresh,
}: DashboardHeaderControlsProps) {
  return (
    <>
      <div className="flex items-center gap-4 rounded-lg border border-border bg-surface px-3 py-2">
        <StatusDot
          tone={STATUS_TONE[health.gateway]}
          label={`Gateway (${health.actuatorStatus ?? health.gateway})`}
          pulse={health.gateway === "OPERATIONAL"}
        />
        <span className="h-3 w-px bg-border" aria-hidden="true" />
        <StatusDot
          tone={STATUS_TONE[health.securityEventsApi]}
          label="Events API"
          pulse={health.securityEventsApi === "OPERATIONAL"}
        />
      </div>

      <label className="sr-only" htmlFor="dashboard-time-range">
        Time range
      </label>
      <select
        id="dashboard-time-range"
        value={timeRange}
        onChange={(event) => onTimeRangeChange(event.target.value as TimeRangeOption)}
        className="rounded-lg border border-border bg-surface px-3 py-2 text-xs font-medium text-text-secondary outline-none transition-colors hover:border-border-strong focus:border-primary/50"
      >
        {TIME_RANGES.map((range) => (
          <option key={range.value} value={range.value}>
            {range.label}
          </option>
        ))}
      </select>

      <button
        type="button"
        onClick={onRefresh}
        disabled={loading}
        aria-label="Refresh dashboard data"
        className="flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-medium text-text-secondary transition-colors hover:border-border-strong hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-60"
      >
        <RotateCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
        Refresh
      </button>
    </>
  );
}
