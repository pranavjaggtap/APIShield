import { Database, Layers, Server, ShieldCheck } from "lucide-react";
import type { ComponentStatus, SystemHealth } from "../../types/dashboard";
import { StatusDot, type StatusTone } from "../common/StatusDot";

interface SystemHealthPanelProps {
  health: SystemHealth;
}

const STATUS_TONE: Record<ComponentStatus, StatusTone> = {
  OPERATIONAL: "operational",
  DEGRADED: "degraded",
  DOWN: "down",
  UNKNOWN: "degraded",
};

const STATUS_LABEL: Record<ComponentStatus, string> = {
  OPERATIONAL: "Operational",
  DEGRADED: "Degraded",
  DOWN: "Down",
  UNKNOWN: "Not exposed",
};

export function SystemHealthPanel({ health }: SystemHealthPanelProps) {
  const rows = [
    {
      key: "gateway",
      label: "APIShield Gateway (/actuator/health)",
      icon: Server,
      status: health.gateway,
      detail: health.actuatorStatus ? `Status: ${health.actuatorStatus}` : undefined,
    },
    {
      key: "eventsApi",
      label: "Security Events API & PostgreSQL",
      icon: Database,
      status: health.securityEventsApi,
      detail: health.securityEventsApi === "OPERATIONAL" ? "Events query succeeded" : "Query unavailable",
    },
    {
      key: "redis",
      label: "Redis (Frequency & Replay state)",
      icon: Layers,
      status: "UNKNOWN" as ComponentStatus,
      detail: "Component details not exposed by /actuator/health",
    },
    {
      key: "pipeline",
      label: "Security Pipeline",
      icon: ShieldCheck,
      status: health.gateway,
      detail: "5 detectors active on gateway routes",
    },
  ];

  return (
    <div className="flex flex-col divide-y divide-border/60">
      {rows.map(({ key, label, icon: Icon, status, detail }) => (
        <div key={key} className="flex items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <Icon className="h-4 w-4 shrink-0 text-text-muted" strokeWidth={1.75} />
              <span className="truncate text-sm text-text-secondary">{label}</span>
            </div>
            {detail && <p className="mt-0.5 pl-6.5 text-[11px] text-text-muted">{detail}</p>}
          </div>
          <StatusDot tone={STATUS_TONE[status]} label={STATUS_LABEL[status]} pulse={status === "OPERATIONAL"} />
        </div>
      ))}
    </div>
  );
}
