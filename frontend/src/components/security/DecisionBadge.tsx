import { CheckCircle2, Eye, Gauge, ShieldAlert, XCircle } from "lucide-react";
import type { DecisionOutcome } from "../../types/dashboard";
import { Badge } from "../common/Badge";
import { DECISION_META } from "./securityMeta";

const DECISION_ICON: Record<DecisionOutcome, typeof CheckCircle2> = {
  ALLOW: CheckCircle2,
  MONITOR: Eye,
  CHALLENGE: ShieldAlert,
  THROTTLE: Gauge,
  BLOCK: XCircle,
};

interface DecisionBadgeProps {
  decision: DecisionOutcome;
}

export function DecisionBadge({ decision }: DecisionBadgeProps) {
  const meta = DECISION_META[decision];
  const Icon = DECISION_ICON[decision];

  return (
    <Badge color={meta.color} icon={<Icon className="h-3 w-3" strokeWidth={2} />} title={meta.enforcementNote}>
      {meta.label}
    </Badge>
  );
}
