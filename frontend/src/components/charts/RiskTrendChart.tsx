import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { RiskPoint } from "../../types/dashboard";
import { formatDateTime, formatNumber, formatRiskScore, formatRiskScoreDecimal, toRiskScore100 } from "../../lib/formatters";
import { DECISION_THRESHOLDS } from "../security/securityMeta";
import { EmptyState } from "../common/EmptyState";
import { ChartTooltip } from "./ChartTooltip";

interface RiskTrendChartProps {
  data: RiskPoint[];
}

const timeTickFormatter = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

function RiskTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: { value: number; payload: RiskPoint }[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0 || !label) return null;
  const point = payload[0].payload;

  return (
    <ChartTooltip
      title={formatDateTime(label)}
      rows={[
        {
          label: "Avg risk score",
          value: `${formatRiskScore(point.averageRiskScore)} (${formatRiskScoreDecimal(point.averageRiskScore)})`,
          color: "#3b82f6",
        },
        {
          label: "Events in bucket",
          value: formatNumber(point.eventCount),
          color: "#9aa5b8",
        },
      ]}
    />
  );
}

export function RiskTrendChart({ data }: RiskTrendChartProps) {
  if (data.length === 0) {
    return (
      <EmptyState
        title="No risk trend data"
        description="Average risk score over time appears here once security events are recorded."
      />
    );
  }

  return (
    <ResponsiveContainer width="100%" height={240}>
      <LineChart data={data} margin={{ top: 12, right: 12, left: -8, bottom: 0 }}>
        <CartesianGrid stroke="#1e2531" strokeDasharray="3 3" vertical={false} />
        <XAxis
          dataKey="timestamp"
          tickFormatter={(value: string) => timeTickFormatter.format(new Date(value))}
          stroke="#667187"
          tick={{ fill: "#9aa5b8", fontSize: 11 }}
          tickLine={false}
          axisLine={{ stroke: "#1e2531" }}
          minTickGap={24}
        />
        <YAxis
          domain={[0, 1]}
          ticks={[0, 0.25, 0.5, 0.65, 0.8, 1]}
          tickFormatter={(value: number) => `${toRiskScore100(value)}`}
          stroke="#667187"
          tick={{ fill: "#9aa5b8", fontSize: 11 }}
          tickLine={false}
          axisLine={false}
          width={36}
        />
        <Tooltip content={<RiskTooltip />} cursor={{ stroke: "#2a3242", strokeWidth: 1 }} />
        <ReferenceLine
          y={DECISION_THRESHOLDS.BLOCK}
          stroke="#ef4444"
          strokeDasharray="4 4"
          strokeOpacity={0.7}
          label={{
            value: "Block threshold (80/100)",
            position: "insideTopRight",
            fill: "#ef4444",
            fontSize: 11,
          }}
        />
        <Line
          type="monotone"
          dataKey="averageRiskScore"
          stroke="#3b82f6"
          strokeWidth={2}
          dot={{ r: 3, fill: "#3b82f6", strokeWidth: 0 }}
          activeDot={{ r: 5, fill: "#3b82f6", stroke: "#090c12", strokeWidth: 2 }}
        />
      </LineChart>
    </ResponsiveContainer>
  );
}
