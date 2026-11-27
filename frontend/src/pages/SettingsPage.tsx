import { useAuth } from "../context/useAuth";
import { TopHeader } from "../components/layout/TopHeader";
import { Card } from "../components/common/Card";
import { DecisionBadge } from "../components/security/DecisionBadge";
import { DECISION_META, DECISION_ORDER } from "../components/security/securityMeta";
import { AccessTokenInput } from "../components/api-console/AccessTokenInput";

const DETECTORS = [
  { name: "SqlInjectionDetector", id: "sql-injection", details: "Heuristic rules over path, query params, X-Forwarded-For, Referer (0.90–1.00)" },
  { name: "XssDetector", id: "xss", details: "Heuristic XSS rules with URL & HTML-entity decoding (0.90–1.00)" },
  { name: "BotAutomationDetector", id: "bot-automation", details: "User-Agent & missing browser Accept* header weights (0.20–0.50)" },
  { name: "FrequencyAbuseDetector", id: "frequency-abuse", details: "Redis fixed-window counter: >= 20 req / 60s per client IP (0.90)" },
  { name: "ReplayAttackDetector", id: "replay-attack", details: "Redis single-use X-APIShield-Nonce with 5m TTL (0.90 on reuse)" },
];

export function SettingsPage() {
  const { accessToken, tokenRejected, setAccessToken, clearAccessToken } = useAuth();

  return (
    <div className="flex flex-1 flex-col">
      <TopHeader
        title="Settings & Policy"
        description="Read-only reference of APIShield's active backend configuration and session JWT."
      />
      <main className="flex flex-1 flex-col gap-5 px-8 py-6">
        <Card
          title="Session Bearer JWT (In Memory)"
          description="Shared across Dashboard, API Console, Security Events, Threats, Requests, and Analytics."
        >
          <AccessTokenInput
            activeToken={accessToken}
            tokenRejected={tokenRejected}
            onApply={setAccessToken}
            onClear={clearAccessToken}
          />
        </Card>

        <Card
          title="Decision Engine Policy (Read-Only)"
          description="Defined in com.apishield.decision.DefaultDecisionEngine and enforced by SecurityGatewayFilter."
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
            {DECISION_ORDER.map((outcome) => {
              const meta = DECISION_META[outcome];
              return (
                <div key={outcome} className="flex flex-col gap-2 rounded-lg border border-border bg-surface-raised p-3">
                  <DecisionBadge decision={outcome} />
                  <p className="font-mono text-xs font-semibold text-text-primary">{meta.thresholdLabel}</p>
                  <p className="text-[11px] leading-snug text-text-muted">{meta.enforcementNote}</p>
                </div>
              );
            })}
          </div>
        </Card>

        <Card
          title="Active Threat Detectors (Read-Only)"
          description="Configured as Spring ThreatDetector beans; no runtime configuration mutation API exists."
        >
          <div className="divide-y divide-border/60">
            {DETECTORS.map((detector) => (
              <div key={detector.id} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <p className="text-xs font-semibold text-text-primary">{detector.name}</p>
                  <p className="text-xs text-text-secondary">{detector.details}</p>
                </div>
                <span className="shrink-0 font-mono text-[11px] text-text-muted">{detector.id}</span>
              </div>
            ))}
          </div>
        </Card>
      </main>
    </div>
  );
}
