import { KeyRound, RotateCw } from "lucide-react";
import type { ReactNode } from "react";
import { useAuth } from "../../context/useAuth";
import type { DashboardSnapshot } from "../../services/apiDashboardService";
import { AccessTokenInput } from "../api-console/AccessTokenInput";
import { Card } from "./Card";
import { EmptyState } from "./EmptyState";
import { ErrorState } from "./ErrorState";
import { LoadingPanel } from "./LoadingState";
import { TopHeader } from "../layout/TopHeader";

interface TelemetryGateProps {
  title: string;
  description: string;
  data: DashboardSnapshot | null;
  loading: boolean;
  error: string | null;
  unauthorized: boolean;
  requiresAuth: boolean;
  onRefresh: () => void;
  children: (snapshot: DashboardSnapshot) => ReactNode;
}

/**
 * Shared auth/loading/error wrapper for pages backed by GET /api/security/events.
 * Never renders fabricated statistics when unauthenticated or when the API fails.
 */
export function TelemetryGate({
  title,
  description,
  data,
  loading,
  error,
  unauthorized,
  requiresAuth,
  onRefresh,
  children,
}: TelemetryGateProps) {
  const { accessToken, tokenRejected, setAccessToken, clearAccessToken } = useAuth();

  if (requiresAuth) {
    return (
      <div className="flex flex-1 flex-col">
        <TopHeader title={title} description={description} />
        <main className="flex flex-1 flex-col justify-center px-8 py-6">
          <div className="mx-auto w-full max-w-2xl">
            <Card title="Authentication Required" description="Provide a Bearer JWT to load persisted security events.">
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
                  description="APIShield's /api/security/events endpoint requires JWT authentication. No mock data is displayed."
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
        <TopHeader title={title} description={description} />
        <div className="flex flex-1 items-center justify-center">
          <LoadingPanel />
        </div>
      </div>
    );
  }

  if (!data && error) {
    return (
      <div className="flex flex-1 flex-col">
        <TopHeader title={title} description={description} />
        <main className="flex flex-1 flex-col items-center justify-center gap-6 px-8 py-6">
          {unauthorized && (
            <div className="w-full max-w-xl">
              <Card title="Replace Rejected Token" description="APIShield rejected the current Bearer JWT (HTTP 401).">
                <AccessTokenInput
                  activeToken={accessToken}
                  tokenRejected={tokenRejected}
                  onApply={setAccessToken}
                  onClear={clearAccessToken}
                />
              </Card>
            </div>
          )}
          <ErrorState message={error} onRetry={onRefresh} />
        </main>
      </div>
    );
  }

  if (!data) {
    return null;
  }

  return (
    <div className="flex flex-1 flex-col">
      <TopHeader title={title} description={description}>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-medium text-text-secondary transition-colors hover:border-border-strong hover:text-text-primary disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RotateCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </TopHeader>
      <main className="flex flex-1 flex-col gap-5 px-8 py-6">{children(data)}</main>
    </div>
  );
}
