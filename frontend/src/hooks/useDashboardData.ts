import { useCallback, useEffect, useState } from "react";
import { useAuth } from "../context/useAuth";
import { isUnauthorizedDashboardError, type DashboardSnapshot } from "../services/apiDashboardService";
import { getDashboardService } from "../services/dashboardService";
import type { TimeRangeOption } from "../types/dashboard";

interface UseDashboardDataResult {
  data: DashboardSnapshot | null;
  loading: boolean;
  error: string | null;
  unauthorized: boolean;
  requiresAuth: boolean;
  refresh: () => void;
}

/**
 * Loads real security telemetry from APIShield's /api/security/events and /actuator/health
 * using the shared in-memory JWT from AuthContext. Never fabricates data when unauthenticated.
 */
export function useDashboardData(timeRange: TimeRangeOption): UseDashboardDataResult {
  const { accessToken, markTokenRejected } = useAuth();
  const [state, setState] = useState<{
    key: string;
    data: DashboardSnapshot | null;
    error: string | null;
    unauthorized: boolean;
  } | null>(null);
  const [refreshToken, setRefreshToken] = useState(0);

  const refresh = useCallback(() => {
    setRefreshToken((token) => token + 1);
  }, []);

  const requestKey = accessToken ? `${accessToken}:${timeRange}:${refreshToken}` : null;

  useEffect(() => {
    if (!accessToken || !requestKey) return;

    const controller = new AbortController();
    const service = getDashboardService();

    service
      .getSnapshot(accessToken, timeRange, controller.signal)
      .then((snapshot) => {
        setState({ key: requestKey, data: snapshot, error: null, unauthorized: false });
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        const unauthorized = isUnauthorizedDashboardError(err);
        if (unauthorized) {
          markTokenRejected();
        }
        setState({
          key: requestKey,
          data: null,
          error: err instanceof Error ? err.message : "Failed to load dashboard telemetry",
          unauthorized,
        });
      });

    return () => controller.abort();
  }, [accessToken, timeRange, requestKey, markTokenRejected]);

  if (!accessToken) {
    return {
      data: null,
      loading: false,
      error: null,
      unauthorized: false,
      requiresAuth: true,
      refresh,
    };
  }

  const isCurrent = state?.key === requestKey;
  return {
    data: isCurrent ? state.data : null,
    loading: !isCurrent,
    error: isCurrent ? state.error : null,
    unauthorized: isCurrent ? state.unauthorized : false,
    requiresAuth: false,
    refresh,
  };
}
