import type { TimeRangeOption } from "../types/dashboard";
import { fetchDashboardSnapshot, type DashboardSnapshot } from "./apiDashboardService";

export interface DashboardService {
  /** Loads live dashboard telemetry from GET /api/security/events and /actuator/health. */
  getSnapshot(accessToken: string, timeRange: TimeRangeOption, signal?: AbortSignal): Promise<DashboardSnapshot>;
}

export const apiDashboardService: DashboardService = {
  getSnapshot(accessToken, timeRange, signal) {
    return fetchDashboardSnapshot(accessToken, timeRange, signal);
  },
};

export function getDashboardService(): DashboardService {
  return apiDashboardService;
}
