import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Loader2, Send } from "lucide-react";
import { useAuth } from "../context/useAuth";
import { TopHeader } from "../components/layout/TopHeader";
import { Card } from "../components/common/Card";
import { MethodSelector } from "../components/api-console/MethodSelector";
import { UrlBar } from "../components/api-console/UrlBar";
import { KeyValueEditor } from "../components/api-console/KeyValueEditor";
import { RequestBodyEditor } from "../components/api-console/RequestBodyEditor";
import { ResponsePanel } from "../components/api-console/ResponsePanel";
import { SecurityResultPanel } from "../components/api-console/SecurityResultPanel";
import { RequestHistory } from "../components/api-console/RequestHistory";
import { QuickTests, type FrequencyBurstStatus } from "../components/api-console/QuickTests";
import { SecurityEventsPanel } from "../components/api-console/SecurityEventsPanel";
import {
  apiRequestService,
  forbiddenHeaderReason,
  inferSecurityResult,
  isForbiddenHeaderName,
  REQUIRED_PATH_PREFIX,
  securityEventService,
} from "../services/apiRequestService";
import type {
  ApiRequestConfig,
  ApiResponseResult,
  RequestHistoryEntry,
  SecurityEventRecord,
  SecurityInference,
} from "../types/apiConsole";

function defaultConfig(): ApiRequestConfig {
  return {
    method: "GET",
    path: "/api/users/1",
    queryParams: [],
    headers: [],
    body: "",
  };
}

/**
 * Matches FrequencyAbuseDetector.THRESHOLD (20 requests in a 60s fixed window).
 */
const FREQUENCY_ABUSE_BURST_TARGET = 20;

const INITIAL_FREQUENCY_STATUS: FrequencyBurstStatus = {
  running: false,
  sent: 0,
  target: FREQUENCY_ABUSE_BURST_TARGET,
  allowedCount: 0,
  blockedCount: 0,
  message: null,
};

/**
 * APIShield persists security events in the background after responding, so an event is usually
 * not readable the instant the response arrives.
 */
const EVENTS_REFRESH_DELAY_MS = 750;
const EVENTS_FOLLOWUP_DELAY_MS = 1800;

function validatePath(path: string): string | null {
  if (!path.trim().startsWith(REQUIRED_PATH_PREFIX)) {
    return `Path must start with ${REQUIRED_PATH_PREFIX} - that is the only route currently configured on the APIShield gateway.`;
  }
  return null;
}

interface SentRequestMarker {
  method: string;
  path: string;
  previousLatestId: string | null;
}

export function ApiConsolePage() {
  const { accessToken } = useAuth();
  const [config, setConfig] = useState<ApiRequestConfig>(defaultConfig());
  const [response, setResponse] = useState<ApiResponseResult | null>(null);
  const [securityInference, setSecurityInference] = useState<SecurityInference | null>(null);
  const [loading, setLoading] = useState(false);
  const [networkError, setNetworkError] = useState<string | null>(null);
  const [pathError, setPathError] = useState<string | null>(null);
  const [bodyError, setBodyError] = useState<string | null>(null);
  const [history, setHistory] = useState<RequestHistoryEntry[]>([]);
  const [eventsRefreshKey, setEventsRefreshKey] = useState(0);
  const [loadedEvents, setLoadedEvents] = useState<SecurityEventRecord[]>([]);
  const [unfilteredLatestEvents, setUnfilteredLatestEvents] = useState<SecurityEventRecord[]>([]);
  const [lastSent, setLastSent] = useState<SentRequestMarker | null>(null);
  const [focusDetector, setFocusDetector] = useState<string | null>(null);
  const [awaitingEvent, setAwaitingEvent] = useState(false);
  const [frequencyStatus, setFrequencyStatus] = useState<FrequencyBurstStatus>(INITIAL_FREQUENCY_STATUS);

  const isSendingRef = useRef(false);
  const eventsRefreshTimerRef = useRef<number | null>(null);
  const eventsFollowupTimerRef = useRef<number | null>(null);
  const lookupAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      if (eventsRefreshTimerRef.current !== null) window.clearTimeout(eventsRefreshTimerRef.current);
      if (eventsFollowupTimerRef.current !== null) window.clearTimeout(eventsFollowupTimerRef.current);
      lookupAbortRef.current?.abort();
    };
  }, []);

  const fetchLatestUnfiltered = useCallback(async () => {
    if (!accessToken) return;
    lookupAbortRef.current?.abort();
    const controller = new AbortController();
    lookupAbortRef.current = controller;
    try {
      const page = await securityEventService.list(
        { page: 0, size: 10, decision: null },
        accessToken,
        controller.signal,
      );
      setUnfilteredLatestEvents(page.content);
    } catch {
      // Ignore abort / lookup failures here; SecurityEventsPanel handles error presentation.
    }
  }, [accessToken]);

  function scheduleEventsRefresh() {
    if (eventsRefreshTimerRef.current !== null) window.clearTimeout(eventsRefreshTimerRef.current);
    if (eventsFollowupTimerRef.current !== null) window.clearTimeout(eventsFollowupTimerRef.current);

    setAwaitingEvent(Boolean(accessToken));
    eventsRefreshTimerRef.current = window.setTimeout(() => {
      eventsRefreshTimerRef.current = null;
      setEventsRefreshKey((key) => key + 1);
      void fetchLatestUnfiltered();
      setAwaitingEvent(false);
    }, EVENTS_REFRESH_DELAY_MS);

    eventsFollowupTimerRef.current = window.setTimeout(() => {
      eventsFollowupTimerRef.current = null;
      setEventsRefreshKey((key) => key + 1);
      void fetchLatestUnfiltered();
    }, EVENTS_FOLLOWUP_DELAY_MS);
  }

  const showBody = config.method === "POST" || config.method === "PUT";

  const addHistoryEntry = useCallback(
    (entry: Omit<RequestHistoryEntry, "id" | "timestamp">) => {
      setHistory((prev) => [{ id: crypto.randomUUID(), timestamp: new Date().toISOString(), ...entry }, ...prev]);
    },
    [],
  );

  const handleEventsLoaded = useCallback((events: SecurityEventRecord[]) => {
    setLoadedEvents(events);
  }, []);

  const candidateEvents = unfilteredLatestEvents.length > 0 ? unfilteredLatestEvents : loadedEvents;

  const matchedEvent = useMemo(() => {
    if (candidateEvents.length === 0) return null;

    if (focusDetector) {
      return (
        candidateEvents.find((event) =>
          event.threatSignals.some((signal) => signal.detector === focusDetector && signal.detected),
        ) ?? null
      );
    }

    if (!lastSent) return null;
    const cleanPath = lastSent.path.split("?")[0];
    for (const event of candidateEvents) {
      if (lastSent.previousLatestId && event.id === lastSent.previousLatestId) {
        break;
      }
      if (event.method === lastSent.method && event.path === cleanPath) {
        return event;
      }
    }
    return null;
  }, [candidateEvents, focusDetector, lastSent]);

  async function capturePreviousLatestId(): Promise<string | null> {
    if (unfilteredLatestEvents.length > 0) {
      return unfilteredLatestEvents[0].id;
    }
    if (!accessToken) return null;
    try {
      const page = await securityEventService.list({ page: 0, size: 1, decision: null }, accessToken);
      return page.content[0]?.id ?? null;
    } catch {
      return null;
    }
  }

  async function handleSend() {
    if (isSendingRef.current) return;

    const nextPathError = validatePath(config.path);
    setPathError(nextPathError);
    if (nextPathError) return;

    let nextBodyError: string | null = null;
    if (showBody && config.body.trim()) {
      try {
        JSON.parse(config.body);
      } catch (error) {
        nextBodyError = `Invalid JSON: ${error instanceof Error ? error.message : "could not parse body"}`;
      }
    }
    setBodyError(nextBodyError);
    if (nextBodyError) return;

    isSendingRef.current = true;
    setLoading(true);
    setNetworkError(null);
    setFocusDetector(null);
    const previousLatestId = await capturePreviousLatestId();
    setLastSent({ method: config.method, path: config.path, previousLatestId });

    try {
      const result = await apiRequestService.send(config, accessToken);
      const inference = inferSecurityResult(result);
      setResponse(result);
      setSecurityInference(inference);
      addHistoryEntry({
        method: config.method,
        path: config.path,
        status: result.status,
        securityInference: inference,
        durationMs: result.durationMs,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown network error";
      setResponse(null);
      setSecurityInference("UNKNOWN");
      setNetworkError(`Could not reach the APIShield gateway - is it running on port 8080? (${message})`);
      addHistoryEntry({
        method: config.method,
        path: config.path,
        status: null,
        securityInference: "UNKNOWN",
        durationMs: 0,
      });
    } finally {
      setLoading(false);
      isSendingRef.current = false;
      scheduleEventsRefresh();
    }
  }

  async function runFrequencyAbuseTest() {
    if (isSendingRef.current || !accessToken) return;

    const burstConfig = defaultConfig();
    setConfig(burstConfig);
    setPathError(null);
    setBodyError(null);
    setNetworkError(null);
    setFocusDetector(null);

    isSendingRef.current = true;
    setLoading(true);
    const previousLatestId = await capturePreviousLatestId();
    setLastSent({ method: burstConfig.method, path: burstConfig.path, previousLatestId });
    setFrequencyStatus({
      running: true,
      sent: 0,
      target: FREQUENCY_ABUSE_BURST_TARGET,
      allowedCount: 0,
      blockedCount: 0,
      message: null,
    });

    let sent = 0;
    let allowedCount = 0;
    let blockedCount = 0;
    let lastResult: ApiResponseResult | null = null;
    let lastInference: SecurityInference = "UNKNOWN";
    let message: string | null = null;

    try {
      for (let i = 1; i <= FREQUENCY_ABUSE_BURST_TARGET; i += 1) {
        const result = await apiRequestService.send(burstConfig, accessToken);
        const inference = inferSecurityResult(result);
        sent = i;
        lastResult = result;
        lastInference = inference;

        if (result.status === 401) {
          message = "Stopped at HTTP 401: APIShield rejected the Bearer JWT before reaching FrequencyAbuseDetector.";
          setFrequencyStatus({
            running: false,
            sent,
            target: FREQUENCY_ABUSE_BURST_TARGET,
            allowedCount,
            blockedCount,
            message,
          });
          break;
        }

        if (inference === "BLOCKED") {
          blockedCount += 1;
        } else {
          allowedCount += 1;
        }

        setFrequencyStatus({
          running: true,
          sent,
          target: FREQUENCY_ABUSE_BURST_TARGET,
          allowedCount,
          blockedCount,
          message: null,
        });

        if (inference === "BLOCKED") {
          setFocusDetector("frequency-abuse");
          message = `Threshold reached after ${sent} request(s) in this burst (${allowedCount} routed, ${blockedCount} blocked with HTTP 403).`;
          break;
        }
      }

      if (lastResult) {
        setResponse(lastResult);
        setSecurityInference(lastInference);
        addHistoryEntry({
          method: burstConfig.method,
          path: `${burstConfig.path} (burst ${sent}/${FREQUENCY_ABUSE_BURST_TARGET})`,
          status: lastResult.status,
          securityInference: lastInference,
          durationMs: lastResult.durationMs,
        });
      }

      if (!message) {
        message =
          blockedCount > 0
            ? `Completed ${sent} requests (${allowedCount} routed, ${blockedCount} blocked).`
            : `Sent ${sent} requests, but none returned HTTP 403. Ensure Redis is running and the 60s window counter reached 20.`;
      }

      setFrequencyStatus({
        running: false,
        sent,
        target: FREQUENCY_ABUSE_BURST_TARGET,
        allowedCount,
        blockedCount,
        message,
      });
    } catch (error) {
      const errMessage = error instanceof Error ? error.message : "Unknown network error";
      setResponse(null);
      setSecurityInference("UNKNOWN");
      setNetworkError(`Could not reach the APIShield gateway - is it running on port 8080? (${errMessage})`);
      setFrequencyStatus({
        running: false,
        sent,
        target: FREQUENCY_ABUSE_BURST_TARGET,
        allowedCount,
        blockedCount,
        message: `Burst aborted after ${sent} request(s): ${errMessage}`,
      });
    } finally {
      setLoading(false);
      isSendingRef.current = false;
      scheduleEventsRefresh();
    }
  }

  function handleCheckBotEvent() {
    if (!accessToken) return;
    setLastSent(null);
    setResponse(null);
    setSecurityInference(null);
    setNetworkError(null);
    setFocusDetector("bot-automation");
    setEventsRefreshKey((key) => key + 1);
    void fetchLatestUnfiltered();
  }

  return (
    <div className="flex flex-1 flex-col">
      <TopHeader
        title="API Console"
        description="Send real requests through the APIShield gateway and inspect both the HTTP response and persisted security event."
      />

      <main className="flex flex-1 flex-col gap-5 px-8 py-6">
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card title="Request Builder" description="Requests are sent through the local APIShield gateway only" className="xl:col-span-2">
            <div className="flex flex-col gap-5">
              <div className="flex flex-col gap-3 sm:flex-row">
                <MethodSelector value={config.method} onChange={(method) => setConfig((c) => ({ ...c, method }))} />
                <div className="flex-1">
                  <UrlBar
                    path={config.path}
                    onChange={(path) => setConfig((c) => ({ ...c, path }))}
                    error={pathError}
                  />
                </div>
              </div>

              <div>
                <p className="mb-2 text-xs font-medium text-text-secondary">Query Parameters</p>
                <KeyValueEditor
                  rows={config.queryParams}
                  onChange={(queryParams) => setConfig((c) => ({ ...c, queryParams }))}
                  keyPlaceholder="key"
                  valuePlaceholder="value"
                  addLabel="Add parameter"
                />
              </div>

              <div>
                <p className="mb-2 text-xs font-medium text-text-secondary">Headers</p>
                <KeyValueEditor
                  rows={config.headers}
                  onChange={(headers) => setConfig((c) => ({ ...c, headers }))}
                  keyPlaceholder="Header"
                  valuePlaceholder="Value"
                  addLabel="Add header"
                  validateKey={(key) => (isForbiddenHeaderName(key) ? forbiddenHeaderReason(key) : null)}
                />
              </div>

              {showBody && (
                <div>
                  <p className="mb-2 text-xs font-medium text-text-secondary">Request Body (JSON)</p>
                  <RequestBodyEditor
                    value={config.body}
                    onChange={(body) => setConfig((c) => ({ ...c, body }))}
                    error={bodyError}
                  />
                </div>
              )}

              <button
                type="button"
                onClick={handleSend}
                disabled={loading}
                className="flex items-center justify-center gap-2 self-start rounded-lg bg-primary px-5 py-2.5 text-sm font-semibold text-white transition-colors duration-150 hover:bg-primary-muted disabled:cursor-not-allowed disabled:opacity-60"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {frequencyStatus.running
                      ? `Running Frequency Burst (${frequencyStatus.sent}/${frequencyStatus.target})…`
                      : "APIShield is analyzing the request…"}
                  </>
                ) : (
                  <>
                    <Send className="h-4 w-4" />
                    Send Request
                  </>
                )}
              </button>
            </div>
          </Card>

          <Card title="Quick Security Tests" description="All 5 backend detectors plus normal & multi-signal tests">
            <QuickTests
              onSelect={(nextConfig) => {
                setConfig(nextConfig);
                setPathError(null);
                setBodyError(null);
              }}
              hasAccessToken={Boolean(accessToken)}
              isBusy={loading}
              frequencyStatus={frequencyStatus}
              onRunFrequencyTest={runFrequencyAbuseTest}
              onCheckBotEvent={handleCheckBotEvent}
            />
          </Card>
        </div>

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
          <Card title="Response" description="The real HTTP response from APIShield" className="xl:col-span-2">
            <ResponsePanel result={response} loading={loading} networkError={networkError} />
          </Card>

          <Card
            title="Security Evaluation"
            description="HTTP enforcement separated from the persisted decision & risk score"
          >
            <SecurityResultPanel
              inference={securityInference}
              response={response}
              matchedEvent={matchedEvent}
              hasAccessToken={Boolean(accessToken)}
              awaitingEvent={awaitingEvent}
            />
          </Card>
        </div>

        <Card title="Request History" description="Requests sent during this browser session">
          <RequestHistory entries={history} />
        </Card>

        <SecurityEventsPanel refreshKey={eventsRefreshKey} onEventsLoaded={handleEventsLoaded} />
      </main>
    </div>
  );
}
