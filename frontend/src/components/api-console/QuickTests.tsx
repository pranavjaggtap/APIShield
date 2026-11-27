import { useState } from "react";
import { Bot, Bug, Check, Copy, Gauge, Layers, Loader2, RefreshCw, Repeat, ShieldQuestion, SquareCode } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import type { ApiRequestConfig } from "../../types/apiConsole";
import { cn } from "../../lib/cn";

interface QuickTest {
  label: string;
  description: string;
  icon: LucideIcon;
  build: () => ApiRequestConfig;
}

function newRow(key: string, value: string) {
  return { id: crypto.randomUUID(), key, value, enabled: true };
}

const BASE_PATH = "/api/users/1";

/**
 * Form-filling presets for detectors that can be triggered directly from browser fetch().
 */
const QUICK_TESTS: QuickTest[] = [
  {
    label: "Normal Request",
    description: "Clean GET request with no attack payload.",
    icon: ShieldQuestion,
    build: () => ({ method: "GET", path: BASE_PATH, queryParams: [], headers: [], body: "" }),
  },
  {
    label: "SQL Injection Test",
    description: "Tautology payload in a query parameter (sql-injection).",
    icon: Bug,
    build: () => ({
      method: "GET",
      path: BASE_PATH,
      queryParams: [newRow("id", "1' OR '1'='1")],
      headers: [],
      body: "",
    }),
  },
  {
    label: "XSS Test",
    description: "Script tag payload in a query parameter (xss).",
    icon: SquareCode,
    build: () => ({
      method: "GET",
      path: BASE_PATH,
      queryParams: [newRow("q", "<script>alert(1)</script>")],
      headers: [],
      body: "",
    }),
  },
  {
    label: "Replay Attack Test",
    description: "Send twice with the same nonce - first 200, second 403 (replay-attack).",
    icon: Repeat,
    build: () => ({
      method: "GET",
      path: BASE_PATH,
      queryParams: [],
      headers: [newRow("X-APIShield-Nonce", "demo-123")],
      body: "",
    }),
  },
];

const ALL_DETECTORS = [
  { name: "SQL Injection", id: "sql-injection", icon: Bug },
  { name: "XSS", id: "xss", icon: SquareCode },
  { name: "Bot Automation", id: "bot-automation", icon: Bot },
  { name: "Frequency Abuse", id: "frequency-abuse", icon: Gauge },
  { name: "Replay Attack", id: "replay-attack", icon: Repeat },
];

export interface FrequencyBurstStatus {
  running: boolean;
  sent: number;
  target: number;
  allowedCount: number;
  blockedCount: number;
  message: string | null;
}

interface QuickTestsProps {
  onSelect: (config: ApiRequestConfig) => void;
  hasAccessToken: boolean;
  isBusy: boolean;
  frequencyStatus: FrequencyBurstStatus;
  onRunFrequencyTest: () => void;
  onCheckBotEvent: () => void;
}

const CURL_MONITOR_COMMAND =
  'curl -i -H "Authorization: Bearer $TOKEN" -H "Accept:" http://localhost:8080/api/users/1';
const CURL_CHALLENGE_COMMAND =
  'curl -i -H "Authorization: Bearer $TOKEN" -H "User-Agent:" -H "Accept:" http://localhost:8080/api/users/1';

export function QuickTests({
  onSelect,
  hasAccessToken,
  isBusy,
  frequencyStatus,
  onRunFrequencyTest,
  onCheckBotEvent,
}: QuickTestsProps) {
  const [botOpen, setBotOpen] = useState(false);
  const [copiedCommand, setCopiedCommand] = useState<"monitor" | "challenge" | null>(null);

  async function copyCommand(kind: "monitor" | "challenge", command: string) {
    try {
      await navigator.clipboard.writeText(command);
      setCopiedCommand(kind);
      window.setTimeout(() => setCopiedCommand((current) => (current === kind ? null : current)), 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts; command remains selectable in the box.
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {QUICK_TESTS.map(({ label, description, icon: Icon, build }) => (
          <button
            key={label}
            type="button"
            disabled={isBusy}
            onClick={() => onSelect(build())}
            className="flex items-start gap-2.5 rounded-lg border border-border bg-surface-raised p-3 text-left transition-colors duration-150 hover:border-primary/30 hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-60"
          >
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-primary">
              <Icon className="h-3.5 w-3.5" strokeWidth={1.75} />
            </span>
            <span className="min-w-0">
              <span className="block text-xs font-medium text-text-primary">{label}</span>
              <span className="mt-0.5 block text-[11px] leading-snug text-text-muted">{description}</span>
            </span>
          </button>
        ))}

        <button
          type="button"
          disabled={isBusy}
          onClick={() =>
            onSelect({
              method: "GET",
              path: BASE_PATH,
              queryParams: [
                newRow("id", "1' OR '1'='1"),
                newRow("q", "<script>alert(1)</script>"),
              ],
              headers: [],
              body: "",
            })
          }
          className="sm:col-span-2 flex items-start gap-2.5 rounded-lg border border-border bg-surface-raised p-3 text-left transition-colors duration-150 hover:border-primary/30 hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-60"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-primary">
            <Layers className="h-3.5 w-3.5" strokeWidth={1.75} />
          </span>
          <span className="min-w-0">
            <span className="block text-xs font-medium text-text-primary">Multi-Signal Attack (SQLi + XSS)</span>
            <span className="mt-0.5 block text-[11px] leading-snug text-text-muted">
              Combines SQL Injection (90/100) and XSS (90/100) in one request → Noisy-OR risk score 99/100 (BLOCK).
            </span>
          </span>
        </button>

        <button
          type="button"
          onClick={() => setBotOpen((open) => !open)}
          aria-expanded={botOpen}
          className={cn(
            "flex items-start gap-2.5 rounded-lg border p-3 text-left transition-colors duration-150",
            botOpen
              ? "border-primary/40 bg-primary/10"
              : "border-border bg-surface-raised hover:border-primary/30 hover:bg-surface-hover",
          )}
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-primary">
            <Bot className="h-3.5 w-3.5" strokeWidth={1.75} />
          </span>
          <span className="min-w-0">
            <span className="block text-xs font-medium text-text-primary">Bot Automation Test</span>
            <span className="mt-0.5 block text-[11px] leading-snug text-text-muted">
              Uses curl (browsers block overriding User-Agent in fetch) to trigger bot-automation.
            </span>
          </span>
        </button>

        <button
          type="button"
          disabled={isBusy || !hasAccessToken}
          onClick={onRunFrequencyTest}
          title={
            hasAccessToken
              ? "Send up to 20 requests to reach FrequencyAbuseDetector threshold (20 req / 60s)"
              : "Apply a Bearer JWT below first so requests pass JWT authentication"
          }
          className="flex items-start gap-2.5 rounded-lg border border-border bg-surface-raised p-3 text-left transition-colors duration-150 hover:border-primary/30 hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-60"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface text-primary">
            {frequencyStatus.running ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />
            ) : (
              <Gauge className="h-3.5 w-3.5" strokeWidth={1.75} />
            )}
          </span>
          <span className="min-w-0">
            <span className="block text-xs font-medium text-text-primary">
              {frequencyStatus.running
                ? `Frequency Burst (${frequencyStatus.sent}/${frequencyStatus.target})…`
                : "Frequency Abuse Test"}
            </span>
            <span className="mt-0.5 block text-[11px] leading-snug text-text-muted">
              {hasAccessToken
                ? "Sends up to 20 requests in 60s to trigger frequency-abuse (90/100, BLOCK)."
                : "Requires a Bearer JWT in the Security Events panel below."}
            </span>
          </span>
        </button>
      </div>

      {frequencyStatus.message && (
        <div className="rounded-lg border border-border bg-surface-raised/70 p-3 text-xs text-text-secondary">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-text-primary">Frequency Abuse Burst Result</span>
            <span className="font-mono text-[11px] text-text-muted">
              {frequencyStatus.allowedCount} not blocked · {frequencyStatus.blockedCount} blocked
            </span>
          </div>
          <p className="mt-1 text-[11px] leading-relaxed text-text-secondary">{frequencyStatus.message}</p>
        </div>
      )}

      {botOpen && (
        <div className="flex flex-col gap-2.5 rounded-lg border border-primary/25 bg-surface-raised/80 p-3">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-xs font-semibold text-text-primary">Bot Automation Test (curl)</p>
              <p className="mt-0.5 text-[11px] leading-snug text-text-secondary">
                Browsers forbid JavaScript from modifying <span className="font-mono">User-Agent</span> or{" "}
                <span className="font-mono">Accept-Encoding</span>. Run one of these commands with{" "}
                <span className="font-mono">TOKEN=$(scripts/demo-jwt.sh token alice)</span>:
              </p>
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[11px] text-text-muted">
              <span>Known automation tool + missing Accept (40/100 → MONITOR):</span>
              <button
                type="button"
                onClick={() => copyCommand("monitor", CURL_MONITOR_COMMAND)}
                className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[10px] text-text-secondary hover:border-primary/40 hover:text-text-primary"
              >
                {copiedCommand === "monitor" ? <Check className="h-3 w-3 text-success" /> : <Copy className="h-3 w-3" />}
                {copiedCommand === "monitor" ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="overflow-x-auto rounded border border-border bg-surface px-2.5 py-2 font-mono text-[11px] text-text-primary">
              {CURL_MONITOR_COMMAND}
            </pre>
          </div>

          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[11px] text-text-muted">
              <span>Missing User-Agent + missing browser Accept (50/100 → CHALLENGE):</span>
              <button
                type="button"
                onClick={() => copyCommand("challenge", CURL_CHALLENGE_COMMAND)}
                className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[10px] text-text-secondary hover:border-primary/40 hover:text-text-primary"
              >
                {copiedCommand === "challenge" ? (
                  <Check className="h-3 w-3 text-success" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedCommand === "challenge" ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="overflow-x-auto rounded border border-border bg-surface px-2.5 py-2 font-mono text-[11px] text-text-primary">
              {CURL_CHALLENGE_COMMAND}
            </pre>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-[11px] text-text-muted">
              After running curl, inspect the persisted event in Security Evaluation &amp; Events.
            </span>
            <button
              type="button"
              disabled={!hasAccessToken || isBusy}
              onClick={onCheckBotEvent}
              className="inline-flex items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2.5 py-1 text-[11px] font-medium text-text-primary transition-colors hover:border-primary/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RefreshCw className="h-3 w-3" />
              Check Recorded Bot Event
            </button>
          </div>
        </div>
      )}

      <div className="rounded-lg border border-border bg-surface-raised/60 p-3">
        <p className="text-[11px] font-medium uppercase tracking-wide text-text-muted">
          5 Active Backend Detectors Evaluated Per Request
        </p>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {ALL_DETECTORS.map(({ name, id, icon: Icon }) => (
            <span
              key={id}
              className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-1 text-[11px] text-text-secondary"
              title={`Detector ID: ${id}`}
            >
              <Icon className="h-3 w-3 text-primary" strokeWidth={1.75} />
              {name}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
