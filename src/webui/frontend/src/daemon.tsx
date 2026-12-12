import { tr } from "./language";
import { Check, Copy, HardDrive, Play, Power, RotateCcw, Search, Server, Terminal, X } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ApiError, postDaemonLifecycle, postDaemonStartupConfig, request, useQuery, type StartupConfig, type StartupConfigSavePayload } from "./api";
import type { Status } from "./dashboard";
import { TopologyBadge } from "./topology";
import { Badge, Empty, Notice, Panel, useConfirm, type Tone } from "./ui";

type DaemonAction = "start" | "restart" | "stop";
type DaemonState = "starting" | "running" | "stopping" | "stopped" | "unavailable" | "failed";

type DaemonStatus = {
  state: DaemonState;
  operation: DaemonAction | null;
  error: string;
  running_process: boolean;
  pid: number | null;
  managed_by_webui: boolean;
  socket_path: string;
  socket_exists: boolean;
  socket_ready: boolean;
  can_manage: boolean;
  binaries?: Record<string, string>;
  bpf_objects?: Record<string, string>;
  cmdline: string[];
  log_tail: string[];
};

type StorageTier = {
  state: string;
  path?: string;
  bytes?: string | number;
  available_bytes?: string | number;
  total_bytes?: string | number;
  available_inodes?: string | number;
  total_inodes?: string | number;
  write_errors?: string | number;
  reopen_errors?: string | number;
  dropped_records?: string | number;
  rotations?: string | number;
  queued_records?: string | number;
  queue_capacity?: string | number;
  worker_lag_ms?: string | number;
  sample_age_ms?: string | number;
  persistence_errno?: number;
  persistence_error?: string;
};

type StorageStatus = {
  ok?: boolean;
  state?: string;
  error?: string;
  event?: StorageTier;
  audit?: StorageTier;
  config?: StorageTier;
};

type Feedback =
  | { text: string; error: true; logTail?: string[] }
  | { text: string; error: false; state: "running" | "stopped" };

export const stateLabels = {
  starting: "Starting",
  running: "Ready",
  stopping: "Stopping",
  stopped: "Stopped",
  unavailable: "Control unavailable",
  failed: "Operation failed",
} satisfies Record<DaemonState, string>;
const progress = {
  start: "Starting the engine",
  restart: "Restarting the engine",
  stop: "Stopping the engine",
};

const intFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const nocTimeFmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function formatInt(raw?: string | number | null): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  return Number.isFinite(value) ? intFmt.format(Math.trunc(value)) : String(raw);
}

export function formatNocTime(ms?: number | null): string {
  if (ms == null || !Number.isFinite(ms)) return "—";
  return nocTimeFmt.format(new Date(ms));
}

function formatStorageBytes(raw?: string | number | null): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) return String(raw);
  if (value >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(2)} GiB`;
  if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(2)} MiB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${intFmt.format(Math.trunc(value))} B`;
}

function storageStateTone(state?: string): Tone {
  switch (state?.toLowerCase()) {
    case "ok":
      return "green";
    case "warning":
      return "amber";
    case "error":
      return "red";
    default:
      return "gray";
  }
}

function storageStateLabel(state?: string): string {
  switch (state?.toLowerCase()) {
    case "ok":
      return tr("Healthy");
    case "warning":
      return tr("Warning");
    case "error":
      return tr("Error");
    default:
      return tr("Unknown");
  }
}

function formatSocketLabel(socketPath?: string): string | null {
  if (!socketPath) return null;
  const trimmed = socketPath.trim();
  if (!trimmed) return null;
  const parts = trimmed.split("/").filter(Boolean);
  const base = parts[parts.length - 1] ?? "lapisd.sock";
  const isTemp = /^\/(?:var\/)?tmp\//.test(trimmed);
  return isTemp ? `Local IPC · ${base}` : `Unix IPC · ${base}`;
}

function sleepWithSignal(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(new DOMException("Aborted", "AbortError"));
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      window.clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const timer = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function formatStartupConfigSummary(cfg?: StartupConfig | null): string {
  if (!cfg) return "—";
  const modeSuffix = cfg.xdp_mode && cfg.xdp_mode !== "auto" ? ` · ${cfg.xdp_mode}` : "";
  if (cfg.topology === "inline") {
    const path = [cfg.out_if, cfg.in_if].filter(Boolean).join(" → ");
    return path ? `Inline · ${path}${modeSuffix}` : `Inline${modeSuffix}`;
  }
  if (cfg.topology === "host") {
    return cfg.out_if ? `Host · ${cfg.out_if}${modeSuffix}` : `Host${modeSuffix}`;
  }
  return `Standby${modeSuffix}`;
}

export function isStartupConfigPending(cfg?: StartupConfig | null, status?: Status): boolean {
  if (!cfg?.exists) return false;
  if (status?.running !== true) return cfg.managed === true;
  return !matchesStartupPath(cfg, status);
}

function matchesStartupPath(config: StartupConfigSavePayload, status: Status) {
  const runningPolicy = (status.xdp_policy || "auto").toLowerCase();
  const cfgMode = (config.xdp_mode || "auto").toLowerCase();
  if (status.running !== true || (cfgMode !== "auto" && runningPolicy !== cfgMode)) return false;
  if (config.topology === "standby") return status.attached === false;
  return status.attached === true && status.health !== "degraded" && status.active_topology === config.topology &&
    status.out_if === config.out_if && (config.topology !== "inline" || status.in_if === config.in_if);
}

export function useDaemonLifecycle(visible: boolean, onChange: () => void, externalRevision = 0) {
  const [revision, setRevision] = useState(0);
  const [pending, setPending] = useState<DaemonAction | null>(null);
  const [current, setCurrent] = useState<DaemonStatus | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const inFlight = useRef(false);
  const mountedRef = useRef(true);
  const pollAbortRef = useRef<AbortController | null>(null);
  const preOperationStatus = useRef<DaemonStatus | null>(null);
  const query = useQuery<DaemonStatus>("daemon", { enabled: visible && !pending, interval: 2500, revision: revision + externalRevision });
  const daemon = pending || query.data === preOperationStatus.current ? current : query.data ?? current;
  const refresh = () => { if (mountedRef.current) setRevision(value => value + 1); };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      pollAbortRef.current?.abort();
      pollAbortRef.current = null;
    };
  }, []);

  const [feedbackPaused, setFeedbackPaused] = useState(false);

  useEffect(() => {
    if (!feedback) setFeedbackPaused(false);
  }, [feedback]);

  useEffect(() => {
    if (!feedback || feedback.error || feedbackPaused) return;
    const timer = window.setTimeout(() => {
      if (mountedRef.current) setFeedback(null);
    }, 6000);
    return () => window.clearTimeout(timer);
  }, [feedback, feedbackPaused]);

  const clearFeedback = () => {
    if (mountedRef.current) {
      setFeedbackPaused(false);
      setFeedback(null);
    }
  };

  async function run(action: DaemonAction): Promise<boolean> {
    if (inFlight.current || query.loading || query.error || daemon?.operation) return false;
    inFlight.current = true;
    pollAbortRef.current?.abort();
    const ctrl = new AbortController();
    pollAbortRef.current = ctrl;
    preOperationStatus.current = query.data;
    if (mountedRef.current) {
      setCurrent(daemon);
      setPending(action);
      setFeedback(null);
    }
    let accepted = false;
    try {
      await postDaemonLifecycle(action, 5000);
      if (!mountedRef.current || ctrl.signal.aborted) return false;
      accepted = true;
      const deadline = performance.now() + 85000;
      while (performance.now() < deadline) {
        if (!mountedRef.current || ctrl.signal.aborted) return false;
        let status: DaemonStatus;
        try {
          status = await request<DaemonStatus>("daemon", { timeoutMs: 5000, signal: ctrl.signal });
        } catch {
          if (!mountedRef.current || ctrl.signal.aborted) return false;
          await sleepWithSignal(600, ctrl.signal);
          continue;
        }
        if (!mountedRef.current || ctrl.signal.aborted) return false;
        setCurrent(status);
        if (status.state === "failed") throw new ApiError(status.error, status.log_tail);
        if (status.state === (action === "stop" ? "stopped" : "running")) {
          setFeedback({ text: action === "stop" ? "Engine stopped" : "Engine ready", error: false, state: status.state });
          return true;
        }
        await sleepWithSignal(600, ctrl.signal);
      }
      throw new DOMException("Engine status timed out", "TimeoutError");
    } catch (error) {
      if (!mountedRef.current || ctrl.signal.aborted) return false;
      let text = error instanceof Error ? error.message : "Engine request failed.";
      if (error instanceof Error && ["TimeoutError", "AbortError"].includes(error.name)) {
        text = accepted
          ? "WebUI could not confirm the engine status. Check the current status and daemon logs."
          : "WebUI did not receive a response to the engine command. Check the current status and logs before retrying.";
      }
      setFeedback({ text, error: true, logTail: error instanceof ApiError ? error.logTail : undefined });
      return false;
    } finally {
      inFlight.current = false;
      if (pollAbortRef.current === ctrl) pollAbortRef.current = null;
      if (mountedRef.current) {
        setPending(null);
        refresh();
        onChange();
      }
    }
  }

  async function saveStartupAndRestart(payload: StartupConfigSavePayload, previousInstance?: string): Promise<boolean> {
    if (inFlight.current || daemon?.operation) return false;
    inFlight.current = true;
    pollAbortRef.current?.abort();
    const ctrl = new AbortController();
    pollAbortRef.current = ctrl;
    preOperationStatus.current = query.data;
    if (mountedRef.current) {
      setCurrent(daemon);
      setPending("restart");
      setFeedback(null);
    }
    let accepted = false;
    try {
      await postDaemonStartupConfig({ ...payload, restart: true });
      if (!mountedRef.current || ctrl.signal.aborted) return false;
      accepted = true;
      const deadline = performance.now() + 85000;
      while (performance.now() < deadline) {
        if (!mountedRef.current || ctrl.signal.aborted) return false;
        let status: Status;
        try {
          status = await request<Status>("status", { timeoutMs: 5000, signal: ctrl.signal });
        } catch {
          if (!mountedRef.current || ctrl.signal.aborted) return false;
          await sleepWithSignal(600, ctrl.signal);
          continue;
        }
        if (!mountedRef.current || ctrl.signal.aborted) return false;
        if (status.instance_id && status.instance_id !== previousInstance && matchesStartupPath(payload, status)) {
          setFeedback({ text: "Saved topology is active", error: false, state: "running" });
          return true;
        }
        await sleepWithSignal(600, ctrl.signal);
      }
      throw new DOMException("Engine status timed out", "TimeoutError");
    } catch (error) {
      if (!mountedRef.current || ctrl.signal.aborted) return false;
      let text = error instanceof Error ? error.message : "Startup configuration update failed.";
      if (error instanceof Error && ["TimeoutError", "AbortError"].includes(error.name)) {
        text = accepted
          ? "Startup configuration was saved, but WebUI could not confirm the engine status. Check status and daemon logs."
          : "WebUI did not receive a response to the startup configuration command. Check status and logs before retrying.";
      }
      setFeedback({ text, error: true, logTail: error instanceof ApiError ? error.logTail : undefined });
      return false;
    } finally {
      inFlight.current = false;
      if (pollAbortRef.current === ctrl) pollAbortRef.current = null;
      if (mountedRef.current) {
        setPending(null);
        refresh();
        onChange();
      }
    }
  }

  const action = pending ?? daemon?.operation;
  const failure: Feedback | null = daemon?.state === "failed"
    ? { text: daemon.error, error: true, logTail: daemon.log_tail } : null;
  const matchingFeedback = feedback?.error || feedback?.state === daemon?.state ? feedback : null;
  return {
    daemon,
    action,
    feedback: action ? null : failure ?? matchingFeedback,
    feedbackDismissible: !failure,
    error: query.error,
    loading: query.loading,
    refreshing: query.refreshing,
    readAt: query.readAt,
    refresh,
    run,
    saveStartupAndRestart,
    clearFeedback,
    setFeedbackPaused,
  };
}

type Lifecycle = ReturnType<typeof useDaemonLifecycle>;

export function DaemonFeedback({
  feedback,
  preview = false,
  onDismiss,
  onPauseChange,
}: {
  feedback: Feedback | null;
  preview?: boolean;
  onDismiss?: () => void;
  onPauseChange?: (paused: boolean) => void;
}) {
  useEffect(() => () => onPauseChange?.(false), [onPauseChange]);
  const log = feedback?.error && feedback.logTail?.filter(Boolean).slice(-4).join("\n");
  return <div class="daemon-feedback-region" aria-live="polite" aria-atomic="true">
    {feedback && (
      <div
        class="daemon-feedback"
        data-tone={feedback.error ? "red" : "green"}
        onMouseEnter={() => onPauseChange?.(true)}
        onMouseLeave={() => onPauseChange?.(false)}
        onFocusCapture={() => onPauseChange?.(true)}
        onBlurCapture={() => onPauseChange?.(false)}
      >
        <div class="daemon-feedback-row">
          <p>{feedback.error ? feedback.text : tr(feedback.text)} {feedback.error && <a href="#network/daemon/logs">{tr("View daemon logs")}</a>}</p>
          {onDismiss && (
            <button
              type="button"
              class="icon-button"
              onClick={() => {
                onPauseChange?.(false);
                onDismiss();
                (document.querySelector("main#workspace") as HTMLElement | null)?.focus({ preventScroll: true });
              }}
              aria-label={tr("Dismiss")}
            >
              <X size={13} aria-hidden="true" />
            </button>
          )}
        </div>
        {preview && log && <pre class="daemon-log-viewer" aria-label={tr("Recent daemon output")}>{log}</pre>}
      </div>
    )}
  </div>;
}

export function DaemonOfflineBanner({ isAdmin, locked, lifecycle }: {
  isAdmin: boolean; locked: boolean; lifecycle: Lifecycle;
}) {
  const { action, daemon, feedback, run } = lifecycle;
  const processActive = daemon?.running_process === true;
  const heading = action ? progress[action]
    : feedback?.error && daemon?.state === "failed" ? "LAPIS engine unavailable"
    : processActive ? "LAPIS engine unreachable" : "Dataplane daemon is stopped";
  const detail = action
    ? action === "stop" ? "Waiting for the engine to shut down" : "Waiting for the control connection to become ready"
    : processActive ? "Open Daemon Settings to check the process and control connection"
    : "Traffic inspection and policy enforcement are paused while the engine is stopped";

  return <section class="panel daemon-offline-banner" aria-labelledby="daemon-banner-title">
    <div class="daemon-banner-row">
      <span class="daemon-status-icon"><Server size={18} aria-hidden="true" /></span>
      <div class="daemon-banner-copy" role="status">
        <h2 id="daemon-banner-title">{tr(heading)}</h2>
        <p>{tr(detail)}</p>
      </div>
      <div class="inline-actions daemon-banner-actions">
        {isAdmin && (!processActive || action === "start") && <button type="button" class="button primary"
          disabled={Boolean(action) || locked || lifecycle.loading || Boolean(lifecycle.error) || daemon?.can_manage !== true}
          onClick={() => void run("start")}>
          <Play size={14} aria-hidden="true" />{action === "start" ? tr("Starting…") : tr("Start Engine")}
        </button>}
        <a class="button" href="#network/daemon">{tr("Daemon Settings")}</a>
      </div>
    </div>
    {feedback?.error && <DaemonFeedback feedback={feedback} preview />}
  </section>;
}

function StorageTierCard({
  title,
  subtitle,
  tier,
  showPersistence = false,
}: {
  title: string;
  subtitle: string;
  tier?: StorageTier;
  showPersistence?: boolean;
}) {
  const totalBytes = tier?.total_bytes != null ? Number(tier.total_bytes) : NaN;
  const availBytes = tier?.available_bytes != null ? Number(tier.available_bytes) : NaN;
  const usedPct = Number.isFinite(totalBytes) && totalBytes > 0 && Number.isFinite(availBytes)
    ? Math.max(0, Math.min(100, ((totalBytes - availBytes) / totalBytes) * 100))
    : null;
  const writeErrors = Number(tier?.write_errors ?? 0) || 0;
  const reopenErrors = Number(tier?.reopen_errors ?? 0) || 0;
  const droppedRecords = Number(tier?.dropped_records ?? 0) || 0;

  return (
    <div class="panel panel-compact">
      <div class="panel-heading">
        <div class="panel-heading-title">
          <h3>{tr(title)}</h3>
        </div>
        <Badge tone={storageStateTone(tier?.state)} dot>{storageStateLabel(tier?.state)}</Badge>
      </div>
      <div class="panel-body">
        {!tier ? (
          <p class="muted m-0">{tr("Unavailable")}</p>
        ) : (
          <dl class="review-facts">
            {tier.path && (
              <div>
                <dt>{tr("Path")}</dt>
                <dd class="mono break-word">{tier.path}</dd>
              </div>
            )}
            <div>
              <dt>{tr("Size on disk")}</dt>
              <dd class="mono tabular-nums">{formatStorageBytes(tier.bytes)}</dd>
            </div>
            {(tier.available_bytes != null || tier.total_bytes != null) && (
              <div>
                <dt>{tr("Volume free / total")}</dt>
                <dd class="mono tabular-nums">
                  {formatStorageBytes(tier.available_bytes)} / {formatStorageBytes(tier.total_bytes)}
                  {usedPct != null ? ` (${usedPct.toFixed(1)}% ${tr("used")})` : ""}
                </dd>
              </div>
            )}
            {(tier.queued_records != null || tier.queue_capacity != null) && (
              <div>
                <dt>{tr("Queue depth")}</dt>
                <dd class="mono tabular-nums">
                  {formatInt(tier.queued_records)} / {formatInt(tier.queue_capacity)}
                </dd>
              </div>
            )}
            {tier.rotations != null && (
              <div>
                <dt>{tr("Rotations")}</dt>
                <dd class="mono tabular-nums">{formatInt(tier.rotations)}</dd>
              </div>
            )}
            {tier.dropped_records != null && (
              <div>
                <dt>{tr("Dropped records")}</dt>
                <dd class="mono tabular-nums">
                  <Badge tone={droppedRecords > 0 ? "amber" : "green"}>{formatInt(tier.dropped_records)}</Badge>
                </dd>
              </div>
            )}
            {(tier.write_errors != null || tier.reopen_errors != null) && (
              <div>
                <dt>{tr("Write / reopen errors")}</dt>
                <dd class="mono tabular-nums">
                  <Badge tone={writeErrors + reopenErrors > 0 ? "red" : "green"}>
                    {`${formatInt(tier.write_errors ?? 0)} / ${formatInt(tier.reopen_errors ?? 0)}`}
                  </Badge>
                </dd>
              </div>
            )}
            {tier.worker_lag_ms != null && (
              <div>
                <dt>{tr("Worker lag")}</dt>
                <dd class="mono tabular-nums">{formatInt(tier.worker_lag_ms)} ms</dd>
              </div>
            )}
            {tier.sample_age_ms != null && (
              <div>
                <dt>{tr("Sample age")}</dt>
                <dd class="mono tabular-nums">{formatInt(tier.sample_age_ms)} ms</dd>
              </div>
            )}
            {showPersistence && (
              <div>
                <dt>{tr("Persistence status")}</dt>
                <dd class="mono">
                  {tier.persistence_error && tier.persistence_error !== "none" ? (
                    <Badge tone="red">
                      {tier.persistence_error.replaceAll("_", " ")}
                      {tier.persistence_errno ? ` (errno ${tier.persistence_errno})` : ""}
                    </Badge>
                  ) : (
                    <Badge tone="green">{tr("Clean")}</Badge>
                  )}
                </dd>
              </div>
            )}
          </dl>
        )}
      </div>
    </div>
  );
}

function StoragePersistencePanel({
  running,
  socketReady,
  revision,
}: {
  running: boolean;
  socketReady: boolean;
  revision: number;
}) {
  const storage = useQuery<StorageStatus>("storage", {
    enabled: running && socketReady,
    interval: 15000,
    revision,
  });
  const data = storage.data;
  const badgeTone: Tone = !running || !socketReady
    ? "gray"
    : storage.error && !data
      ? "amber"
      : data
        ? storageStateTone(data.state)
        : "gray";
  const badgeLabel = !running || !socketReady
    ? tr("Offline")
    : storage.error && !data
      ? tr("Unavailable")
      : data
        ? storageStateLabel(data.state)
        : tr("Checking");

  return (
    <Panel
      title={tr("Storage & persistence")}
      subtitle={tr("Event log, audit log, and configuration persistence health")}
      icon={<HardDrive size={16} aria-hidden="true" />}
      action={
        <div class="inline-actions">
          {storage.readAt && (
            <span class="muted mono tabular-nums text-[11px]">
              {formatNocTime(storage.readAt)}
            </span>
          )}
          {badgeTone !== "green" && <Badge tone={badgeTone}>{badgeLabel}</Badge>}
        </div>
      }
    >
      <div class="panel-form">
        {!running || !socketReady ? (
          <Empty>{tr("Daemon control socket is unavailable. Start the engine to inspect storage and persistence health.")}</Empty>
        ) : storage.error && !data ? (
          <Empty>{storage.error}</Empty>
        ) : !data ? (
          <Empty>{tr("Reading storage and persistence metrics…")}</Empty>
        ) : (
          <div class="table-scroll">
            <table class="storage-summary-table">
              <thead>
                <tr>
                  <th>{tr("Tier")}</th>
                  <th>{tr("Status")}</th>
                  <th>{tr("Size on disk")}</th>
                  <th>{tr("Volume free / total")}</th>
                  <th>{tr("Rotations / Persistence")}</th>
                  <th>{tr("Errors (W / R / Drop)")}</th>
                </tr>
              </thead>
              <tbody>
                {([
                  { name: "Event log", tier: data.event, showPersist: false },
                  { name: "Audit log", tier: data.audit, showPersist: false },
                  { name: "Config", tier: data.config, showPersist: true },
                ] as const).map(({ name, tier, showPersist }) => {
                  const totalB = tier?.total_bytes != null ? Number(tier.total_bytes) : NaN;
                  const availB = tier?.available_bytes != null ? Number(tier.available_bytes) : NaN;
                  const usedP = Number.isFinite(totalB) && totalB > 0 && Number.isFinite(availB)
                    ? Math.max(0, Math.min(100, ((totalB - availB) / totalB) * 100))
                    : null;
                  const errSum = (Number(tier?.write_errors ?? 0) || 0) + (Number(tier?.reopen_errors ?? 0) || 0) + (Number(tier?.dropped_records ?? 0) || 0);
                  return (
                    <tr key={name}>
                      <td><strong>{tr(name)}</strong></td>
                      <td><Badge tone={storageStateTone(tier?.state)}>{storageStateLabel(tier?.state)}</Badge></td>
                      <td class="mono tabular-nums">{tier ? formatStorageBytes(tier.bytes) : "—"}</td>
                      <td class="mono tabular-nums">
                        {tier && (tier.available_bytes != null || tier.total_bytes != null)
                          ? `${formatStorageBytes(tier.available_bytes)} / ${formatStorageBytes(tier.total_bytes)}${usedP != null ? ` (${usedP.toFixed(1)}%)` : ""}`
                          : "—"}
                      </td>
                      <td class="mono tabular-nums">
                        {showPersist
                          ? (tier?.persistence_error && tier.persistence_error !== "none"
                              ? tier.persistence_error.replaceAll("_", " ")
                              : tr("Clean"))
                          : (tier?.rotations != null ? `${formatInt(tier.rotations)} rot` : "—")}
                      </td>
                      <td class={`mono tabular-nums ${errSum > 0 ? "text-[var(--red-text)]" : "muted"}`}>
                        {tier ? `${formatInt(tier.write_errors ?? 0)} / ${formatInt(tier.reopen_errors ?? 0)} / ${formatInt(tier.dropped_records ?? 0)}` : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Panel>
  );
}

export function DaemonControlPanel({ status, operator, isAdmin, locked, lifecycle, showLogs, revision = 0 }: {
  status?: Status;
  operator: boolean;
  isAdmin: boolean;
  locked: boolean;
  lifecycle: Lifecycle;
  showLogs: boolean;
  revision?: number;
}) {
  const { daemon, action, feedback, error, loading, run, clearFeedback, setFeedbackPaused } = lifecycle;
  const { confirm, dialog } = useConfirm(status?.instance_id);
  const logs = useRef<HTMLDivElement>(null);
  const logPreRef = useRef<HTMLPreElement>(null);
  const copyTimerRef = useRef<number | null>(null);
  const [logFilter, setLogFilter] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [copiedLogs, setCopiedLogs] = useState(false);
  const startupQuery = useQuery<StartupConfig>("daemon/startup-config", {
    enabled: true,
    interval: 10000,
    revision,
  });
  const startupCfg = startupQuery.data;
  const startupPending = isStartupConfigPending(startupCfg, status);

  useEffect(() => {
    if (showLogs) logs.current?.focus();
  }, [showLogs]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const systemdJournalCmd = "journalctl -u lapisd -f";
  const hasLogTailField = Array.isArray(daemon?.log_tail);
  const allLogs = hasLogTailField ? daemon.log_tail : [];
  const showSystemdGuidance = !hasLogTailField || (allLogs.length === 0 && daemon?.managed_by_webui === false);
  const filteredLogs = useMemo(() => {
    const q = logFilter.trim().toLowerCase();
    if (!q) return allLogs;
    return allLogs.filter(line => line.toLowerCase().includes(q));
  }, [allLogs, logFilter]);

  useEffect(() => {
    if (autoScroll && logPreRef.current) {
      logPreRef.current.scrollTop = logPreRef.current.scrollHeight;
    }
  }, [filteredLogs, autoScroll]);

  async function copyText(text: string) {
    if (!text) return;
    let ok = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      try {
        const el = document.createElement("textarea");
        el.value = text;
        el.className = "sr-only";
        el.setAttribute("readonly", "");
        document.body.appendChild(el);
        el.select();
        document.execCommand("copy");
        document.body.removeChild(el);
        ok = true;
      } catch {
        ok = false;
      }
    }
    if (ok) {
      setCopiedLogs(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedLogs(false), 1500);
    }
  }

  const running = daemon?.running_process === true;
  const writable = isAdmin && !locked && !action && !loading && !error && daemon?.can_manage === true;
  const socketLabel = formatSocketLabel(daemon?.socket_path);
  const emptyLogStyle = {
    minHeight: "220px",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    borderTop: "1px solid var(--border-default)",
    background: "var(--bg-canvas)",
  };

  return <div class="operational-page">
    {action && <p class="notice" data-tone="amber" role="status">
      {tr(progress[action])}… {action === "stop" ? tr("Waiting for the process to exit.") : tr("Waiting for the control connection.")}
    </p>}
    <DaemonFeedback feedback={feedback} onDismiss={lifecycle.feedbackDismissible ? clearFeedback : undefined} onPauseChange={setFeedbackPaused} />
    {error && <Notice notice={{ text: error, error: true }} />}
    {isAdmin && locked && <p class="notice" data-tone="amber" role="status">
      {tr("Daemon lifecycle controls are paused while an active candidate lock or confirmation trial is in progress.")}
    </p>}
    {isAdmin && daemon && !daemon.can_manage && <p class="notice" data-tone="amber">
      {tr("Daemon lifecycle control is disabled on this WebUI instance (requires --enable-lifecycle-api with systemd/Polkit delegation).")}
    </p>}

    <StoragePersistencePanel
      running={running}
      socketReady={daemon?.socket_ready === true}
      revision={revision}
    />

    <div class="daemon-columns" data-systemd-logs={showSystemdGuidance ? "true" : undefined}>
      <Panel
        title={tr("Service lifecycle")}
        className="daemon-panel"
        icon={<Server size={16} aria-hidden="true" />}
        action={
          <div class="inline-actions daemon-panel-actions">
            {!running && <button type="button" class="button sm primary" disabled={!writable} onClick={() => confirm({
              title: "Start the LAPIS engine?",
              detail: "Starts the dataplane daemon service via the host service manager.",
              label: "Start Engine",
              run: () => { void run("start"); },
            })}>
              <Play size={13} aria-hidden="true" />{action === "start" ? tr("Starting…") : tr("Start Engine")}
            </button>}
            {running && <button type="button" class="button sm primary" disabled={!writable} onClick={() => confirm({
              title: "Restart the LAPIS engine?",
              detail: "The engine detaches XDP during shutdown. Inspection pauses briefly and any uncommitted candidate draft is discarded.",
              label: "Restart Engine",
              run: () => { void run("restart"); },
            })}>
              <RotateCcw size={13} aria-hidden="true" />{action === "restart" ? tr("Restarting…") : tr("Restart Engine")}
            </button>}
            {(running || action === "stop") && <button type="button" class="button sm danger" disabled={!writable} onClick={() => confirm({
              title: "Stop the LAPIS engine?",
              detail: "Stopping the engine detaches XDP and pauses traffic inspection and policy enforcement.",
              label: "Stop Engine",
              run: () => { void run("stop"); },
            })}>
              <Power size={13} aria-hidden="true" />{action === "stop" ? tr("Stopping…") : tr("Stop Engine")}
            </button>}
          </div>
        }
      >
        <div class="daemon-lifecycle-body">
          {startupPending && startupCfg && (
            <p class="notice" data-tone="amber" role="status">
              {tr("Saved startup config pending:")} <strong class="mono">{formatStartupConfigSummary(startupCfg)}</strong> — <a href="#network">{tr("Open Network to apply.")}</a>
            </p>
          )}
          {!isAdmin && <p class="muted m-0">{operator ? tr("Admin role is required for daemon lifecycle control.") : tr("Observer access is read-only.")}</p>}
          <dl class="daemon-meta-grid">
            <div class="daemon-meta-item">
              <dt>{tr("Active topology")}</dt>
              <dd><TopologyBadge status={status} /></dd>
            </div>
            {startupCfg?.exists && (
              <div class="daemon-meta-item">
                <dt>{tr("Saved startup config")}</dt>
                <dd class="mono">
                  {formatStartupConfigSummary(startupCfg)}
                  {startupPending && <> · <Badge tone="amber">{tr("Pending restart")}</Badge></>}
                </dd>
              </div>
            )}
            <div class="daemon-meta-item">
              <dt>{tr("Process")}</dt>
              <dd class="mono tabular-nums">
                {running
                  ? [daemon?.pid != null && `PID ${formatInt(daemon.pid)}`, daemon?.managed_by_webui ? "Managed" : "systemd"].filter(Boolean).join(" · ")
                  : daemon ? tr("Stopped") : "—"}
              </dd>
            </div>
            <div class="daemon-meta-item">
              <dt>{tr("Control socket")}</dt>
              <dd title={daemon?.socket_path || undefined}>
                <span>
                  {daemon?.socket_ready ? tr("Responding") : daemon?.socket_exists ? tr("Unreachable") : daemon ? tr("Unavailable") : "—"}
                </span>
                {socketLabel && (
                  <span class="block text-[11px] muted mono" title={daemon?.socket_path}>
                    {socketLabel}
                  </span>
                )}
              </dd>
            </div>
          </dl>
          {Boolean(daemon?.cmdline?.length) && (
            <div class="daemon-cmd-row">
              <span class="daemon-cmd-label">{tr("Launch command")}</span>
              <div class="mono daemon-cmd-cell" title={daemon?.cmdline.join(" ")}>
                <code>{daemon?.cmdline.join(" ")}</code>
                <button
                  type="button"
                  class="icon-button"
                  aria-label={tr("Copy launch command")}
                  onClick={() => void copyText(daemon?.cmdline?.join(" ") || "")}
                >
                  <Copy size={12} aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </div>
      </Panel>

      <div class="daemon-diagnostics">
        <div id="network/daemon/logs" class="daemon-log-target" ref={logs} tabIndex={-1} aria-label={tr("Daemon logs")} role="region">
          {showSystemdGuidance ? (
            <Panel
              title={tr("Daemon logs")}
              className="daemon-panel daemon-systemd-card"
              icon={<Terminal size={16} aria-hidden="true" />}
              action={
                <button type="button" class="button sm" onClick={() => void copyText(systemdJournalCmd)}>
                  {copiedLogs ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                  {copiedLogs ? tr("Copied") : tr("Copy command")}
                </button>
              }
            >
              <div class="daemon-systemd-body">
                <p class="muted m-0 text-[12.5px]">
                  {tr("Managed via systemd — inspect live daemon logs with:")}
                </p>
                <div class="daemon-systemd-cmd mono">
                  <code>{systemdJournalCmd}</code>
                </div>
              </div>
            </Panel>
          ) : (
          <Panel title={tr("Daemon logs")} className="daemon-panel" icon={<Terminal size={16} aria-hidden="true" />} action={
            <div class="inline-actions">
              <button type="button" class="button sm" onClick={() => void copyText(filteredLogs.join("\n"))} disabled={!filteredLogs.length}>
                {copiedLogs ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                {copiedLogs ? tr("Copied") : tr("Copy logs")}
              </button>
            </div>
          }>
            {(
              <>
                <div class="table-toolbar">
                  <div class="data-table-search">
                    <Search size={14} aria-hidden="true" class="data-table-search-icon" />
                    <input
                      type="search"
                      class="data-table-search-input"
                      value={logFilter}
                      aria-label={tr("Filter daemon logs")}
                      placeholder={tr("Filter log lines…")}
                      onInput={e => setLogFilter(e.currentTarget.value)}
                    />
                    {logFilter && (
                      <button
                        type="button"
                        class="data-table-search-clear"
                        aria-label={tr("Clear log filter")}
                        onClick={() => setLogFilter("")}
                      >
                        <X size={13} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  <div class="inline-actions">
                    <label class="checkbox-row m-0">
                      <input type="checkbox" checked={autoScroll} onChange={e => setAutoScroll(e.currentTarget.checked)} />
                      <span>{tr("Auto-scroll")}</span>
                    </label>
                    <span class="muted mono tabular-nums text-[11px]">
                      {formatInt(filteredLogs.length)} / {formatInt(allLogs.length)} {tr("lines")}
                    </span>
                  </div>
                </div>
                <p class="daemon-log-path mono m-0">/run/lapis/lapisd-webui.log</p>
                {allLogs.length
                  ? filteredLogs.length
                    ? <pre ref={logPreRef} class="daemon-log-viewer" style={{ minHeight: "220px" }} tabIndex={0} aria-label={tr("Recent daemon output")}>{filteredLogs.join("\n")}</pre>
                    : <div style={emptyLogStyle}><Empty>{tr("No log lines match your filter.")}</Empty></div>
                  : <div style={emptyLogStyle}><Empty>{tr("No recent daemon log lines available.")}</Empty></div>}
              </>
            )}
          </Panel>
          )}
        </div>
      </div>
    </div>
    {dialog}
  </div>;
}
