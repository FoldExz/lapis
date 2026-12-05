import { tr } from "./language";
import { Play, Power, RefreshCw, RotateCcw, Server, Terminal } from "lucide-preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { ApiError, request, useQuery, type Interface } from "./api";
import type { Status } from "./dashboard";
import { TopologyBadge, TopologyFields, selectableInterfaces, topologyNames, topologyPath, validTopologySelection, type TopologySpec } from "./topology";
import { Badge, Empty, Notice, Panel, useConfirm } from "./ui";

type DaemonSpec = TopologySpec & {
  profile: string;
  v5_mode: string;
  macro_engine: string;
  enforce: boolean;
};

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
  binaries: Record<string, string>;
  bpf_objects: Record<string, string>;
  cmdline: string[];
  last_spec: DaemonSpec;
  log_tail: string[];
};

type Feedback =
  | { text: string; error: true; logTail?: string[] }
  | { text: string; error: false; state: "running" | "stopped" };

const profiles = [
  ["dev", "Development"],
  ["production", "Production"],
  ["installed", "System installation"],
] as const;
const stateLabels = {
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

export function useDaemonLifecycle(visible: boolean, onChange: () => void) {
  const [revision, setRevision] = useState(0);
  const [pending, setPending] = useState<DaemonAction | null>(null);
  const [current, setCurrent] = useState<DaemonStatus | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const inFlight = useRef(false);
  const preOperationStatus = useRef<DaemonStatus | null>(null);
  const query = useQuery<DaemonStatus>("daemon", { enabled: visible && !pending, interval: 2500, revision });
  const daemon = pending || query.data === preOperationStatus.current ? current : query.data ?? current;
  const refresh = () => setRevision(value => value + 1);

  async function run(action: DaemonAction, body: Partial<DaemonSpec> = {}, instance?: string) {
    if (inFlight.current || query.loading || query.error || daemon?.operation) return;
    inFlight.current = true;
    preOperationStatus.current = query.data;
    setCurrent(daemon);
    setPending(action);
    setFeedback(null);
    let accepted = false;
    try {
      await request(`daemon/${action}`, { instance, body, timeoutMs: 5000 });
      accepted = true;
      const deadline = performance.now() + 85000;
      while (performance.now() < deadline) {
        let status: DaemonStatus;
        try {
          status = await request<DaemonStatus>("daemon", { timeoutMs: 5000 });
        } catch {
          await new Promise(resolve => window.setTimeout(resolve, 600));
          continue;
        }
        setCurrent(status);
        if (status.state === "failed") throw new ApiError(status.error, status.log_tail);
        if (status.state === (action === "stop" ? "stopped" : "running")) {
          setFeedback({ text: action === "stop" ? "Engine stopped" : "Engine ready", error: false, state: status.state });
          return;
        }
        await new Promise(resolve => window.setTimeout(resolve, 600));
      }
      throw new DOMException("Engine status timed out", "TimeoutError");
    } catch (error) {
      let text = error instanceof Error ? error.message : "Engine request failed.";
      if (error instanceof Error && ["TimeoutError", "AbortError"].includes(error.name)) {
        text = accepted
          ? "WebUI could not confirm the engine status. Check the current status and daemon logs."
          : "WebUI did not receive a response to the engine command. Check the current status and logs before retrying.";
      }
      setFeedback({ text, error: true, logTail: error instanceof ApiError ? error.logTail : undefined });
    } finally {
      inFlight.current = false;
      setPending(null);
      refresh();
      onChange();
    }
  }

  const action = pending ?? daemon?.operation;
  const failure: Feedback | null = daemon?.state === "failed"
    ? { text: daemon.error, error: true, logTail: daemon.log_tail } : null;
  const matchingFeedback = feedback?.error || feedback?.state === daemon?.state ? feedback : null;
  return { daemon, action, feedback: action ? null : failure ?? matchingFeedback, error: query.error, loading: query.loading, refresh, run };
}

type Lifecycle = ReturnType<typeof useDaemonLifecycle>;

export function DaemonFeedback({ feedback, preview = false }: { feedback: Feedback | null; preview?: boolean }) {
  if (!feedback) return null;
  const log = feedback.error && feedback.logTail?.filter(Boolean).slice(-4).join("\n");
  return <div class="daemon-feedback" role={feedback.error ? "alert" : "status"} data-tone={feedback.error ? "red" : "green"}>
    <p>{feedback.text} {feedback.error && <a href="#network/daemon/logs">{tr("View daemon logs")}</a>}</p>
    {preview && log && <pre class="daemon-log" aria-label={tr("Recent daemon output")}>{log}</pre>}
  </div>;
}

export function DaemonOfflineBanner({ operator, locked, lifecycle }: {
  operator: boolean; locked: boolean; lifecycle: Lifecycle;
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
        <h2 id="daemon-banner-title">{heading}</h2>
        <p>{detail}</p>
      </div>
      <div class="inline-actions daemon-banner-actions">
        {operator && (!processActive || action === "start") && <button type="button" class="button primary"
          disabled={Boolean(action) || locked || daemon?.can_manage !== true}
          onClick={() => void run("start", { topology: "standby", enforce: false })}>
          <Play size={14} aria-hidden="true" />{action === "start" ? tr("Starting…") : tr("Start Engine (Standby)")}
        </button>}
        <a class="button" href="#network/daemon">{tr("Daemon Settings")}</a>
      </div>
    </div>
    {feedback?.error && <DaemonFeedback feedback={feedback} preview />}
  </section>;
}

export function DaemonControlPanel({ interfaces, status, operator, locked, lifecycle, showLogs }: {
  interfaces: Interface[]; status?: Status; operator: boolean; locked: boolean; lifecycle: Lifecycle; showLogs: boolean;
}) {
  const { daemon, action, feedback, error, loading, refresh, run } = lifecycle;
  const { confirm, dialog } = useConfirm(status?.instance_id);
  const logs = useRef<HTMLDivElement>(null);
  const [draft, setDraft] = useState<DaemonSpec | null>(null);
  const lastSpec: DaemonSpec = daemon?.last_spec ?? {
    profile: "dev", topology: "standby", out_if: "", in_if: "",
    xdp_mode: "auto", v5_mode: "macro-only", macro_engine: "r-plus", enforce: false,
  };

  const available = profiles.find(([profile]) => daemon?.binaries[profile] && daemon?.bpf_objects[profile]);
  const active = status?.active_topology;
  const spec = draft ?? {
    ...lastSpec,
    profile: daemon && available && (!daemon.binaries[lastSpec.profile] || !daemon.bpf_objects[lastSpec.profile]) ? available[0] : lastSpec.profile,
    ...(active ? {
      topology: active, out_if: status.out_if, in_if: status.in_if,
      v5_mode: status.v5_mode || lastSpec.v5_mode, macro_engine: status.macro_engine || lastSpec.macro_engine,
      enforce: status.running_mode ? status.running_mode === "enforce" : lastSpec.enforce,
    } : {}),
  };

  useEffect(() => {
    if (showLogs) logs.current?.focus();
  }, [showLogs]);

  const running = daemon?.running_process === true;
  const external = running && !daemon?.managed_by_webui;
  const writable = operator && !locked && !action && !external && !loading && !error && daemon?.can_manage === true;
  const state = action ? action === "stop" ? "stopping" : "starting" : daemon?.state;
  const buildAvailable = (profile: string) => Boolean(daemon?.binaries[profile] && daemon?.bpf_objects[profile]);
  const choices = selectableInterfaces(interfaces);
  const canSubmit = writable && buildAvailable(spec.profile) && validTopologySelection(spec, choices);
  const target = [topologyNames[spec.topology], topologyPath(spec)].filter(Boolean).join(" · ");
  const restartLabel = active && active !== spec.topology ? "Restart Daemon with New Topology" : "Restart Engine";

  function update<K extends keyof DaemonSpec>(key: K, value: DaemonSpec[K]) {
    setDraft({ ...spec, [key]: value });
  }

  return <div class="operational-page">
    {action && <p class="notice" data-tone="amber" role="status">
      {progress[action]}… {action === "stop" ? tr("Waiting for the process to exit.") : tr("Waiting for the control connection.")}
    </p>}
    <DaemonFeedback feedback={feedback} />
    {error && <Notice notice={{ text: error, error: true }} />}
    {operator && daemon && !daemon.can_manage && <p class="notice" data-tone="amber">{tr("Engine controls require WebUI to run with root privileges on the LAPIS host.")}</p>}

    {external && <p class="notice" data-tone="amber">{tr("This engine is externally managed. Use its service or launch command to change startup topology.")}</p>}
    <div class="daemon-columns">
      <Panel title={tr("Startup settings")} className="daemon-panel" icon={<Server size={17} aria-hidden="true" />}>
        <form class="form-stack panel-form daemon-form" onSubmit={event => {
          event.preventDefault();
          if (!canSubmit) return;
          if (running) {
            confirm({
              title: `Restart the daemon in ${target}?`,
              detail: "The engine detaches XDP during shutdown. Inspection pauses during the switch. Restarting discards the uncommitted policy draft.",
              label: restartLabel,
              run: () => { void run("restart", spec, status?.instance_id); },
            });
          } else {
            void run("start", spec);
          }
        }}>
          <fieldset disabled={!writable}>
            <legend>{tr("Build & Topology")}</legend>
            <div class="daemon-fields">
              <label>{tr("Engine build")}<select value={spec.profile} onChange={event => update("profile", event.currentTarget.value)}>
                  {profiles.map(([value, label]) => <option value={value} key={value}
                    disabled={Boolean(daemon) && !buildAvailable(value)}>{label}{daemon && !buildAvailable(value) ? " · Unavailable" : ""}</option>)}
                </select>
              </label>
              <TopologyFields spec={spec} interfaces={choices} onChange={setDraft} />
            </div>
            {spec.topology === "standby" && <p class="muted">{tr("Standby opens the control connection without attaching XDP.")}</p>}
            {daemon && !profiles.some(([profile]) => buildAvailable(profile)) &&
              <p class="muted">{tr("No complete LAPIS build is available on this host.")}</p>}
          </fieldset>

          <fieldset disabled={!writable}>
            <legend>{tr("Detection Pipeline")}</legend>
            <div class="daemon-fields">
              <label>{tr("Detection strategy")}<select value={spec.v5_mode} onChange={event => update("v5_mode", event.currentTarget.value)}>
                  <option value="macro-only">{tr("Aggregate detection only")}</option>
                  <option value="two-tier">{tr("Two-tier detection")}</option>
                  <option value="shadow">{tr("Two-tier shadow mode")}</option>
                </select>
              </label>
              <label>{tr("Aggregate detector")}<select value={spec.macro_engine} onChange={event => update("macro_engine", event.currentTarget.value)}>
                  <option value="r-plus">LAPIS R+</option>
                  <option value="hst">Half-Space Trees (HST)</option>
                  <option value="loda">LODA</option>
                </select>
              </label>
            </div>
          </fieldset>

          <fieldset disabled={!writable}>
            <legend>{tr("Runtime Mode")}</legend>
            <div class="daemon-fields">
              <label>{tr("Policy at startup")}<select value={spec.enforce ? "enforce" : "observe"} onChange={event => update("enforce", event.currentTarget.value === "enforce")}>
                  <option value="observe">{tr("Observe")}</option>
                  <option value="enforce">{tr("Enforce")}</option>
                </select>
              </label>
            </div>
            <p class="muted">{spec.enforce ? tr("Apply policy to traffic once XDP is attached.") : tr("Monitor traffic in Observe mode once XDP is attached.")}</p>
          </fieldset>
          <div class="inline-actions daemon-panel-actions">
            <button type="submit" class="button primary" disabled={!canSubmit}>
              {running ? <RotateCcw size={14} aria-hidden="true" /> : <Play size={14} aria-hidden="true" />}
              {action === "start" ? tr("Starting…") : action === "restart" ? tr("Restarting…") : running ? restartLabel : tr("Start Engine")}
            </button>
            {(running || action === "stop") && <button type="button" class="button danger" disabled={!writable} onClick={() => confirm({
              title: "Stop the LAPIS engine?",
              detail: "Stopping the engine detaches XDP and pauses traffic inspection and policy enforcement.",
              label: "Stop Engine",
              run: () => { void run("stop", {}, status?.instance_id); },
            })}><Power size={14} aria-hidden="true" />{action === "stop" ? tr("Stopping…") : tr("Stop Engine")}</button>}
          </div>
          {!operator && <p class="muted">{tr("Observer access is read-only.")}</p>}
        </form>
      </Panel>

      <div class="daemon-diagnostics">
        <Panel title={tr("Engine status")} className="daemon-panel" action={
          <Badge tone={state === "running" ? "green" : state === "failed" ? "red" : state && state !== "stopped" ? "amber" : "gray"} dot>
            {action === "restart" ? tr("Restarting") : state ? stateLabels[state] : loading ? tr("Checking") : tr("Unknown")}
          </Badge>
        }>
          <dl class="daemon-facts">
            <div><dt>{tr("Active topology")}</dt><dd><TopologyBadge status={status} /></dd></div>
            <div><dt>{tr("Process")}</dt><dd>{running ? [daemon?.pid && `PID ${daemon.pid}`, daemon?.managed_by_webui ? "WebUI-managed" : "External"].filter(Boolean).join(" · ") : daemon ? tr("Stopped") : "—"}</dd></div>
            <div><dt>{tr("Control socket")}</dt><dd>
              {daemon?.socket_ready ? tr("Responding") : daemon?.socket_exists ? tr("Unreachable") : daemon ? tr("Unavailable") : "—"}
              {daemon?.socket_path && <code>{daemon.socket_path}</code>}
            </dd></div>
            {Boolean(daemon?.cmdline.length) && <div><dt>{tr("Launch command")}</dt><dd><code>{daemon?.cmdline.join(" ")}</code></dd></div>}
          </dl>
        </Panel>

        <div id="network/daemon/logs" class="daemon-log-target" ref={logs} tabIndex={-1} aria-label={tr("Daemon logs")} role="region">
          <Panel title={tr("Daemon logs")} className="daemon-panel" icon={<Terminal size={17} aria-hidden="true" />} action={
            <button type="button" class="button" onClick={refresh} disabled={loading || Boolean(action)}>
              <RefreshCw size={14} aria-hidden="true" />{tr("Refresh")}</button>
          }>
            <p class="daemon-log-path mono">/run/lapis/lapisd-webui.log</p>
            {daemon?.log_tail.length
              ? <pre class="daemon-log" tabIndex={0} aria-label={tr("Recent daemon output")}>{daemon.log_tail.join("\n")}</pre>
              : <Empty>{tr("No output from WebUI-managed launches yet")}</Empty>}
          </Panel>
        </div>
      </div>
    </div>
    {dialog}
  </div>;
}
