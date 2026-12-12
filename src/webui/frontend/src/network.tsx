import { tr } from "./language";
import type { JSX, VNode } from "preact";
import { Activity, Cpu, EthernetPort, Fingerprint, Link, Network, Play, PlugZap, Radio, RotateCcw, Save } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { currentSearch, format, postDaemonStartupConfig, request, useQuery, type Interface, type KernelInfo, type ProbeStatus, type StartupConfig } from "./api";
import { DaemonControlPanel, DaemonFeedback, formatStartupConfigSummary, isStartupConfigPending, stateLabels, type useDaemonLifecycle } from "./daemon";
import type { InterfaceRate, Status } from "./dashboard";
import { DataTable, type DataTableColumn } from "./data_table";
import {
  PacketPathDiagram,
  TopologyFields,
  selectableInterfaces,
  topologyNames,
  topologyPath,
  validTopologySelection,
  type TopologySpec,
} from "./topology";
import { Badge, Empty, EmptyState, Notice, PageHeader, Panel, Tabs, useConfirm, useOperation, type Tone } from "./ui";

const engineViews = ["Daemon", "Kernel"] as const;
const networkViews = ["Interfaces", "Probes"] as const;

type NetworkSection = "network" | "engine";
type NetworkInitialTab = "interfaces" | "services" | "probes" | "kernel" | "daemon";

type NetworkProps = {
  route: string[];
  interfaces: Interface[];
  error: string;
  readAt: number | null;
  inventoryLoading: boolean;
  status?: Status;
  operator: boolean;
  isAdmin: boolean;
  locked: boolean;
  revision: number;
  onChange: () => void;
  lifecycle: ReturnType<typeof useDaemonLifecycle>;
  section?: NetworkSection;
  initialTab?: NetworkInitialTab;
};

type InterfaceRow = {
  item: Interface;
  name: string;
  up: boolean;
  down: boolean;
  degraded: boolean;
  state: string;
  cidr: string;
  mac: string;
  mtu: string;
  driver: string;
  attached: boolean | undefined;
  xdpTag: string;
  xdpTone: Tone;
  roleLabel: string;
  roleTone: Tone;
  rate?: InterfaceRate;
};

type LatencyServiceRow = {
  svc: string;
  status: string;
  sr_pct: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  max_ms: number | null;
  samples: string;
};

type LatencyResponse = {
  ok?: boolean;
  passive_samples?: string;
  passive_p50_ms?: number | null;
  passive_p95_ms?: number | null;
  passive_p99_ms?: number | null;
  passive_max_ms?: number | null;
  active_enabled?: boolean;
  active_interval_ms?: number | null;
  active_timeout_ms?: number | null;
  active_samples?: string;
  active_sr_pct?: number | null;
  active_p50_ms?: number | null;
  active_p95_ms?: number | null;
  active_p99_ms?: number | null;
  active_max_ms?: number | null;
  services?: LatencyServiceRow[];
};

type TcpObserverData = Record<string, unknown> & {
  available?: boolean;
  active?: boolean;
  sk_established_cnt?: string | number;
};

type V5StatusResponse = {
  ok?: boolean;
  tcp_observer?: TcpObserverData;
};

const intFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const nocTimeFmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function formatInt(raw?: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  return Number.isFinite(value) ? intFmt.format(Math.trunc(value)) : String(raw);
}

function formatNocTime(ms?: number | null): string {
  if (ms == null || !Number.isFinite(ms)) return "—";
  return nocTimeFmt.format(new Date(ms));
}

function formatMs(value?: number | null): string {
  if (value == null || !Number.isFinite(value)) return "—";
  return value >= 100 ? `${value.toFixed(0)}` : value >= 10 ? `${value.toFixed(1)}` : `${value.toFixed(2)}`;
}

function randomOperationId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), v => v.toString(16).padStart(2, "0")).join("");
}

function pctVar(pct: number | null | undefined): JSX.CSSProperties {
  const clamped = pct == null || !Number.isFinite(pct) ? 0 : Math.max(0, Math.min(100, pct));
  return { "--pct": `${clamped.toFixed(1)}%` } as JSX.CSSProperties;
}

function formatMbps(value?: number | null): string {
  return value == null || !Number.isFinite(value) ? "0 Mbps" : `${format(value / 1_000_000)} Mbps`;
}

function formatDirectionalRate(rate?: InterfaceRate): string {
  if (!rate || (rate.rx_bps == null && rate.tx_bps == null)) {
    return tr("Unavailable");
  }
  const rx = rate.rx_bps ?? 0;
  const tx = rate.tx_bps ?? 0;
  if (rx === 0 && tx === 0) {
    return "0 pps (0 Mbps / 0 Mbps)";
  }
  return `${formatMbps(rx)} / ${formatMbps(tx)}`;
}

function ProtectedServicesProbePanel({
  status,
  operator,
  locked,
  revision,
  onChange,
  sectionRef,
}: {
  status?: Status;
  operator: boolean;
  locked: boolean;
  revision: number;
  onChange: () => void;
  sectionRef?: { current: HTMLDivElement | null };
}) {
  const running = status?.running === true;
  const instance = status?.instance_id;
  const probe = useQuery<ProbeStatus>("probe", { enabled: running, interval: 10000, revision });
  const latency = useQuery<LatencyResponse>("latency", { enabled: running, interval: 10000, revision });
  const actions = useOperation(onChange);
  const [intervalInput, setIntervalInput] = useState("5000");
  const [timeoutInput, setTimeoutInput] = useState("1000");
  const [dirty, setDirty] = useState(false);

  const probeData = probe.data;
  const latencyData = latency.data;
  const probeEnabled = probeData?.enabled === true || latencyData?.active_enabled === true;

  useEffect(() => {
    if (!dirty) {
      const pIv = Number(probeData?.interval_ms ?? 0);
      const lIv = Number(latencyData?.active_interval_ms ?? 0);
      const iv = Number.isFinite(pIv) && pIv > 0 ? pIv : (Number.isFinite(lIv) && lIv > 0 ? lIv : null);
      const pTo = Number(probeData?.timeout_ms ?? 0);
      const lTo = Number(latencyData?.active_timeout_ms ?? 0);
      const to = Number.isFinite(pTo) && pTo > 0 ? pTo : (Number.isFinite(lTo) && lTo > 0 ? lTo : null);
      if (iv !== null) {
        setIntervalInput(String(iv));
      }
      if (to !== null) {
        setTimeoutInput(String(to));
      }
    }
  }, [probeData, latencyData, dirty]);

  const parsedInterval = Number(intervalInput.trim());
  const parsedTimeout = Number(timeoutInput.trim());
  const clampedInterval = Math.max(1000, Math.min(60000, Number.isFinite(parsedInterval) && parsedInterval > 0 ? Math.round(parsedInterval) : 5000));
  const clampedTimeout = Math.max(200, Math.min(5000, Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? Math.round(parsedTimeout) : 1500));
  const canWrite = operator && !locked && running && Boolean(instance) && !actions.busy;

  function submitProbe(enable: boolean) {
    if (!canWrite || !instance) return;
    const args: Record<string, unknown> = enable
      ? { enabled: true, interval_ms: clampedInterval, timeout_ms: clampedTimeout }
      : { enabled: false };
    void actions.run(
      () => request("net/probe", { instance, body: args }),
      enable ? "Active service probe enabled." : "Active service probe disabled.",
    ).then(ok => {
      if (ok) {
        setDirty(false);
        probe.reload();
        latency.reload();
      }
    });
  }

  const probeCliCommands = [
    "net probe status",
    `net probe enable --interval ${clampedInterval} --timeout ${clampedTimeout}`,
    "net probe disable",
    "inspect latency",
  ];

  const serviceRows = useMemo<LatencyServiceRow[]>(
    () => (Array.isArray(latencyData?.services) ? latencyData.services : []),
    [latencyData],
  );

  const serviceColumns: DataTableColumn<LatencyServiceRow>[] = useMemo(() => [
    {
      key: "svc",
      label: "Service",
      className: "mono",
      sortValue: r => r.svc,
      copyValue: r => r.svc,
      render: r => <span class="mono">{r.svc}</span>,
    },
    {
      key: "status",
      label: "Status",
      sortValue: r => r.status,
      render: r => {
        const st = r.status.toUpperCase();
        const up = st === "UP" || st === "OK";
        const down = st === "DOWN";
        const unverified = st === "UNVERIFIED" || st === "NO_REPLY";
        return (
          <Badge tone={up ? "green" : down ? "red" : "gray"} dot>
            {unverified ? "NO REPLY" : st}
          </Badge>
        );
      },
    },
    {
      key: "sr_pct",
      label: "Success Rate %",
      align: "right",
      className: "mono tabular-nums",
      headerClassName: "text-right!",
      sortValue: r => r.sr_pct ?? -1,
      render: r => {
        const st = r.status.toUpperCase();
        if (st === "UNVERIFIED" || st === "NO_REPLY") return "—";
        return r.sr_pct != null && Number.isFinite(r.sr_pct) ? `${r.sr_pct.toFixed(1)}%` : "—";
      },
    },
    {
      key: "quantiles",
      label: "p50 / p95 / p99 ms",
      align: "right",
      className: "mono tabular-nums",
      headerClassName: "text-right!",
      sortValue: r => r.p95_ms ?? -1,
      render: r => {
        const st = r.status.toUpperCase();
        if (st === "UNVERIFIED" || st === "NO_REPLY") return "—";
        return `${formatMs(r.p50_ms)} / ${formatMs(r.p95_ms)} / ${formatMs(r.p99_ms)} ms`;
      },
    },
    {
      key: "samples",
      label: "Samples",
      align: "right",
      className: "mono tabular-nums",
      headerClassName: "text-right!",
      sortValue: r => Number(r.samples) || 0,
      render: r => formatInt(r.samples),
    },
  ], []);

  const overallSr = probeData?.overall_sr_pct ?? latencyData?.active_sr_pct;
  const probeIv = Number(probeData?.interval_ms ?? 0);
  const latIv = Number(latencyData?.active_interval_ms ?? 0);
  const effectiveInterval = Number.isFinite(probeIv) && probeIv > 0 ? probeIv : (Number.isFinite(latIv) && latIv > 0 ? latIv : null);
  const probeTo = Number(probeData?.timeout_ms ?? 0);
  const latTo = Number(latencyData?.active_timeout_ms ?? 0);
  const effectiveTimeout = Number.isFinite(probeTo) && probeTo > 0 ? probeTo : (Number.isFinite(latTo) && latTo > 0 ? latTo : null);
  const probedCount = serviceRows.length > 0
    ? serviceRows.length
    : Array.isArray(probeData?.services)
      ? probeData.services.length
      : typeof probeData?.services === "number"
        ? probeData.services
        : null;

  return (
    <div ref={sectionRef} tabIndex={-1} class="daemon-log-target">
      <Panel
        title={tr("Protected Services & Active Probe")}
        subtitle={tr("Global active probe schedule and per-service health & latency telemetry")}
        icon={<Activity size={16} aria-hidden="true" />}
        action={
          <Badge tone={!running ? "gray" : probeEnabled ? "green" : "gray"} dot>
            {!running ? tr("Offline") : probeEnabled ? tr("Enabled") : tr("Disabled")}
          </Badge>
        }
      >
        <div class="panel-form form-stack">
                {!running ? (
            <Empty>{tr("Daemon is offline. Start the engine to inspect protected service health or configure active probing.")}</Empty>
          ) : probe.error && !probeData && latency.error && !latencyData ? (
            <p class="muted m-0">{probe.error === "unknown" ? tr("Active service probe is disabled or not yet configured.") : probe.error}</p>
          ) : (
            <>
              <section class="kpi-strip" aria-label={tr("Active probe summary")}>
                <div class="kpi-cell">
                  <span class="kpi-label">{tr("Active probe")}</span>
                  <strong class={`kpi-value ${probeEnabled ? "text-[var(--ok)]" : "muted"}`}>
                    {probeEnabled ? tr("Enabled") : tr("Disabled")}
                  </strong>
                  <span class="kpi-sub">{probeData?.freshness ? String(probeData.freshness) : (probeEnabled ? tr("Polling services") : tr("Standby"))}</span>
                </div>
                <div class="kpi-cell">
                  <span class="kpi-label">{tr("Success rate")}</span>
                  <strong class="kpi-value mono tabular-nums">
                    {probeEnabled && overallSr != null && Number.isFinite(overallSr) ? `${overallSr.toFixed(1)}%` : "—"}
                  </strong>
                  <span class="kpi-sub">{tr("Overall availability")}</span>
                </div>
                <div class="kpi-cell">
                  <span class="kpi-label">{tr("Interval / Timeout")}</span>
                  <strong class="kpi-value mono tabular-nums">
                    {effectiveInterval != null ? `${formatInt(effectiveInterval)}ms` : "—"} / {effectiveTimeout != null ? `${formatInt(effectiveTimeout)}ms` : "—"}
                  </strong>
                  <span class="kpi-sub">{tr("Probe schedule")}</span>
                </div>
                <div class="kpi-cell">
                  <span class="kpi-label">{tr("Probed services")}</span>
                  <strong class="kpi-value mono tabular-nums">{probedCount != null ? formatInt(probedCount) : "0"}</strong>
                  <span class="kpi-sub">{tr("Registered endpoints")}</span>
                </div>
                <div class="kpi-cell">
                  <span class="kpi-label">{tr("Active samples")}</span>
                  <strong class="kpi-value mono tabular-nums">
                    {latencyData?.active_samples != null ? formatInt(latencyData.active_samples) : "0"}
                  </strong>
                  <span class="kpi-sub">{tr("Recorded checks")}</span>
                </div>
              </section>

              {operator ? (
                <div class="probe-control-bar">
                  <div class="probe-control-fields">
                    <label>
                      {tr("Interval (ms)")}
                      <input
                        type="number"
                        min={1000}
                        max={60000}
                        step={100}
                        value={intervalInput}
                        disabled={!canWrite}
                        onInput={e => { setIntervalInput(e.currentTarget.value); setDirty(true); }}
                      />
                    </label>
                    <label>
                      {tr("Timeout (ms)")}
                      <input
                        type="number"
                        min={200}
                        max={5000}
                        step={50}
                        value={timeoutInput}
                        disabled={!canWrite}
                        onInput={e => { setTimeoutInput(e.currentTarget.value); setDirty(true); }}
                      />
                    </label>
                  </div>
                  <div class="inline-actions">
                    <button type="button" class="button primary sm" disabled={!canWrite} onClick={() => submitProbe(true)}>
                      {probeEnabled ? tr("Update probe") : tr("Enable probe")}
                    </button>
                    <button type="button" class="button danger sm" disabled={!canWrite || !probeEnabled} onClick={() => submitProbe(false)}>
                      {tr("Disable probe")}
                    </button>
                  </div>
                </div>
              ) : (
                <p class="muted m-0">{tr("Observer access is read-only.")}</p>
              )}

              <div class="form-stack">
                <div class="flex items-center justify-between gap-2">
                  <strong class="text-[12px]">{tr("Per-service probe health")}</strong>
                  <span class="muted mono tabular-nums text-[11px]">
                    {formatInt(serviceRows.length)} {serviceRows.length === 1 ? tr("service") : tr("services")}
                    {latency.readAt ? ` · ${formatNocTime(latency.readAt)}` : ""}
                  </span>
                </div>
                {latency.error && !latencyData ? (
                  <p class="muted m-0">{latency.error}</p>
                ) : (
                  <DataTable
                    rows={serviceRows}
                    columns={serviceColumns}
                    rowKey={r => r.svc}
                    compact
                    searchable={serviceRows.length > 5}
                    searchKeys={["svc", "status"]}
                    searchPlaceholder="Search service endpoint…"
                    defaultSortKey="svc"
                    defaultPageSize={10}
                    emptyText="No service probe telemetry"
                    empty={serviceRows.length === 0 ? (
                      <EmptyState
                        illustration="network-probe"
                        variant={probeEnabled ? "neutral" : "observe-clear"}
                        title={probeEnabled ? "No protected services reported yet" : "Active probing is disabled"}
                        description={probeEnabled
                          ? "Register protected endpoints under Policy Services so active probes measure per-service UP/DOWN status and RTT."
                          : "Enable active probing above to measure per-service reachability, success rate, and active RTT percentiles."}
                        primaryAction={probeEnabled
                          ? { label: "Manage Services in Policy", href: "#policy/services" }
                          : { label: "Configure Services", href: "#policy/services" }}
                      />
                    ) : undefined}
                  />
                )}
              </div>
            </>
          )}
        </div>
      </Panel>
    </div>
  );
}

function AttachmentPanel({
  interfaces,
  status,
  operator,
  isAdmin,
  locked,
  onChange,
  lifecycle,
  inventoryLoading,
  draft,
  setDraft,
  rates,
  attachmentRef,
}: Omit<NetworkProps, "route" | "error" | "readAt" | "section" | "initialTab" | "revision"> & {
  draft: TopologySpec | null;
  setDraft: (next: TopologySpec | null) => void;
  rates?: Record<string, InterfaceRate>;
  attachmentRef: { current: HTMLDivElement | null };
}) {
  const [strictOffload, setStrictOffload] = useState(false);
  const startupQuery = useQuery<StartupConfig>("daemon/startup-config", {
    enabled: status?.running === true || isAdmin,
    interval: 10000,
  });

  // Reset local draft whenever daemon identity or active topology changes (e.g. via CLI or lifecycle).
  useEffect(() => {
    setDraft(null);
    setStrictOffload(false);
    startupQuery.reload();
  }, [status?.instance_id, status?.active_topology, status?.out_if, status?.in_if, status?.xdp_policy]);

  const choices = selectableInterfaces(interfaces);
  const spec = draft ?? {
    topology: status?.active_topology ?? "standby",
    out_if: status?.out_if ?? "",
    in_if: status?.in_if ?? "",
    xdp_mode: status?.xdp_policy ?? "auto",
  };
  const { action, daemon, feedback, loading, error: daemonError, clearFeedback, setFeedbackPaused } = lifecycle;
  const actions = useOperation(onChange);
  const instance = status?.instance_id;
  const { confirm, dialog } = useConfirm(instance);
  const active = status?.active_topology;
  const startupTopology = status?.topology;
  const connected = status?.running === true;
  const attached = status?.attached === true || status?.health === "degraded";
  const fieldsReady = operator && !locked && !actions.busy && !action && !inventoryLoading;
  const writable = fieldsReady && !loading && !daemonError && connected && Boolean(instance);
  const topologyChanged = Boolean(startupTopology) && spec.topology !== "standby" && spec.topology !== startupTopology;
  const modeConflict = Boolean(status?.xdp_policy) &&
    status?.xdp_policy !== "auto" && spec.xdp_mode !== status?.xdp_policy;
  const needsHostConfig = connected && spec.topology !== "standby" && (topologyChanged || modeConflict);
  const sameTopologyReattach = connected && spec.topology !== "standby" && attached && !needsHostConfig;
  const modeMatches = (status?.xdp_policy ?? "auto") === spec.xdp_mode || (spec.xdp_mode === status?.xdp_out &&
    (spec.topology === "host" || spec.xdp_mode === status.xdp_in));
  const samePath = status?.attached === true && status.health !== "degraded" && active === spec.topology &&
    spec.out_if === status.out_if && spec.in_if === status.in_if && modeMatches;
  const canDetach = isAdmin && attached;
  const alreadyStandby = active === "standby" && !attached;
  const validSelection = validTopologySelection(spec, choices);
  const canApply = writable && validSelection && !samePath && !needsHostConfig &&
    (spec.topology === "standby" ? canDetach : (!sameTopologyReattach || isAdmin));
  const label = spec.topology === "standby"
    ? (alreadyStandby ? "Standby active" : "Detach to Standby")
    : sameTopologyReattach
      ? "Detach & Re-attach XDP"
      : "Attach XDP";
  const startupCfg = startupQuery.data;
  const canSaveStartup = isAdmin && fieldsReady && startupCfg?.writable === true;
  const pendingStartup = isStartupConfigPending(startupCfg, status);
  const startupChanged = Boolean(draft) && (!startupCfg?.exists || startupCfg.topology !== spec.topology ||
    startupCfg.out_if !== spec.out_if || startupCfg.in_if !== spec.in_if || startupCfg.xdp_mode !== spec.xdp_mode);

  function saveStartup(restart: boolean, selected: TopologySpec = spec) {
    if (!canSaveStartup || !validTopologySelection(selected, choices)) return;
    const target = [topologyNames[selected.topology], topologyPath(selected)].filter(Boolean).join(" · ");
    const xdpMode: "auto" | "native" | "generic" = selected.xdp_mode === "native" || selected.xdp_mode === "generic" ? selected.xdp_mode : "auto";
    const payload = {
      topology: selected.topology,
      out_if: selected.out_if,
      in_if: selected.in_if,
      xdp_mode: xdpMode,
      restart,
    };
    if (restart) {
      confirm({
        title: `Save ${target} and restart the LAPIS engine?`,
        detail: `LAPIS will activate ${target} (XDP mode: ${selected.xdp_mode}) by restarting the engine. Inspection pauses and you may lose access if your session uses this path.`,
        label: "Save & Restart Engine",
        run: () => {
          void lifecycle.saveStartupAndRestart(payload, instance).then(ok => {
            startupQuery.reload();
            if (ok) {
              setDraft(null);
              setStrictOffload(false);
            }
          });
        },
      });
    } else {
      void actions.run(
        () => postDaemonStartupConfig(payload),
        "Startup configuration saved. Restart the engine to apply.",
      ).then(result => {
        if (result) {
          startupQuery.reload();
          setDraft(null);
          setStrictOffload(false);
        }
      });
    }
  }

  function apply(event: SubmitEvent) {
    event.preventDefault();
    if (!canApply || !connected || needsHostConfig) return;
    const target = [topologyNames[spec.topology], topologyPath(spec)].filter(Boolean).join(" · ");
    if (spec.topology === "standby") {
      confirm({
        title: "Detach XDP and enter Standby?",
        detail: "Traffic inspection and policy enforcement stop on the current packet path. The daemon stays available for configuration.",
        label,
        run: () => {
          void actions.run(() => request("detach", { instance, body: {} }), "Detach accepted. Checking the effective path.")
            .then(result => { if (result) { setDraft(null); setStrictOffload(false); } });
        },
      });
    } else if (sameTopologyReattach) {
      const currentPath = status ? topologyPath({
        topology: status.active_topology ?? spec.topology,
        out_if: status.out_if ?? "",
        in_if: status.in_if ?? "",
      }) : "";
      confirm({
        title: `Switch XDP packet path to ${target}?`,
        detail: `LAPIS will detach XDP${currentPath ? ` from ${currentPath}` : ""} and immediately attach ${target} (XDP mode: ${spec.xdp_mode}${strictOffload ? ", strict offload preflight" : ""}). Inspection pauses briefly during the switch.`,
        label,
        run: () => {
          void actions.run(async () => {
            await request("detach", { instance, body: {} });
            return request<{ native_fallback?: boolean }>("attach", {
              instance,
              body: {
                out: spec.out_if,
                in: spec.in_if,
                mode: spec.xdp_mode,
                topology: spec.topology,
                ...(strictOffload ? { strict_offload: true } : {}),
              },
            });
          }, result => result.native_fallback
            ? "Switched packet path with Generic XDP fallback. Checking the effective path."
            : "Packet path switched. Checking the effective path.")
            .then(result => { if (result) { setDraft(null); setStrictOffload(false); } });
        },
      });
    } else {
      confirm({
        title: `Attach XDP in ${target}?`,
        detail: `XDP mode: ${spec.xdp_mode}${strictOffload ? " (strict offload preflight enabled)" : ""}. LAPIS starts inspecting traffic on this path.`,
        label,
        run: () => {
          void actions.run(() => request<{ native_fallback?: boolean }>("attach", {
            instance,
            body: {
              out: spec.out_if,
              in: spec.in_if,
              mode: spec.xdp_mode,
              topology: spec.topology,
              ...(strictOffload ? { strict_offload: true } : {}),
            },
          }), result => result.native_fallback ? "Generic XDP fallback reported. Checking the effective path." : "Attach accepted. Checking the effective path.")
            .then(result => { if (result) { setDraft(null); setStrictOffload(false); } });
        },
      });
    }
  }

  const outRate = status?.out_if ? rates?.[status.out_if] : undefined;
  const inRate = status?.in_if ? rates?.[status.in_if] : undefined;

  return <div ref={attachmentRef} tabIndex={-1} class="form-stack daemon-log-target">
    <DaemonFeedback feedback={feedback} onDismiss={lifecycle.feedbackDismissible ? clearFeedback : undefined} onPauseChange={setFeedbackPaused} />
    {action && <p class="notice" data-tone="amber" role="status">{tr("Applying daemon settings…")}</p>}
    <div class="two-panels">
      <Panel title={tr("Packet path & XDP attachment")} icon={<PlugZap size={16} aria-hidden="true" />}>
        <form class="form-stack panel-form" onSubmit={apply}>
          <fieldset class="form-stack attachment-fields" disabled={!writable && !canSaveStartup}>
            <TopologyFields spec={spec} interfaces={choices} onChange={next => { actions.clear(); setDraft(next); }} />
            {spec.topology !== "standby" && connected && !needsHostConfig && !samePath && (
              <label class="checkbox-row">
                <input type="checkbox" checked={strictOffload} onChange={event => setStrictOffload(event.currentTarget.checked)} />
                <span>{tr("Strict offload preflight (--strict-offload)")}</span>
              </label>
            )}
          </fieldset>
          {startupCfg?.exists && (
            <div class="host-config-callout host-config-callout-compact" data-pending={pendingStartup ? "true" : "false"} role="status">
              <div class="host-config-callout-head">
                <Badge tone={pendingStartup ? "amber" : "gray"} dot>
                  {tr(pendingStartup ? "Saved startup config pending restart" : "Saved startup config")}
                </Badge>
                <span class="mono text-[12px] text-[var(--text-primary)]">{formatStartupConfigSummary(startupCfg)}</span>
              </div>
              {pendingStartup && isAdmin && !startupChanged && (
                <button type="button" class="button sm shrink-0" disabled={!canSaveStartup || !validTopologySelection(startupCfg, choices)}
                  onClick={() => saveStartup(true, startupCfg)}>{tr("Restart with Saved Topology")}</button>
              )}
            </div>
          )}
          {isAdmin && startupCfg?.error && <Notice notice={{ text: startupCfg.error, error: true }} />}
          {(needsHostConfig || startupChanged) && !isAdmin &&
            <p class="muted m-0">{tr("Changing startup topology requires Admin role.")}</p>}
          <div class="inline-actions" style={{ alignItems: "center" }}>
            {startupChanged && canSaveStartup && (
              <>
                <button type="button" class="button primary" disabled={!validSelection} onClick={() => saveStartup(true)}>
                  <RotateCcw size={13} aria-hidden="true" />{tr("Save & Restart Engine")}
                </button>
                <button type="button" class="button" disabled={!validSelection} onClick={() => saveStartup(false)}>
                  <Save size={13} aria-hidden="true" />{tr("Save for Next Restart")}
                </button>
              </>
            )}
            {!connected ? <Badge tone="gray" dot>{tr("Daemon offline")}</Badge>
              : samePath && !needsHostConfig ? <Badge tone="green" dot>{tr("Topology active")}</Badge>
              : !needsHostConfig && <button type="submit" class="button" disabled={!canApply}>{tr(label)}</button>}
            {draft && <button type="button" class="button" disabled={actions.busy || Boolean(action)} onClick={() => { setDraft(null); setStrictOffload(false); }}>{tr("Reset selection")}</button>}
          </div>
          {operator && connected && !needsHostConfig && spec.topology === "standby" && attached && !canDetach &&
            <p class="muted m-0">{tr("Detaching XDP requires Admin role.")}</p>}
          {operator && connected && sameTopologyReattach && !isAdmin &&
            <p class="muted m-0">{tr("Switching interfaces while XDP is attached requires Admin role.")}</p>}
          {!operator && <p class="muted m-0">{tr("Observer access is read-only.")}</p>}
        </form>
      </Panel>
      <Panel title={tr("Active packet path")} icon={<Link size={16} aria-hidden="true" />}
        action={
          <Badge tone={status?.health === "degraded" ? "amber" : status?.attached === true ? "green" : "gray"} dot>
            {status?.health === "degraded" ? tr("Degraded")
              : status?.attached === true ? tr("Attached")
              : status?.attached === false ? tr("Detached") : tr("Unknown")}
          </Badge>
        }>
        <PacketPathDiagram
          topology={active}
          outIf={status?.out_if}
          inIf={status?.in_if}
          xdpMode={status?.xdp_out || status?.xdp_policy}
          health={status?.health}
          label="Active packet path"
        />
        <dl class="review-facts panel-form network-path-facts">
          {active === "host" && <>
            <div><dt>{tr("Host interface")}</dt><dd class="mono">{status?.out_if || "—"}</dd></div>
            <div><dt>{tr("Host XDP")}</dt><dd class="mono">{status?.xdp_out || "—"}</dd></div>
            <div><dt>RX / TX</dt><dd class="mono tabular-nums">{formatDirectionalRate(outRate)}</dd></div>
          </>}
          {active === "inline" && <>
            <div><dt>{tr("Outside (OUT / Ingress)")}</dt><dd class="mono">{status?.out_if || "—"} · {status?.xdp_out || "—"}</dd></div>
            <div><dt>{tr("Outside RX / TX")}</dt><dd class="mono tabular-nums">{formatDirectionalRate(outRate)}</dd></div>
            <div><dt>{tr("Inside (IN / Egress)")}</dt><dd class="mono">{status?.in_if || "—"} · {status?.xdp_in || "—"}</dd></div>
            <div><dt>{tr("Inside RX / TX")}</dt><dd class="mono tabular-nums">{formatDirectionalRate(inRate)}</dd></div>
          </>}
          {active === "standby" && status?.topology &&
            <div><dt>{tr("Configured topology")}</dt><dd>{topologyNames[status.topology]}</dd></div>}
          <div><dt>{tr("Daemon process")}</dt><dd>{daemon?.running_process === true ? tr("Running") : daemon?.running_process === false ? tr("Stopped") : tr("Unknown")}</dd></div>
          <div><dt>{tr("Control socket")}</dt><dd>{daemon?.socket_ready ? tr("Responding") : daemon ? tr("Unavailable") : tr("Unknown")}</dd></div>
          {status?.health === "degraded" && status.health_reason && status.health_reason !== "none" &&
            <div><dt>{tr("Reason")}</dt><dd>{status.health_reason.replaceAll("_", " ")}</dd></div>}
        </dl>
      </Panel>
    </div>
    {dialog}
  </div>;
}

function formatBytes(raw?: string | number) {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  if (!Number.isFinite(value)) return String(raw);
  const formattedRaw = intFmt.format(Math.trunc(value));
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(2)} MiB (${formattedRaw} B)`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KiB (${formattedRaw} B)`;
  return `${formattedRaw} B`;
}

function formatCapability(value: unknown): string {
  if (value === undefined || value === null) return "—";
  if (Array.isArray(value)) {
    return value.map(item => {
      if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        if (typeof obj.name === "string" && obj.entries !== undefined && obj.max_entries !== undefined) {
          return `${obj.name} (${String(obj.entries)}/${String(obj.max_entries)})`;
        }
        return formatCapability(item);
      }
      return String(item);
    }).join(", ") || "—";
  }
  if (typeof value === "object") {
    return Object.entries(value as Record<string, unknown>)
      .map(([k, v]) => `${k}=${String(v)}`)
      .join(", ") || "—";
  }
  return String(value);
}

function formatBytesCompact(raw?: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  if (!Number.isFinite(value)) return String(raw);
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(2)} MiB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${intFmt.format(Math.trunc(value))} B`;
}

function formatMonoNs(raw?: unknown): string {
  if (raw === undefined || raw === null || raw === "") return "—";
  const value = Number(raw);
  if (!Number.isFinite(value)) return String(raw);
  if (value === 0) return "0 s";
  if (Math.abs(value) >= 1_000_000_000) {
    return `${(value / 1_000_000_000).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })} s`;
  }
  return `${intFmt.format(Math.trunc(value))} ns`;
}

function monoNsTitle(raw?: unknown): string | undefined {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const value = Number(raw);
  return Number.isFinite(value) ? `${intFmt.format(Math.trunc(value))} ns` : String(raw);
}

function humanizeFieldLabel(key: string): string {
  const acronyms = new Set(["abi", "bpf", "xdp", "id", "ns", "ms", "ip", "ipv4", "ipv6", "mac", "mtu", "nic", "cpu", "rx", "tx", "ops", "tcp", "syn", "ack", "rst", "rtt"]);
  return key
    .split("_")
    .filter(Boolean)
    .map((word, index) => {
      const lower = word.toLowerCase();
      if (acronyms.has(lower)) return lower.toUpperCase();
      return index === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
    })
    .join(" ");
}

function TcpObserverCard({ revision, running, dragHandle }: { revision: number; running: boolean; dragHandle?: VNode }) {
  const v5 = useQuery<V5StatusResponse>("v5", { enabled: running, interval: 10000, revision });
  const obs = v5.data?.tcp_observer;
  const available = obs?.available === true;
  const latency = useQuery<LatencyResponse>("latency", { enabled: running && available, interval: 10000, revision });
  if (!running) return null;
  const active = obs?.active === true;
  const isChecking = !obs && v5.loading;
  const statusTone: Tone = isChecking ? "gray" : (!obs || !available) ? "amber" : active ? "green" : "gray";
  const statusLabel = isChecking
    ? tr("Checking")
    : (!obs || !available)
      ? tr("Unavailable")
      : active
        ? tr("Active")
        : tr("Inactive");

  const knownKeys = new Set(["available", "active", "sk_established_cnt"]);
  const extraMetrics = obs
    ? Object.entries(obs).filter(([k, v]) => !knownKeys.has(k) && v !== undefined && v !== null)
    : [];

  const passiveSamples = latency.data?.passive_samples;
  const hasPassiveRtt =
    latency.data?.passive_p50_ms != null ||
    latency.data?.passive_p95_ms != null ||
    latency.data?.passive_p99_ms != null;

  return (
    <Panel
      title={tr("TCP Observer")}
      subtitle={tr("cgroup sock_ops flow tracking and passive RTT telemetry")}
      icon={<Radio size={16} aria-hidden="true" />}
      dragHandle={dragHandle}
      action={
        <div class="inline-actions">
          <Badge tone={statusTone} dot>{statusLabel}</Badge>
        </div>
      }
    >
      {v5.error && !obs ? (
        <Empty>{v5.error}</Empty>
      ) : isChecking ? (
        <Empty>{tr("Reading TCP observer metrics…")}</Empty>
      ) : (!obs || !available) ? (
        <Empty>{tr("TCP sock_ops observer is unavailable on this kernel or daemon configuration.")}</Empty>
      ) : (
        <dl class="review-facts panel-form">
          <div>
            <dt>{tr("Observer state")}</dt>
            <dd>
              <Badge tone={active ? "green" : "gray"} dot>
                {active ? tr("Attached (sock_ops)") : tr("Standby")}
              </Badge>
            </dd>
          </div>
          <div>
            <dt>{tr("Established TCP flows")}</dt>
            <dd class="mono tabular-nums">{formatInt(obs.sk_established_cnt)}</dd>
          </div>
          <div>
            <dt>{tr("Passive RTT samples")}</dt>
            <dd class="mono tabular-nums">{passiveSamples != null ? formatInt(passiveSamples) : "—"}</dd>
          </div>
          <div>
            <dt>{tr("Passive RTT (p50 / p95 / p99)")}</dt>
            <dd class="mono tabular-nums">
              {hasPassiveRtt && Number(passiveSamples ?? 0) > 0
                ? `${formatMs(latency.data?.passive_p50_ms)} / ${formatMs(latency.data?.passive_p95_ms)} / ${formatMs(latency.data?.passive_p99_ms)} ms`
                : "—"}
            </dd>
          </div>
          {extraMetrics.map(([key, value]) => (
            <div key={key}>
              <dt>{humanizeFieldLabel(key)}</dt>
              <dd class="mono tabular-nums break-word">
                {typeof value === "number" || (typeof value === "string" && /^\d+$/.test(value))
                  ? formatInt(value)
                  : formatCapability(value)}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </Panel>
  );
}

function IdentityCard({ revision, running, status, dragHandle }: { revision: number; running: boolean; status?: Status; dragHandle?: VNode }) {
  const identity = useQuery<Record<string, unknown> | string>("identity", { enabled: running, interval: 30000, revision });
  if (!running) return null;
  const raw = identity.data;
  const info = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : null;
  const unavailableMessage = tr("Daemon identity metadata is unavailable on this instance.");
  const isUnknownError = Boolean(identity.error && identity.error.trim().toLowerCase() === "unknown");
  const isUnknownPayload =
    (typeof raw === "string" && raw.trim().toLowerCase() === "unknown") ||
    (info !== null && (
      String(info.error ?? "").trim().toLowerCase() === "unknown" ||
      (info.ok === false && !info.instance_id && !info.boot_id) ||
      (String(info.instance_id ?? "").trim().toLowerCase() === "unknown" && !info.boot_id)
    ));
  const statusExt = status as (Status & { mode?: string; abi_version?: string | number }) | undefined;
  const fallbackInstanceId = statusExt?.instance_id ? String(statusExt.instance_id) : "";
  const fallbackMode = statusExt?.mode || statusExt?.running_mode || statusExt?.v5_mode || "";
  const fallbackAbi = statusExt?.abi_version != null && String(statusExt.abi_version).trim() !== ""
    ? String(statusExt.abi_version)
    : statusExt?.abi
      ? String(statusExt.abi)
      : "";
  const hasStatusFallback = Boolean(fallbackInstanceId || fallbackMode || fallbackAbi);
  const identityUnavailable = Boolean((identity.error && !info) || isUnknownPayload);
  const known = new Set(["ok", "error", "abi", "abi_version", "instance_id", "boot_id", "direction_counters"]);
  const extra = info ? Object.entries(info).filter(([k, v]) => !known.has(k) && v !== undefined && v !== null) : [];
  return <Panel title={tr("Daemon identity")} icon={<Fingerprint size={16} aria-hidden="true" />} dragHandle={dragHandle}>
    {identityUnavailable && hasStatusFallback ? (
      <dl class="review-facts panel-form">
        <div><dt>{tr("Instance ID")}</dt><dd class="mono break-word">{fallbackInstanceId || "—"}</dd></div>
        <div><dt>{tr("Mode")}</dt><dd class="mono">{fallbackMode || "—"}</dd></div>
        <div><dt>{tr("ABI version")}</dt><dd class="mono">{fallbackAbi || "—"}</dd></div>
      </dl>
    ) : identity.error && !info ? (
      <Empty>{isUnknownError ? unavailableMessage : identity.error}</Empty>
    ) : isUnknownPayload ? (
      <Empty>{unavailableMessage}</Empty>
    ) : !info ? (
      <Empty>{tr("Reading daemon identity…")}</Empty>
    ) : (
      <dl class="review-facts panel-form">
        <div><dt>{tr("Instance ID")}</dt><dd class="mono break-word">{info.instance_id ? String(info.instance_id) : (fallbackInstanceId || "—")}</dd></div>
        <div><dt>{tr("Boot ID")}</dt><dd class="mono break-word">{info.boot_id ? String(info.boot_id) : "—"}</dd></div>
        <div><dt>{tr("Direction counters")}</dt><dd>{typeof info.direction_counters === "boolean" ? (info.direction_counters ? tr("Supported") : tr("Unavailable")) : "—"}</dd></div>
        {extra.map(([key, value]) => <div key={key}>
          <dt>{humanizeFieldLabel(key)}</dt>
          <dd class="mono break-word">{formatCapability(value)}</dd>
        </div>)}
      </dl>
    )}
  </Panel>;
}

export function KernelPanel({ revision, running, status, tabsBar, panelProps }: { revision: number; running: boolean; status?: Status; tabsBar?: VNode; panelProps?: { id?: string; role?: "tabpanel"; "aria-labelledby"?: string } }) {
  const kernel = useQuery<KernelInfo>("kernel", { enabled: running, interval: 10000, revision });
  if (!running) {
    return <>
      {tabsBar}
      <Panel title={tr("Kernel & BPF diagnostics")} icon={<Cpu size={16} aria-hidden="true" />}>
        <Empty>{tr("Daemon is offline. Start the engine to inspect kernel and BPF metadata.")}</Empty>
      </Panel>
    </>;
  }

  const info = kernel.data;
  let kernelContent: JSX.Element;
  if (kernel.error && !info) {
    kernelContent = (
      <Panel title={tr("Kernel & BPF diagnostics")} icon={<Cpu size={16} aria-hidden="true" />}>
        <Empty>{kernel.error}</Empty>
      </Panel>
    );
  } else if (!info) {
    kernelContent = (
      <Panel title={tr("Kernel & BPF diagnostics")} icon={<Cpu size={16} aria-hidden="true" />}>
        <Empty>{tr("Reading kernel diagnostics…")}</Empty>
      </Panel>
    );
  } else {
  const knownKeys = new Set([
    "ok", "source", "running", "attached", "abi", "abi_version", "schema_hash", "instance_id", "topology",
    "active_topology", "out_if", "in_if", "xdp_mode", "xdp_out", "xdp_in", "xdp_policy", "health", "health_reason",
    "bpf_link_id", "prog_tag", "bpf_map_memory_bytes", "bpf_map_memory_limit_bytes", "hook_capabilities",
    "map_full_errors", "ringbuf_drops", "counter_epoch", "counter_reset_mono_ns", "last_switch_mono_ns",
    "last_bank_switch_mono_ns", "ops_blocks_high_watermark_alerts", "ops_high_watermark",
    "boot_id", "direction_counters",
  ]);
  const extraEntries = Object.entries(info).filter(([key, value]) => !knownKeys.has(key) && value !== undefined && value !== null);

  const rawSchemaHash = info.schema_hash ? String(info.schema_hash) : "";
  const rawProgTag = info.prog_tag ? String(info.prog_tag) : "";
  const showDistinctProgTag = Boolean(rawProgTag && rawProgTag !== rawSchemaHash);
  const mapBytes = Number(info.bpf_map_memory_bytes);
  const rawMapLimit = info.bpf_map_memory_limit_bytes;
  const mapLimitBytes = rawMapLimit != null && rawMapLimit !== "" ? Number(rawMapLimit) : NaN;
  const mapMemBudgetBytes = Number.isFinite(mapLimitBytes) && mapLimitBytes > 0
    ? mapLimitBytes
    : 256 * 1024 * 1024;
  const mapMemPct = Number.isFinite(mapBytes) && mapBytes >= 0
    ? Math.min(100, (mapBytes / mapMemBudgetBytes) * 100)
    : null;
  const lastBankSwitchMonoNs = info.last_bank_switch_mono_ns ?? info.last_switch_mono_ns;
  const mapFullErrors = Number(info.map_full_errors ?? 0) || 0;
  const ringbufDrops = Number(info.ringbuf_drops ?? 0) || 0;
  const rawWatermarkAlerts = info.ops_blocks_high_watermark_alerts ?? info.ops_high_watermark;
  const watermarkAlerts = Number(rawWatermarkAlerts ?? 0) || 0;
  const totalSafetyFaults = mapFullErrors + ringbufDrops + watermarkAlerts;
  const safetyHealthPct = totalSafetyFaults === 0 ? 100 : Math.max(10, 100 - Math.min(90, totalSafetyFaults * 5));
  const mapMemTone: Tone = mapMemPct == null ? "gray" : mapMemPct >= 85 ? "red" : mapMemPct >= 65 ? "amber" : "blue";
  const safetyTone: Tone = totalSafetyFaults === 0 ? "green" : mapFullErrors > 0 ? "red" : "amber";

  return (
    <>
      {tabsBar}
      <div {...panelProps} class="operational-tabpanel kernel-split">
        <div class="kernel-split-main">
          <Panel title={tr("BPF map capacity & safety counters")} icon={<Activity size={16} aria-hidden="true" />}
          action={<Badge tone={safetyTone} dot>{totalSafetyFaults === 0 ? tr("Healthy") : `${formatInt(totalSafetyFaults)} ${tr("alerts")}`}</Badge>}>
          <div class="resource-bars">
            <div class="resource-bar-row">
              <div class="resource-bar-head">
                <span>{tr("BPF map memory footprint")}</span>
                <strong class="tabular-nums">
                  {formatBytes(info.bpf_map_memory_bytes)}
                  {Number.isFinite(mapLimitBytes) && mapLimitBytes > 0 ? ` / ${formatBytesCompact(mapLimitBytes)}` : ""}
                </strong>
              </div>
              <div class="bar-track" aria-hidden="true">
                <div class="bar-fill w-[var(--pct)]" data-tone={mapMemTone} style={pctVar(mapMemPct)} />
              </div>
            </div>
            <div class="resource-bar-row">
              <div class="resource-bar-head">
                <span>{tr("Dataplane safety headroom")}</span>
                <strong class="tabular-nums">{totalSafetyFaults === 0 ? tr("0 faults") : `${formatInt(totalSafetyFaults)} ${tr("faults")}`}</strong>
              </div>
              <div class="bar-track" aria-hidden="true">
                <div class="bar-fill w-[var(--pct)]" data-tone={safetyTone} style={pctVar(safetyHealthPct)} />
              </div>
            </div>
          </div>
          <dl class="review-facts panel-form">
            <div><dt>{tr("BPF map memory limit")}</dt><dd class="mono tabular-nums">{formatBytesCompact(rawMapLimit)}</dd></div>
            <div><dt>{tr("Counter epoch")}</dt><dd class="mono tabular-nums">{info.counter_epoch != null ? formatInt(info.counter_epoch) : "—"}</dd></div>
            <div>
              <dt>{tr("Counter reset")}</dt>
              <dd class="mono tabular-nums" title={monoNsTitle(info.counter_reset_mono_ns)}>{formatMonoNs(info.counter_reset_mono_ns)}</dd>
            </div>
            <div>
              <dt>{tr("Last bank switch")}</dt>
              <dd class="mono tabular-nums" title={monoNsTitle(lastBankSwitchMonoNs)}>{formatMonoNs(lastBankSwitchMonoNs)}</dd>
            </div>
            <div>
              <dt>{tr("Map full errors")}</dt>
              <dd class="mono tabular-nums">
                <Badge tone={mapFullErrors > 0 ? "red" : "green"}>{formatInt(info.map_full_errors ?? 0)}</Badge>
              </dd>
            </div>
            <div>
              <dt>{tr("Ringbuf drops")}</dt>
              <dd class="mono tabular-nums">
                <Badge tone={ringbufDrops > 0 ? "amber" : "green"}>{formatInt(info.ringbuf_drops ?? 0)}</Badge>
              </dd>
            </div>
            <div>
              <dt>{tr("Ops high-watermark alerts")}</dt>
              <dd class="mono tabular-nums">
                <Badge tone={watermarkAlerts > 0 ? "amber" : "green"}>{formatInt(rawWatermarkAlerts ?? 0)}</Badge>
              </dd>
            </div>
            {extraEntries.map(([key, value]) => {
              const formatted = formatCapability(value);
              const stacked = formatted.length > 32 || formatted.includes(", ");
              return (
                <div key={key} class={stacked ? "review-facts-stack" : undefined}>
                  <dt>{humanizeFieldLabel(key)}</dt>
                  <dd class="mono break-word">{formatted}</dd>
                </div>
              );
            })}
          </dl>
        </Panel>
        </div>
        <aside class="kernel-split-rail" aria-label={tr("Kernel diagnostics summary")}>
          <Panel title={tr("BPF & XDP dataplane")} icon={<Cpu size={16} aria-hidden="true" />}
          action={<Badge tone={info.source === "daemon" ? "green" : "amber"}>{info.source === "daemon" ? tr("Live kernel") : tr("Fallback")}</Badge>}>
          <dl class="review-facts panel-form">
            {rawSchemaHash && (
              <div class={rawSchemaHash.length > 32 ? "review-facts-stack" : undefined}><dt>{tr("Schema hash")}</dt><dd class="mono break-word">{rawSchemaHash}</dd></div>
            )}
            {showDistinctProgTag && (
              <div><dt>{tr("Program tag")}</dt><dd class="mono">{rawProgTag}</dd></div>
            )}
            {!rawSchemaHash && !rawProgTag && (
              <div><dt>{tr("Program tag")}</dt><dd class="mono">—</dd></div>
            )}
            <div><dt>{tr("XDP mode")}</dt><dd class="mono">{info.xdp_mode || [info.xdp_out, info.xdp_in].filter(Boolean).join(" / ") || "—"}</dd></div>
            <div><dt>{tr("BPF link ID")}</dt><dd class="mono tabular-nums">{info.bpf_link_id != null ? formatInt(info.bpf_link_id) : "—"}</dd></div>
            <div><dt>{tr("BPF map memory")}</dt><dd class="mono tabular-nums">{formatBytes(info.bpf_map_memory_bytes)}</dd></div>
            {(() => {
              const caps = formatCapability(info.hook_capabilities);
              return (
                <div class={caps.length > 32 || caps.includes(", ") ? "review-facts-stack" : undefined}>
                  <dt>{tr("Hook capabilities")}</dt>
                  <dd class="mono break-word">{caps}</dd>
                </div>
              );
            })()}
          </dl>
        </Panel>
          <TcpObserverCard revision={revision} running={running} />
          <IdentityCard revision={revision} running={running} status={status} />
        </aside>
      </div>
    </>
  );
  }

  return <div class="form-stack">
    {tabsBar}
    {kernelContent}
    <div class="two-panels kernel-bottom-row">
      <TcpObserverCard revision={revision} running={running} />
      <IdentityCard revision={revision} running={running} status={status} />
    </div>
  </div>;
}

function NicFaceplateBar({ rows, selected }: { rows: InterfaceRow[]; selected: string | null }) {
  const ports = useMemo(() => {
    const nonLoopback = rows.filter(r => r.name !== "lo" && r.item.role !== "loopback");
    return nonLoopback.length > 0 ? nonLoopback : rows;
  }, [rows]);

  if (ports.length === 0) return null;

  return (
    <section class="nic-faceplate" aria-label={tr("NIC port faceplate")}>
      {ports.map(port => {
        const isSelected = port.name === selected;
        const barState = port.degraded ? "degraded" : port.up ? "up" : port.down ? "down" : undefined;
        return (
          <a
            key={port.name}
            href={`#network/interfaces?interface=${encodeURIComponent(port.name)}`}
            class={`nic-port-card no-underline${isSelected ? " border-[var(--accent-primary)] bg-[var(--bg-hover)]" : ""}`}
            aria-current={isSelected ? "true" : undefined}
            aria-label={`${port.name} · ${port.xdpTag} · ${port.roleLabel} · ${port.state}`}
          >
            <div class="flex items-center justify-between gap-2 min-w-0">
              <strong class="flex items-center gap-1 min-w-0 truncate" title={port.name}>
                <EthernetPort size={13} class="shrink-0" aria-hidden="true" />
                <span class="truncate">{port.name}</span>
              </strong>
              <Badge tone={port.xdpTone} className="shrink-0">{port.xdpTag}</Badge>
            </div>
            <div class="flex items-center justify-between gap-1.5">
              <Badge tone={port.roleTone}>{port.roleLabel}</Badge>
              <small class="mono">{port.up ? "UP" : port.down ? "DOWN" : "N/C"}</small>
            </div>
            {port.rate && (port.rate.rx_bps != null || port.rate.tx_bps != null) && (
              <small class="mono tabular-nums">{formatMbps(port.rate.rx_bps)} / {formatMbps(port.rate.tx_bps)}</small>
            )}
            <div class="nic-port-bar" data-state={barState} aria-hidden="true" />
          </a>
        );
      })}
    </section>
  );
}

export function NetworkPage({ route, error, readAt, section, initialTab, ...props }: NetworkProps) {
  const { interfaces, status, operator, isAdmin, locked, lifecycle, revision } = props;
  const selected = currentSearch().get("interface");
  const routeHead = route[0] || initialTab || "";
  const isEngineSection = section === "engine" || (!section && (routeHead === "daemon" || routeHead === "kernel"));
  const activeEngineTab = routeHead === "kernel" ? engineViews[1] : engineViews[0];
  const activeNetworkTab = (routeHead === "probes" || routeHead === "probe" || routeHead === "services")
    ? networkViews[1]
    : networkViews[0];

  const [linkFilter, setLinkFilter] = useState<"all" | "up" | "down">("all");
  const [xdpFilter, setXdpFilter] = useState<"all" | "attached" | "detached">("all");
  const [attachmentDraft, setAttachmentDraft] = useState<TopologySpec | null>(null);
  const attachmentRef = useRef<HTMLDivElement>(null);
  const probeRef = useRef<HTMLDivElement>(null);

  const linkRates = useQuery<{ rates: Record<string, InterfaceRate> }>("links", {
    enabled: !isEngineSection && activeNetworkTab === networkViews[0] && status?.attached === true,
    interval: 6000,
    revision,
  });
  const rates = linkRates.error ? undefined : linkRates.data?.rates;

  useEffect(() => {
    if (routeHead === "attachment") {
      attachmentRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [routeHead]);

  const interfaceRows: InterfaceRow[] = useMemo(() => interfaces.map(item => {
    const upperState = item.state?.toUpperCase() ?? "";
    const up = upperState === "UP";
    const down = upperState === "DOWN";
    const outside = status?.attached === true && item.name === status.out_if;
    const inside = status?.attached === true && item.name === status.in_if;
    const attached = outside || inside ? true : item.xdp_attached;
    const degraded = (outside || inside) && status?.health === "degraded";
    const rawMode = (outside ? status?.xdp_out : inside ? status?.xdp_in : undefined)?.toUpperCase();
    const xdpTag = attached
      ? (rawMode === "NATIVE" || rawMode === "GENERIC" ? rawMode : tr("ATTACHED"))
      : item.xdp_attached === false ? "DETACHED" : "UNCONFIG";
    const xdpTone: Tone = degraded ? "amber" : attached ? (rawMode === "GENERIC" ? "amber" : "blue") : "gray";

    let roleLabel = tr("Unassigned");
    let roleTone: Tone = "gray";
    if (outside) {
      roleLabel = status?.active_topology === "host" ? tr("HOST") : tr("OUT / Ingress");
      roleTone = "blue";
    } else if (inside) {
      roleLabel = tr("IN / Egress");
      roleTone = "green";
    } else if (item.role && !item.role.startsWith("attached_")) {
      roleLabel = item.role.replaceAll("_", " ");
    }

    const cidr = item.ipv4
      ? Number.isInteger(item.prefix) && (item.prefix ?? -1) >= 0 ? `${item.ipv4}/${item.prefix}` : item.ipv4
      : "—";

    return {
      item,
      name: item.name,
      up,
      down,
      degraded,
      state: item.state || tr("Unknown"),
      cidr,
      mac: item.mac || "—",
      mtu: item.mtu ? String(item.mtu) : "—",
      driver: item.driver || "—",
      attached,
      xdpTag,
      xdpTone,
      roleLabel,
      roleTone,
      rate: rates?.[item.name],
    };
  }), [interfaces, status, rates]);

  const filteredInterfaces = useMemo(() => interfaceRows.filter(row => {
    if (linkFilter === "up" && !row.up) return false;
    if (linkFilter === "down" && row.up) return false;
    if (xdpFilter === "attached" && !row.attached) return false;
    if (xdpFilter === "detached" && row.attached) return false;
    return true;
  }), [interfaceRows, linkFilter, xdpFilter]);

  function handleQuickAttachDetach(row: InterfaceRow) {
    if (row.attached) {
      setAttachmentDraft({
        topology: "standby",
        out_if: "",
        in_if: "",
        xdp_mode: status?.xdp_policy ?? "auto",
      });
    } else {
      const currentTopology = (status?.topology ?? status?.active_topology) === "inline" ? "inline" : "host";
      setAttachmentDraft({
        topology: currentTopology,
        out_if: row.name,
        in_if: currentTopology === "inline" && status?.in_if && status.in_if !== row.name ? status.in_if : "",
        xdp_mode: status?.xdp_policy ?? "auto",
      });
    }
    attachmentRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    attachmentRef.current?.focus();
  }

  const interfaceColumns: DataTableColumn<InterfaceRow>[] = useMemo(() => [
    {
      key: "name",
      label: "Interface & Role",
      sortValue: r => r.name,
      render: r => (
        <div class="nic-multiline-cell">
          <span class={`interface-name${r.name === selected ? " text-[var(--blue-text)]" : ""}`}>
            <EthernetPort size={14} aria-hidden="true" />
            <a class="header-link mono" href={`#network/interfaces?interface=${encodeURIComponent(r.name)}`}>{r.name}</a>
          </span>
          <small>
            <Badge tone={r.roleTone}>{r.roleLabel}</Badge>
          </small>
        </div>
      ),
    },
    {
      key: "state",
      label: "Link & Rate",
      sortValue: r => r.state,
      render: r => (
        <div class="nic-multiline-cell">
          <span>
            <Badge tone={r.up ? "green" : r.down ? "red" : "gray"} dot>{r.state}</Badge>
          </span>
          <small class="mono tabular-nums">
            {r.rate && (r.rate.rx_bps != null || r.rate.tx_bps != null)
              ? formatDirectionalRate(r.rate)
              : r.up ? tr("Rate unavailable") : tr("Link down")}
          </small>
        </div>
      ),
    },
    {
      key: "xdpTag",
      label: "XDP Attach & Driver",
      sortValue: r => (r.attached ? 1 : 0),
      render: r => (
        <div class="nic-multiline-cell">
          <span><Badge tone={r.xdpTone}>{r.xdpTag}</Badge></span>
          <small class="mono">{r.driver !== "—" ? `${r.driver} · MTU ${r.mtu}` : `MTU ${r.mtu}`}</small>
        </div>
      ),
    },
    {
      key: "cidr",
      label: "IP / MAC",
      sortValue: r => r.cidr,
      copyValue: r => (r.cidr !== "—" ? r.cidr : null),
      render: r => (
        <div class="nic-multiline-cell">
          <strong class="mono">{r.cidr}</strong>
          <small class="mono">{r.mac}</small>
        </div>
      ),
    },
    {
      key: "actions",
      label: "Actions",
      sortable: false,
      align: "right",
      headerClassName: "text-right!",
      className: "text-right!",
      render: r => (
        <div class="inline-actions justify-end">
          {r.name !== "lo" && r.item.role !== "loopback" ? (
            <button
              type="button"
              class={`button sm${r.attached ? " danger" : ""}`}
              disabled={(r.attached ? !isAdmin : !operator) || locked}
              onClick={() => handleQuickAttachDetach(r)}
            >
              {r.attached ? tr("Detach") : tr("Attach")}
            </button>
          ) : (
            <span class="muted mono">—</span>
          )}
        </div>
      ),
    },
  ], [selected, operator, isAdmin, locked, status]);

  if (isEngineSection) {
    const hasLifecycleError = Boolean(lifecycle.error) && !lifecycle.action;
    const engineState = lifecycle.action
      ? (lifecycle.action === "stop" ? "stopping" : "starting")
      : hasLifecycleError
        ? undefined
        : lifecycle.daemon?.state;
    const engineTone: Tone = hasLifecycleError
      ? "red"
      : engineState === "running"
        ? "green"
        : engineState === "failed"
          ? "red"
          : engineState && engineState !== "stopped"
            ? "amber"
            : "gray";
    const engineLabel = lifecycle.action === "restart"
      ? tr("Restarting")
      : hasLifecycleError
        ? tr("Unreachable")
        : engineState
          ? tr(stateLabels[engineState] ?? engineState)
          : lifecycle.loading
            ? tr("Checking")
            : tr("Unknown");
    const daemonTabsEl = (
      <Tabs
        options={engineViews}
        active={activeEngineTab}
        idPrefix="daemon"
        panelId="daemon-tabpanel"
        onChange={value => {
          location.hash = value === engineViews[1] ? "network/kernel" : "network/daemon";
        }}
        label={tr("Daemon tabs")}
        variant="underline"
      />
    );
    return (
      <div class="operational-page network-page">
        <PageHeader
          title="Daemon"
          subtitle="Dataplane daemon lifecycle, storage persistence, and BPF/XDP diagnostics."
          badge={<Badge tone={engineTone} dot>{engineLabel}</Badge>}
          actions={
            lifecycle.readAt ? (
              <span class="muted mono tabular-nums text-[11px]" title={tr("Last status poll (24h)")}>
                {formatNocTime(lifecycle.readAt)}
              </span>
            ) : undefined
          }
        />
        {activeEngineTab === engineViews[1] ? (
          <KernelPanel
            revision={revision}
            running={status?.running === true || lifecycle.daemon?.socket_ready === true}
            status={status}
            tabsBar={daemonTabsEl}
            panelProps={{ id: "daemon-tabpanel", role: "tabpanel", "aria-labelledby": "daemon-tab-1" }}
          />
        ) : (
          <>
            {daemonTabsEl}
            <div id="daemon-tabpanel" role="tabpanel" aria-labelledby="daemon-tab-0" class="operational-tabpanel">
              <DaemonControlPanel
                status={status}
                operator={operator}
                isAdmin={isAdmin}
                locked={locked}
                lifecycle={lifecycle}
                showLogs={route[1] === "logs"}
                revision={revision}
              />
            </div>
          </>
        )}
      </div>
    );
  }

  return (
    <div class="operational-page network-page">
      <PageHeader
        title="Network"
        subtitle="NIC port status, XDP packet path topology, and protected service probes."
        badge={
          <Badge tone={status?.running !== true ? "red" : status?.health === "degraded" ? "amber" : status?.attached ? "green" : "gray"} dot>
            {status?.running !== true ? tr("Offline") : status?.health === "degraded" ? tr("Degraded") : status?.attached ? tr("Attached") : tr("Standby")}
          </Badge>
        }

      />

      <Tabs
        options={networkViews}
        active={activeNetworkTab}
        idPrefix="network"
        panelId="network-tabpanel"
        onChange={value => {
          location.hash = value === networkViews[1] ? "network/probes" : "network/interfaces";
        }}
        label={tr("Network tabs")}
        variant="underline"
      />
      <div id="network-tabpanel" role="tabpanel" aria-labelledby={`network-tab-${activeNetworkTab === networkViews[1] ? 1 : 0}`} class="operational-tabpanel">
      {activeNetworkTab === networkViews[1] ? (
        <ProtectedServicesProbePanel
          status={status}
          operator={operator}
          locked={locked}
          revision={revision}
          onChange={props.onChange}
          sectionRef={probeRef}
        />
      ) : (
        <>
          {interfaceRows.length > 1 && <NicFaceplateBar rows={interfaceRows} selected={selected} />}

          <Panel
            title={tr("Interfaces")}
            icon={<Network size={16} aria-hidden="true" />}
          >
            {error && (
              <p class="panel-note" role="status">
                {readAt ? `Last inventory read ${formatNocTime(readAt)}. ` : ""}
                {interfaces.length ? tr("Interface inventory is limited. XDP state may be unavailable. ") : ""}{error}
              </p>
            )}
            <DataTable
              rows={filteredInterfaces}
              columns={interfaceColumns}
              rowKey={r => r.name}
              rowClassName={r => (r.name === selected ? "data-table-row-selected" : "")}
              searchKeys={["name", "state", "cidr", "mac", "driver", "xdpTag", "roleLabel"]}
              searchPlaceholder="Search interface, IPv4, MAC, driver…"
              defaultSortKey="name"
              defaultPageSize={25}
              emptyText="No interfaces reported"
              toolbar={
                <>
                  <select
                    class="h-[26px]"
                    aria-label={tr("Filter by link state")}
                    value={linkFilter}
                    onChange={e => setLinkFilter(e.currentTarget.value as "all" | "up" | "down")}
                  >
                    <option value="all">{tr("All links")}</option>
                    <option value="up">{tr("UP only")}</option>
                    <option value="down">{tr("DOWN / Other")}</option>
                  </select>
                  <select
                    class="h-[26px]"
                    aria-label={tr("Filter by XDP state")}
                    value={xdpFilter}
                    onChange={e => setXdpFilter(e.currentTarget.value as "all" | "attached" | "detached")}
                  >
                    <option value="all">{tr("All XDP states")}</option>
                    <option value="attached">{tr("XDP Attached")}</option>
                    <option value="detached">{tr("XDP Detached")}</option>
                  </select>
                </>
              }
            />
          </Panel>

          <AttachmentPanel
            interfaces={interfaces}
            status={status}
            operator={operator}
            isAdmin={isAdmin}
            locked={locked}
            onChange={props.onChange}
            lifecycle={lifecycle}
            inventoryLoading={props.inventoryLoading}
            draft={attachmentDraft}
            setDraft={setAttachmentDraft}
            rates={rates}
            attachmentRef={attachmentRef}
          />
        </>
      )}
      </div>
    </div>
  );
}
