import { endBrowserSession } from "./api";
import { tr } from "./language";
import {
  ChartNoAxesCombined, ChevronDown, ChevronUp, CircleAlert, Cpu, EthernetPort,
  Radar, Server, ShieldAlert, ShieldCheck,
} from "lucide-preact";
import type { JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  format, useQuery,
  type KernelInfo, type TrafficClassesResponse,
} from "./api";
import {
  WINDOW_SECONDS, computeClassDeltaRates,
  type Dashboard, type DashboardView, type DirectionRates, type Point, type Threat,
} from "./dashboard";
import { ErrorBoundary } from "./error_boundary";
import { LatencyPanel } from "./latency_panel";
import { MultiModeTrafficPanel, type ClassHistoryPoint, type DirectionalHistoryPoint } from "./traffic_chart";
import { Badge, EmptyState, PageHeader, Panel, Tabs } from "./ui";
import type { ThreatRow } from "./threat_data";

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const intFormat = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const nocTime = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

const CLASS_KEYS = ["arp", "icmp", "tcp", "udp", "dns", "other"] as const;
const MATRIX_BASE_ORDER = ["tcp", "udp", "icmp", "dns", "arp", "other"] as const;
type TrafficClassKey = typeof CLASS_KEYS[number];

const stateNames = ["Normal", "Suspect", "Attack"] as const;
const reasonLabels: Record<string, string> = {
  rate_budget: "Rate budget",
  blocklist: "Blocklist",
  udp_guard: "UDP guard",
  strict_invalid: "Strict / invalid",
  v5_block: "LODA block",
  v5_probation: "LODA probation",
  syn_challenge: "SYN challenge",
};

export const strictFlags = ["challenge", "udp_default_drop", "unsupported_drop"] as const;
export const isStrict = (mode: string | undefined, flags: Record<string, boolean> | undefined) =>
  mode === "enforce" && strictFlags.every(flag => flags?.[flag]);

export function threatTone(kind: ThreatRow["kind"]) {
  return kind === "probation" ? "amber" : "red";
}

type Tone = "blue" | "green" | "amber" | "red" | "gray";
type UnitMode = "PPS" | "bps";

type ExtendedDashboardView = DashboardView & {
  blocks?: Dashboard["blocks"];
  v5_sources?: Dashboard["v5_sources"];
  blockedCount?: number | null;
};

type DirectionalSamplePoint = DirectionalHistoryPoint & {
  tx: number | null;
  redirect: number | null;
};

type ClassCounterPair = {
  pass: number;
  drop: number;
};

type ClassTotalsMap = Record<TrafficClassKey, ClassCounterPair>;

type TrafficHistorySample = Record<string, string>;

type TrafficHistoryApiResponse = {
  ok?: boolean;
  count?: number;
  samples?: TrafficHistorySample[];
};

type LatencyServiceProbe = {
  svc: string;
  status: string;
  sr_pct?: number | null;
  success_rate?: number | null;
  p50_ms?: number | null;
  p95_ms?: number | null;
  p99_ms?: number | null;
  max_ms?: number | null;
  samples?: string | number;
};

type LatencyApiResponse = {
  ok?: boolean;
  passive_samples?: string | number;
  passive_p50_ms?: number | null;
  passive_p95_ms?: number | null;
  passive_p99_ms?: number | null;
  passive_max_ms?: number | null;
  active_enabled?: boolean;
  active_interval_ms?: number | null;
  active_timeout_ms?: number | null;
  active_samples?: string | number;
  active_sr_pct?: number | null;
  active_p50_ms?: number | null;
  active_p95_ms?: number | null;
  active_p99_ms?: number | null;
  active_max_ms?: number | null;
  services?: LatencyServiceProbe[];
};

function createEmptyClassTotals(): ClassTotalsMap {
  return {
    arp: { pass: 0, drop: 0 },
    icmp: { pass: 0, drop: 0 },
    tcp: { pass: 0, drop: 0 },
    udp: { pass: 0, drop: 0 },
    dns: { pass: 0, drop: 0 },
    other: { pass: 0, drop: 0 },
  };
}

async function fetchJson<T>(url: string, signal?: AbortSignal): Promise<T | null> {
  try {
    const timeout = AbortSignal.timeout(10000);
    const response = await fetch(url, { credentials: "same-origin", signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
    if (response.status === 401) endBrowserSession();
    if (!response.ok) return null;
    return (await response.json()) as T;
  } catch {
    return null;
  }
}

function parseCounter(raw: unknown): number {
  if (typeof raw === "number") return Number.isFinite(raw) ? raw : 0;
  if (typeof raw === "string") {
    const parsed = Number(raw.trim());
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function formatInt(value?: number | null): string {
  if (value == null || !Number.isFinite(value)) return "—";
  return intFormat.format(Math.round(value));
}

function formatMs(value?: number | null): string {
  if (value == null || !Number.isFinite(value) || value < 0) return "—";
  if (value >= 100) return `${Math.round(value)}`;
  if (value >= 10) return value.toFixed(1);
  return value.toFixed(2);
}

const rateNumber = (value?: number | null) =>
  value != null && value > 0 && value < 0.1 ? "<0.1" : format(value);
const packetRate = (value?: number | null) => (value == null ? "—" : `${rateNumber(value)} pps`);

function formatBps(bps?: number | null): string {
  if (bps == null || !Number.isFinite(bps)) return "—";
  if (bps === 0) return "0 bps";
  if (bps >= 1e9) return `${format(bps / 1e9)} Gbps`;
  if (bps >= 1e6) return `${format(bps / 1e6)} Mbps`;
  if (bps >= 1e3) return `${format(bps / 1e3)} Kbps`;
  return `${format(bps)} bps`;
}

function formatBytes(bytes?: number | null): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const idx = Math.min(units.length - 1, Math.floor(Math.log2(bytes) / 10));
  return `${format(bytes / 1024 ** idx)} ${units[idx]}`;
}

function usageLabel(used: number, total: number): string {
  const index = total > 0 ? Math.min(4, Math.floor(Math.log2(total) / 10)) : 0;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const value = (bytes: number) => format(bytes / 1024 ** index);
  return `${value(used)} / ${value(total)} ${units[index]}`;
}

function uptimeLabel(seconds?: number | null): string {
  if (seconds == null || !Number.isFinite(seconds)) return "—";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m ${Math.floor(seconds % 60)}s`;
}

function pctVar(value: number | null | undefined): JSX.CSSProperties {
  const clamped = value == null || !Number.isFinite(value) ? 0 : Math.max(0, Math.min(100, value));
  return { "--pct": `${clamped}%` } as JSX.CSSProperties;
}

function describeEvent(event: Threat) {
  const vector = event.class?.toUpperCase() || "Vector";
  if (event.ev === "block") {
    return {
      label: `${vector} block recorded`,
      context: event.source,
      tone: "red" as const,
      href: event.source ? `#threats?q=${encodeURIComponent(event.source)}` : "#threats",
    };
  }
  const state = stateNames[event.mode ?? -1] ?? "Unknown";
  const tone: "red" | "amber" | "blue" = state === "Attack" ? "red" : state === "Suspect" ? "amber" : "blue";
  return {
    label: `${vector} → ${state}`,
    context: undefined,
    tone,
    href: event.class ? `#history?vector=${encodeURIComponent(event.class)}` : "#history",
  };
}

function formatXdpMode(raw?: string | null): string {
  if (!raw || raw === "none" || raw === "detached") return "Detached";
  const lower = raw.toLowerCase();
  if (lower.includes("native") || lower.includes("drv")) return "Native";
  if (lower.includes("generic") || lower.includes("skb")) return "Generic";
  if (lower.includes("offload") || lower.includes("hw")) return "Offload";
  return raw;
}

function getServiceSuccessRate(svc: LatencyServiceProbe): number | null {
  const raw = svc.sr_pct ?? svc.success_rate;
  return raw != null && Number.isFinite(raw) ? raw : null;
}

function useDirectionalHistory(
  scope: string, t: number | null, outside?: DirectionRates, inside?: DirectionRates,
) {
  const [state, setState] = useState<{ scope: string; samples: DirectionalSamplePoint[] }>({ scope, samples: [] });
  useEffect(() => {
    if (t === null) return;
    setState(current => {
      const base = current.scope === scope ? current.samples : [];
      const last = base.at(-1);
      if (last?.t === t && last.outside === outside && last.inside === inside) return current;
      const cutoff = t - WINDOW_SECONDS * 1000;
      const kept = base.filter(s => s.t >= cutoff && s.t < t);
      const sample = { t, outside, inside, tx: outside?.tx ?? null, redirect: outside?.redirect ?? null };
      return { scope, samples: [...kept.slice(-240), sample] };
    });
  }, [scope, t, outside, inside]);
  return state.scope === scope ? state.samples : [];
}

function ProtectedServiceAlertBanner({ latency }: { latency: LatencyApiResponse | null }) {
  const impacted = useMemo(() => {
    const services = Array.isArray(latency?.services) ? latency.services : [];
    return services
      .map(svc => {
        const st = (svc.status ?? "").trim().toUpperCase();
        const isUnverified = st === "UNVERIFIED" || st === "NO_REPLY";
        const isDown = !isUnverified && st === "DOWN";
        const sr = getServiceSuccessRate(svc);
        const isDegraded = !isUnverified && !isDown && sr !== null && sr < 100;
        return { svc, isDown, isDegraded, sr };
      })
      .filter(item => item.isDown || item.isDegraded);
  }, [latency]);

  if (impacted.length === 0) return null;

  const hasDown = impacted.some(item => item.isDown);
  const title = hasDown ? tr("Protected Service Outage") : tr("Protected Service Degraded");

  return (
    <section
      role="alert"
      aria-label={title}
      class="cc-service-alert"
      data-severity={hasDown ? "down" : "degraded"}
    >
      <div class="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <div class="sticky-commit-meta">
          <span class="diff-dot" aria-hidden="true" />
          <span>{title}</span>
        </div>
        <div class="flex min-w-0 flex-wrap gap-x-3 gap-y-1 mono text-[11px] text-[var(--text-secondary)]">
          {impacted.map(({ svc, isDown, sr }) => (
            <span key={svc.svc}>
              {svc.svc} {isDown ? "DOWN" : `SR ${sr!.toFixed(1)}%`}
            </span>
          ))}
        </div>
      </div>

      <div class="inline-actions">
        <a
          class="button ghost sm"
          href="#cc-latency-heatmap"
          onClick={e => {
            e.preventDefault();
            document.getElementById("cc-latency-heatmap")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }}
        >
          {tr("Latency Heatmap")}
        </a>
        <a class="button primary sm" href="#network/probes">
          {tr("Probes")}
        </a>
      </div>
    </section>
  );
}

function KpiStrip({
  data, active, observe, blockSummary, latency, xdpModeLabel,
}: {
  data: DashboardView;
  active: boolean;
  observe: boolean;
  blockSummary: { total: number | null; timed: number; permanent: number; v5: number; hasBreakdown: boolean };
  latency: LatencyApiResponse | null;
  xdpModeLabel: string;
}) {
  const nic = data.status?.out_if;
  const ingress = active && nic ? data.interfaceRates?.[nic] : undefined;
  const rates = active ? data.rates : null;

  const rxDelta = useMemo(() => {
    if (!active) return null;
    const valid = data.points.filter(p => p.rx != null);
    if (valid.length < 2) return null;
    const prev = valid[valid.length - 2].rx!;
    const curr = valid[valid.length - 1].rx!;
    const diff = curr - prev;
    if (prev <= 0) return diff > 0 ? `+${compact.format(diff)}` : null;
    const pct = (diff / prev) * 100;
    if (Math.abs(pct) < 0.05) return null;
    const sign = pct > 0 ? "+" : "";
    return `${sign}${pct.toFixed(1)}%`;
  }, [active, data.points]);

  const totalVerdicts = rates ? rates.pass + rates.drop : 0;
  const passPct = rates && totalVerdicts > 0 ? (rates.pass / totalVerdicts) * 100 : null;
  const dropPct = passPct == null ? null : 100 - passPct;
  const hasDrop = (rates?.drop ?? 0) > 0;
  const hasBlocks = (blockSummary.total ?? 0) > 0;

  const hasIngressBps = ingress?.rx_bps != null && Number.isFinite(ingress.rx_bps);
  const rxSubLabel = hasIngressBps
    ? `${formatBps(ingress!.rx_bps)}${nic ? ` · ${nic}` : ""}`
    : nic
      ? `${nic} (WAN / Outside)`
      : tr("No ingress NIC");

  const passiveSamples = latency ? parseCounter(latency.passive_samples) : null;
  const hasPassive = latency != null && (passiveSamples ?? 0) > 0 && (
    latency.passive_p50_ms != null || latency.passive_p95_ms != null || latency.passive_p99_ms != null
  );
  const passiveHeadline = hasPassive
    ? `${formatMs(latency?.passive_p50_ms)} / ${formatMs(latency?.passive_p95_ms)} / ${formatMs(latency?.passive_p99_ms)} ms`
    : "—";

  const modeTag = !active
    ? tr("Detached")
    : observe
      ? tr("OBSERVE")
      : tr("ENFORCE");

  return (
    <section class="kpi-strip" aria-label={tr("Key metrics")}>
      <div class="kpi-cell" data-tone={active ? "blue" : "gray"}>
        <div class="kpi-label">
          <span>{tr("RX Ingress")}</span>
          {rxDelta && <span class="mono tabular-nums">{rxDelta}</span>}
        </div>
        <div class="kpi-value tabular-nums">{active && rates ? `${rateNumber(rates.rx)} pps` : "—"}</div>
        <div class="kpi-meter" aria-hidden="true"><span class="kpi-meter-fill" style={{ width: active && rates && rates.rx > 0 ? "100%" : "0%" }} /></div>
        <div class="kpi-sub tabular-nums">{rxSubLabel}</div>
      </div>

      <div class="kpi-cell" data-tone={active ? "green" : "gray"}>
        <div class="kpi-label">
          <span>{tr("XDP Pass")}</span>
          {passPct !== null && <span class="mono tabular-nums">{format(passPct)}%</span>}
        </div>
        <div class="kpi-value tabular-nums">{active && rates ? `${rateNumber(rates.pass)} pps` : "—"}</div>
        <div class="kpi-meter" aria-hidden="true"><span class="kpi-meter-fill" style={{ width: `${Math.max(0, Math.min(100, passPct ?? 0))}%` }} /></div>
        <div class="kpi-sub tabular-nums">
          {passPct !== null ? `${format(passPct)}% ${tr("passed")}` : tr("No verdicts")}
        </div>
      </div>

      <div class="kpi-cell" data-tone={hasDrop ? "red" : active && observe && (data.shadowPps ?? 0) > 0 ? "amber" : active ? "green" : "gray"}>
        <div class="kpi-label">
          <span>{tr("XDP Drop / Mitigated")}</span>
          {dropPct !== null && dropPct > 0 && <span class="mono tabular-nums">{format(dropPct)}%</span>}
        </div>
        <div class="kpi-value tabular-nums">{active && rates ? `${rateNumber(rates.drop)} pps` : "—"}</div>
        <div class="kpi-meter" aria-hidden="true"><span class="kpi-meter-fill" style={{ width: `${Math.max(0, Math.min(100, dropPct ?? 0))}%` }} /></div>
        <div class="kpi-sub tabular-nums">
          {observe && data.shadowPps !== null
            ? `${tr("Shadow")}: ${packetRate(data.shadowPps)}`
            : hasDrop
              ? tr("Active XDP_DROP")
              : tr("0 mitigated")}
        </div>
      </div>

      <a
        class="kpi-cell no-underline hover:bg-[var(--bg-hover)] transition-colors"
        href="#threats"
        data-tone={hasBlocks ? "red" : active && blockSummary.total === 0 ? "green" : "gray"}
      >
        <div class="kpi-label">
          <span>{tr("Active Blocks")}</span>
          <span class="text-[var(--blue-text)]">{tr("View")} →</span>
        </div>
        <div class="kpi-value tabular-nums">{blockSummary.total != null ? formatInt(blockSummary.total) : "—"}</div>
        <div class="kpi-meter" aria-hidden="true"><span class="kpi-meter-fill" style={{ width: hasBlocks ? "100%" : active && blockSummary.total === 0 ? "12%" : "0%" }} /></div>
        <div class="kpi-sub tabular-nums">
          {blockSummary.total != null
            ? blockSummary.hasBreakdown
              ? `${formatInt(blockSummary.timed)} timed · ${formatInt(blockSummary.permanent)} perm · ${formatInt(blockSummary.v5)} LODA`
              : `${formatInt(blockSummary.v5)} LODA ${tr("blocked")}`
            : tr("Blocks unavailable")}
        </div>
      </a>

      <a
        class="kpi-cell no-underline hover:bg-[var(--bg-hover)] transition-colors"
        href="#latency"
        data-tone={active ? (observe ? "amber" : "green") : "gray"}
      >
        <div class="kpi-label">
          <span>{tr("Passive eBPF RTT")}</span>
          <span class="mono">{xdpModeLabel}</span>
        </div>
        <div class="kpi-value tabular-nums">{passiveHeadline}</div>
        <div class="kpi-sub tabular-nums">
          {`p50/95/99 · ${passiveSamples != null ? `${formatInt(passiveSamples)} ${tr("samples")}` : "—"}`}
        </div>
      </a>
    </section>
  );
}

function OperationalStatus({ data, active, observe, xdpModeLabel, confirmRemainingSec }: {
  data: DashboardView;
  active: boolean;
  observe: boolean;
  xdpModeLabel: string;
  confirmRemainingSec?: number | null;
}) {
  const status = data.status;
  const online = status?.running === true && !data.error;
  const outIf = status?.out_if;
  const inIf = status?.active_topology === "inline" ? status?.in_if : undefined;
  const outRate = outIf ? data.interfaceRates?.[outIf] : undefined;
  const inRate = inIf ? data.interfaceRates?.[inIf] : undefined;
  const outDown = outRate?.state?.toLowerCase() === "down";
  const inDown = inRate?.state?.toLowerCase() === "down";

  const xdpTone: Tone = data.error ? "red" : active ? (observe ? "amber" : "green") : online ? "amber" : "red";
  const xdpText = data.error ? tr("Interrupted") : active ? xdpModeLabel : online ? tr("Standby") : tr("Offline");

  const ifTone: Tone = !online ? "gray" : outDown || inDown ? "red" : active ? "green" : "amber";
  const ifText = outDown || inDown
    ? tr("Link down")
    : outIf
      ? (inIf ? `${outIf} ↔ ${inIf}` : outIf)
      : tr("Unassigned");

  const flags = online ? status?.flags_parsed : undefined;
  const enabledGates = strictFlags.filter(flag => flags?.[flag]).length;
  const strictOn = Boolean(flags && isStrict(status?.running_mode, flags));
  const capTriggered = Boolean(data.engine?.available && data.engine.override_triggered);
  const gatesTone: Tone = !online ? "gray" : capTriggered ? "amber" : strictOn ? "green" : enabledGates > 0 ? "blue" : "amber";
  const gatesText = !online
    ? tr("Unknown")
    : capTriggered
      ? tr("Guard triggered")
      : strictOn
        ? tr("Strict active")
        : `${enabledGates}/${strictFlags.length} ${tr("enabled")}`;

  const effectiveConfirmRemaining = confirmRemainingSec ?? status?.confirm_remaining_s ?? null;
  const pendingConfirm = Boolean(status?.pending_confirm) && (effectiveConfirmRemaining === null || effectiveConfirmRemaining > 0);
  const health = status?.health?.toLowerCase();
  const isDegradedHealth = Boolean(health && health !== "ok" && health !== "healthy");
  const daemonTone: Tone = data.error || status?.running === false
    ? "red"
    : pendingConfirm || isDegradedHealth
      ? "amber"
      : online
        ? "green"
        : "gray";
  const daemonText = data.error
    ? tr("Disconnected")
    : !online
      ? tr("Stopped")
      : pendingConfirm
        ? tr("Pending confirm")
        : isDegradedHealth
          ? `Degraded (${status?.health})`
          : (data.host?.daemon?.uptime_s != null ? uptimeLabel(data.host.daemon.uptime_s) : tr("Running"));

  const tiles = [
    { label: "XDP", detail: xdpText, tone: xdpTone, href: "#network", icon: Cpu },
    { label: "NICs", detail: ifText, tone: ifTone, href: "#network", icon: EthernetPort },
    { label: "Modules", detail: gatesText, tone: gatesTone, href: "#policy", icon: ShieldCheck },
    { label: "Daemon", detail: daemonText, tone: daemonTone, href: "#network/daemon", icon: Server },
  ] as const;

  return (
    <Panel title="Operational status" compact>
      <div class="operational-status-grid">
        {tiles.map(({ label, detail, tone, href, icon: Icon }) => (
          <a key={label} class="operational-status-link" href={href} data-tone={tone}>
            <Icon size={16} aria-hidden="true" />
            <div>
              <strong>{tr(label)}</strong>
              <small class="tabular-nums">{detail}</small>
            </div>
          </a>
        ))}
      </div>
    </Panel>
  );
}

function ActiveFeedList({
  data, active, observe, selectedId, onSelect,
}: {
  data: DashboardView;
  active: boolean;
  observe: boolean;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}) {
  const activeVectors = useMemo(
    () => active
      ? data.vectors.filter(v => {
          const mode = v.mode.toUpperCase();
          return mode === "ATTACK" || mode === "SUSPECT";
        })
      : [],
    [active, data.vectors],
  );
  const recentEvents = useMemo(
    () => (active ? data.timelineEvents.slice(-10).reverse() : []),
    [active, data.timelineEvents],
  );

  if (!activeVectors.length && !recentEvents.length) {
    return (
      <EmptyState
        compact
        variant={active ? (observe ? "observe-clear" : "armed-clear") : "detached"}
        icon={active ? <ShieldCheck size={16} /> : <CircleAlert size={16} />}
        title={active ? "All clear · 0 active attacks" : "XDP standby"}
        description={
          active
            ? (observe ? "Observe mode active; shadow verdicts logged." : "Enforce mode armed; no recent mitigation events.")
            : "Live feed available when XDP is attached."
        }
      />
    );
  }

  return (
    <div class="cc-feed" role="list" aria-label={tr("Active attacks and recent timeline events")}>
      {activeVectors.map(vec => {
        const isAttack = vec.mode.toUpperCase() === "ATTACK";
        const win = data.vectorWindows.get(vec.class.toLowerCase());
        return (
          <a
            key={`vec:${vec.class}`}
            class="cc-feed-item"
            href={`#threats?vector=${encodeURIComponent(vec.class.toLowerCase())}`}
            role="listitem"
          >
            <span class="cc-selection-dot" data-tone={isAttack ? "red" : "amber"} aria-hidden="true" />
            <div class="min-w-0">
              <div class="font-semibold truncate">
                {vec.class.toUpperCase()} · {isAttack ? tr("ATTACK") : tr("SUSPECT")}
              </div>
              <small class="block truncate tabular-nums">
                {win ? `${formatInt(win.offered)} off · ${formatInt(win.rejected)} rej` : tr("Inspect threats")}
              </small>
            </div>
            <Badge tone={isAttack ? "red" : "amber"}>{tr("Live")}</Badge>
          </a>
        );
      })}
      {recentEvents.map(({ id, event, t }) => {
        const desc = describeEvent(event);
        const isSelected = id === selectedId;
        return (
          <div key={id} class="flex items-stretch border-b border-[var(--border-default)] last:border-b-0" role="listitem">
            <button
              type="button"
              class="cc-feed-item border-b-0 flex-1"
              aria-pressed={isSelected}
              aria-controls="cc-live-plot"
              onClick={() => onSelect(isSelected ? null : id)}
            >
              <span class="cc-selection-dot" data-tone={desc.tone} aria-hidden="true" />
              <div class="min-w-0">
                <div class="font-medium truncate">{desc.label}</div>
                {desc.context && <small class="block truncate">{desc.context}</small>}
              </div>
              <time class="mono tabular-nums" dateTime={new Date(t).toISOString()}>{nocTime.format(t)}</time>
            </button>
            <a
              class="flex items-center px-2 text-[11px] font-semibold text-[var(--blue-text)] hover:bg-[var(--bg-hover)] no-underline border-l border-[var(--border-default)]"
              href={event.ev === "block"
                ? desc.href
                : `#history?end=${Math.round(t + 300000)}${event.class ? `&vector=${encodeURIComponent(event.class)}` : ""}`}
              title={event.ev === "block" ? tr("Open in Threats") : tr("Open in History")}
            >
              →
            </a>
          </div>
        );
      })}
    </div>
  );
}

function isTrafficClassKey(name: string): name is TrafficClassKey {
  return (CLASS_KEYS as readonly string[]).includes(name);
}

function VectorDetectionAndTopology({
  data, active, observe, classTotals, latestClassRates, hasClassData,
}: {
  data: DashboardView;
  active: boolean;
  observe: boolean;
  classTotals: ClassTotalsMap;
  latestClassRates: ClassTotalsMap | null;
  hasClassData: boolean;
}) {
  const rows = useMemo(() => {
    const seen = new Set<string>(MATRIX_BASE_ORDER);
    const orderedNames: string[] = [...MATRIX_BASE_ORDER];

    for (const vec of data.vectors) {
      const key = vec.class.toLowerCase();
      if (key && !seen.has(key)) {
        seen.add(key);
        orderedNames.push(key);
      }
    }
    for (const ev of data.timelineEvents) {
      const key = ev.event.class?.toLowerCase();
      if (key && !seen.has(key)) {
        seen.add(key);
        orderedNames.push(key);
      }
    }

    return orderedNames.map(name => {
      const vector = data.vectors.find(item => item.class.toLowerCase() === name);
      const win = data.vectorWindows.get(name);
      const vectorMode = vector?.mode?.toUpperCase() ?? stateNames[win?.mode ?? -1]?.toUpperCase();

      let passPps: number | null = null;
      let dropPps: number | null = null;
      let totalPackets: number | null = null;
      let dropPct: number | null = null;

      if (isTrafficClassKey(name) && hasClassData) {
        const totals = classTotals[name];
        const rates = latestClassRates?.[name];
        passPps = rates ? rates.pass : 0;
        dropPps = rates ? rates.drop : 0;
        totalPackets = totals.pass + totals.drop;
        const rateSum = passPps + dropPps;
        dropPct = rateSum > 0
          ? (dropPps / rateSum) * 100
          : totalPackets > 0
            ? (totals.drop / totalPackets) * 100
            : 0;
      } else if (win) {
        const totalRate = win.pps ?? 0;
        const winDropRatio = win.offered > 0 ? Math.min(1, win.rejected / win.offered) : 0;
        dropPps = totalRate * winDropRatio;
        passPps = Math.max(0, totalRate - dropPps);
        totalPackets = win.offered;
        dropPct = winDropRatio * 100;
      }

      // Derive detector state strictly from actual vector/detector mode (matching Active attacks & feed)
      let stateLabel: "ATTACK" | "SUSPECT" | "NORMAL" | "Detached" = "NORMAL";
      let stateTone: Tone = "green";

      if (!active && !hasClassData && !win) {
        stateLabel = "Detached";
        stateTone = "gray";
      } else if (vectorMode === "ATTACK") {
        stateLabel = "ATTACK";
        stateTone = observe ? "amber" : "red";
      } else if (vectorMode === "SUSPECT") {
        stateLabel = "SUSPECT";
        stateTone = "amber";
      } else {
        stateLabel = "NORMAL";
        stateTone = "green";
      }

      return {
        name,
        label: name === "other" ? "Other" : name.toUpperCase(),
        passPps,
        dropPps,
        totalPackets,
        dropPct,
        stateLabel,
        stateTone,
        hasActiveDrop: (dropPps ?? 0) > 0,
      };
    });
  }, [data.vectors, data.vectorWindows, data.timelineEvents, active, observe, classTotals, latestClassRates, hasClassData]);

  const maxPassRate = Math.max(1, ...rows.map(r => r.passPps ?? 0));
  const rates = active ? data.rates : null;

  // Explain any gap between total XDP Drop and sum of per-class drops (e.g. ACL / early XDP drops)
  const sumClassDropPps = useMemo(() => {
    if (!latestClassRates) return 0;
    return CLASS_KEYS.reduce((sum, key) => sum + (latestClassRates[key]?.drop ?? 0), 0);
  }, [latestClassRates]);
  const totalXdpDropPps = rates?.drop ?? 0;
  const nonClassDropGapPps = hasClassData && latestClassRates && totalXdpDropPps > sumClassDropPps + 1
    ? totalXdpDropPps - sumClassDropPps
    : 0;

  const reasons = active && (rates?.rx ?? 0) > 0
    ? Object.entries(data.breakdown?.reasons ?? {})
        .filter(([id, count]) => reasonLabels[id] && count > 0)
        .sort(([, a], [, b]) => b - a)
        .slice(0, 3)
    : [];

  return (
    <Panel
      title="Protocol matrix"
      icon={<Radar size={15} aria-hidden="true" />}
      action={<a class="header-link" href="#policy/budgets">{tr("Rate limits")}</a>}
      compact
    >
      <div class="table-wrap">
        <table class="cc-vector-table" data-shadow={observe}>
          <thead>
            <tr>
              <th scope="col">{tr("Protocol")}</th>
              <th scope="col">{tr("Pass PPS")}</th>
              <th scope="col">{tr("Drop PPS")}</th>
              <th scope="col">{tr("Packets")}</th>
              <th scope="col">{tr("Drop %")}</th>
              <th scope="col">{tr("State")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(row => {
              const passPct = row.passPps != null
                ? Math.max(row.passPps > 0 ? 4 : 0, Math.min(100, (row.passPps / maxPassRate) * 100))
                : 0;
              return (
                <tr key={row.name}>
                  <th scope="row">
                    <a class="header-link mono" href={`#threats?vector=${encodeURIComponent(row.name)}`}>
                      {row.label}
                    </a>
                  </th>
                  <td class="mono tabular-nums">
                    <div class="grid gap-1 min-w-[64px]">
                      <span>{row.passPps != null ? `${formatInt(row.passPps)} pps` : "—"}</span>
                      <div class="data-bar" aria-hidden="true">
                        <div class="data-bar-fill w-[var(--pct)]" data-tone="brand" style={pctVar(passPct)} />
                      </div>
                    </div>
                  </td>
                  <td class={row.hasActiveDrop ? "mono tabular-nums cc-vector-reject font-semibold" : "mono tabular-nums text-[var(--text-secondary)]"}>
                    {row.dropPps != null ? `${formatInt(row.dropPps)} pps` : "—"}
                  </td>
                  <td class="mono tabular-nums">
                    {row.totalPackets != null ? formatInt(row.totalPackets) : "—"}
                  </td>
                  <td class={row.dropPct != null && row.dropPct > 0 ? "mono tabular-nums cc-vector-reject font-semibold" : "mono tabular-nums text-[var(--text-secondary)]"}>
                    {row.dropPct != null ? `${row.dropPct.toFixed(1)}%` : "—"}
                  </td>
                  <td>
                    <Badge tone={row.stateTone} dot>{tr(row.stateLabel)}</Badge>
                  </td>
                </tr>
              );
            })}
            {nonClassDropGapPps > 0 && (
              <tr class="bg-[var(--bg-subtle)]">
                <th scope="row" class="text-[11px] font-medium text-[var(--text-secondary)]">
                  {tr("ACL / Non-class XDP Drop")}
                </th>
                <td class="mono tabular-nums text-[var(--text-muted)]">—</td>
                <td class="mono tabular-nums cc-vector-reject font-semibold">
                  +{formatInt(nonClassDropGapPps)} pps
                </td>
                <td colSpan={3} class="text-[11px] text-[var(--text-secondary)]">
                  {tr("Includes ACL, blocklist, and pre-classification XDP drops outside per-class counters.")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {reasons.length > 0 && (
        <div class="cc-policy-matches">
          <h3>
            {tr("Policy matches")} <small class="tabular-nums">{tr("Last")} {format(data.breakdown?.elapsed_s)} s</small>
          </h3>
          <ul>
            {reasons.map(([id, count]) => (
              <li key={id}>
                {reasonLabels[id]} <b class="mono tabular-nums">{formatInt(count)}</b>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Panel>
  );
}

function SystemAndDataPlanePanel({
  data, active, kernel, latency,
}: {
  data: DashboardView;
  active: boolean;
  kernel?: KernelInfo | null;
  latency: LatencyApiResponse | null;
}) {
  const host = data.error ? undefined : data.host;
  const memory = host?.memory;
  const online = data.status?.running === true && !data.error;
  const storage = online ? data.storage?.event : undefined;
  const totalBytes = storage?.total_bytes != null ? Number(storage.total_bytes) : undefined;
  const availBytes = storage?.available_bytes != null ? Number(storage.available_bytes) : undefined;
  const usedBytes = totalBytes && availBytes != null ? totalBytes - availBytes : null;
  const storagePct = usedBytes != null && totalBytes ? (100 * usedBytes) / totalBytes : null;
  const droppedRecords = storage?.dropped_records != null ? Number(storage.dropped_records) : 0;
  const storageState = online ? data.storage?.state : undefined;
  const storageTone: Tone = data.storage?.state === "error"
    ? "red"
    : data.storage?.state === "warning" || droppedRecords > 0
      ? "amber"
      : storagePct == null
        ? "gray"
        : storagePct >= 90
          ? "red"
          : storagePct >= 75
            ? "amber"
            : "blue";

  const bpfMemBytes = kernel?.bpf_map_memory_bytes != null ? Number(kernel.bpf_map_memory_bytes) : null;
  const mapFullErrors = kernel?.map_full_errors != null ? Number(kernel.map_full_errors) : 0;
  const ringbufDrops = kernel?.ringbuf_drops != null ? Number(kernel.ringbuf_drops) : 0;
  const bpfHealthTone: Tone = !online ? "gray" : mapFullErrors > 0 || ringbufDrops > 0 ? "amber" : "green";
  const bpfMemPct = bpfMemBytes != null && Number.isFinite(bpfMemBytes)
    ? Math.min(100, Math.max(4, (bpfMemBytes / (64 * 1024 * 1024)) * 100))
    : 0;

  const engine = active && data.engine?.available ? data.engine : null;
  const tcp = online ? data.tcp : undefined;
  const tcpTone: Tone = !tcp?.available ? "gray" : tcp.active ? "green" : "amber";
  const tcpStatus = !tcp?.available ? tr("Unavailable") : tcp.active ? tr("Active") : tr("Idle");
  const established = tcp?.available && tcp.sk_established_cnt != null && tcp.sk_established_cnt !== ""
    ? Number(tcp.sk_established_cnt)
    : null;

  // Split Passive eBPF RTT vs Active Probe latency summary
  const passiveSamples = latency ? parseCounter(latency.passive_samples) : null;
  const passiveHasVals = latency != null && (passiveSamples ?? 0) > 0 && (
    latency.passive_p50_ms != null || latency.passive_p95_ms != null || latency.passive_p99_ms != null
  );
  const activeEnabled = Boolean(latency?.active_enabled);
  const probeServices = Array.isArray(latency?.services) ? latency.services : [];
  const upServices = probeServices.filter(s => s.status?.toLowerCase() === "up");
  const downServices = probeServices.filter(s => s.status?.toLowerCase() === "down");
  const activeProbeTone: Tone = !activeEnabled
    ? "gray"
    : downServices.length > 0
      ? "red"
      : probeServices.length > 0
        ? "green"
        : "amber";

  const cpuPct = host?.cpu_percent ?? null;
  const ramPct = memory?.used_percent ?? null;
  const barTone = (pct: number | null): Tone =>
    pct == null ? "gray" : pct >= 90 ? "red" : pct >= 75 ? "amber" : "blue";

  return (
    <Panel
      title="System"
      icon={<Server size={15} aria-hidden="true" />}
      action={<a class="header-link" href="#network/daemon">{tr("Daemon")}</a>}
      compact
    >
      <div class="resource-bars">


        <div class="resource-bar-row">
          <div class="resource-bar-head">
            <span>{tr("CPU")}{host ? ` · Load ${host.load_1m.toFixed(2)}` : ""}</span>
            <strong class="tabular-nums">{cpuPct != null ? `${format(cpuPct)}%` : "—"}</strong>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill w-[var(--pct)]" data-tone={barTone(cpuPct)} style={pctVar(cpuPct)} />
          </div>
        </div>

        <div class="resource-bar-row">
          <div class="resource-bar-head">
            <span>{tr("RAM")}{memory ? ` · ${usageLabel(memory.used_bytes, memory.total_bytes)}` : ""}</span>
            <strong class="tabular-nums">{ramPct != null ? `${format(ramPct)}%` : "—"}</strong>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill w-[var(--pct)]" data-tone={barTone(ramPct)} style={pctVar(ramPct)} />
          </div>
        </div>

        <div class="resource-bar-row">
          <div class="resource-bar-head">
            <span class="tabular-nums">
              {tr("Event Log Storage")}
              {usedBytes != null && totalBytes ? ` · ${usageLabel(usedBytes, totalBytes)}` : ""}
              {droppedRecords > 0 ? ` · ${formatInt(droppedRecords)} ${tr("dropped")}` : ""}
            </span>
            <strong class="tabular-nums">{storagePct != null ? `${format(storagePct)}%` : "—"}</strong>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill w-[var(--pct)]" data-tone={storageTone} style={pctVar(storagePct)} />
          </div>
          {(storageState === "error" || storageState === "warning") && (
            <p role="status" aria-label={tr(storageState === "error" ? "Log storage error" : "Log storage warning")}>
              <Badge tone={storageState === "error" ? "red" : "amber"} dot>
                {tr(storageState === "error" ? "Log storage error" : "Log storage warning")}
              </Badge>
            </p>
          )}
        </div>

<div class="border-t border-[var(--border-default)] my-0.5" />

        <div class="resource-bar-row">
          <div class="resource-bar-head">
            <span class="tabular-nums">
              {tr("BPF Map Memory")}
              
              {mapFullErrors > 0 || ringbufDrops > 0
                ? ` · ${formatInt(mapFullErrors)} map-full / ${formatInt(ringbufDrops)} rb-drop`
                : ""}
            </span>
            <strong class="tabular-nums">{bpfMemBytes != null && Number.isFinite(bpfMemBytes) ? formatBytes(bpfMemBytes) : "—"}</strong>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill w-[var(--pct)]" data-tone={bpfHealthTone} style={pctVar(bpfMemPct)} />
          </div>
        </div>

        {engine?.v5_mode === "two-tier" && (
          <div class="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] text-[var(--text-secondary)]">
            <span>
              {tr("ML Engine")}:{" "}
              <Badge tone={engine.ml_ready ? "green" : "amber"}>{engine.ml_ready ? tr("Ready") : tr("Warming")}</Badge>
            </span>
            <span class="mono tabular-nums">
              {tr("LODA probation")}: <strong class="text-[var(--text-primary)]">{formatInt(engine.micro_probation_cnt)}</strong>
            </span>
          </div>
        )}
      </div>

      {/* Split Passive eBPF RTT vs Active Probe Latency Summary */}
      <div class="grid grid-cols-1 sm:grid-cols-2 border-t border-[var(--border-default)] bg-[var(--bg-subtle)] text-[12px]">
        <div class="p-2.5 sm:border-r border-b sm:border-b-0 border-[var(--border-default)] grid gap-1">
          <div class="flex items-center justify-between gap-1">
            <span class="font-semibold text-[var(--text-secondary)]">{tr("Passive eBPF RTT")}</span>
            <Badge tone={passiveHasVals ? "blue" : "gray"}>
              {passiveSamples != null ? `${formatInt(passiveSamples)} ${tr("samples")}` : tr("No data")}
            </Badge>
          </div>
          <div class="mono tabular-nums text-[var(--text-primary)] font-semibold">
            {passiveHasVals
              ? `${formatMs(latency?.passive_p50_ms)} / ${formatMs(latency?.passive_p95_ms)} / ${formatMs(latency?.passive_p99_ms)} ms`
              : "—"}
          </div>
          <div class="flex items-center justify-between gap-2 text-[var(--text-secondary)]">
            <span>p50 / p95 / p99</span>
            <span class="mono tabular-nums">
              {tcp?.available
                ? `${established !== null && Number.isFinite(established) ? formatInt(established) : tcp.sk_established_cnt || "0"} TCP`
                : tr("TCP idle")}
            </span>
          </div>
        </div>

        <div class="p-2.5 grid gap-1">
          <div class="flex items-center justify-between gap-1">
            <span class="font-semibold text-[var(--text-secondary)]">{tr("Active Probe")}</span>
            <Badge tone={activeProbeTone} dot>
              {activeEnabled ? tr("Enabled") : tr("Disabled")}
            </Badge>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 mono tabular-nums text-[var(--text-primary)]">
            <span>
              SR <strong>{activeEnabled && latency?.active_sr_pct != null ? `${latency.active_sr_pct.toFixed(1)}%` : "—"}</strong>
            </span>
            <span>
              p50/p95{" "}
              <strong>
                {activeEnabled && (latency?.active_p50_ms != null || latency?.active_p95_ms != null)
                  ? `${formatMs(latency?.active_p50_ms)} / ${formatMs(latency?.active_p95_ms)} ms`
                  : "—"}
              </strong>
            </span>
          </div>
          <div class="flex flex-wrap items-center justify-between gap-1.5">
            <span class={downServices.length > 0 ? "mono tabular-nums font-semibold cc-probe-down-count" : "mono tabular-nums text-[var(--text-secondary)]"}>
              {probeServices.length > 0
                ? `${formatInt(upServices.length)}/${formatInt(probeServices.length)} UP`
                : activeEnabled
                  ? tr("0 services")
                  : tr("Probe inactive")}
            </span>
            <a
              class="header-link"
              href="#cc-latency-heatmap"
              title={tr("Jump to Latency Heatmap")}
              onClick={e => {
                e.preventDefault();
                document.getElementById("cc-latency-heatmap")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
              }}
            >
              {tr("Latency Heatmap")} →
            </a>
          </div>
          {downServices.length > 0 && (
            <div class="flex flex-wrap items-center gap-1 pt-0.5">
              {downServices.map(svc => (
                <span
                  key={svc.svc}
                  class="cc-probe-down-pill mono"
                >
                  DOWN: {svc.svc}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      <div class="cc-appliance">
        <span title={host?.hostname}>
          {host?.hostname ? `${tr("Host")} ${host.hostname}` : "—"}
          {" · "}
          <Badge tone={tcpTone} dot>{`TCP ${tcpStatus}`}</Badge>
        </span>
        <span class="mono tabular-nums">
          {host?.daemon?.rss_bytes != null ? `Daemon ${formatBytes(host.daemon.rss_bytes)} · ` : ""}
          {tr("Uptime")} <b>{uptimeLabel(online ? host?.daemon?.uptime_s : null)}</b>
        </span>
      </div>
    </Panel>
  );
}

export type CommandCenterProps = {
  data: DashboardView;
  theme: string;
  confirmRemainingSec?: number | null;
};

export function CommandCenter({ data, theme, confirmRemainingSec }: CommandCenterProps) {
  useEffect(() => {
    function scrollToLatency() {
      if (location.hash === "#latency" || location.hash === "#overview/latency")
        document.getElementById("cc-latency-heatmap")?.scrollIntoView({ block: "start" });
    }
    scrollToLatency();
    window.addEventListener("hashchange", scrollToLatency);
    return () => window.removeEventListener("hashchange", scrollToLatency);
  }, [Boolean(data)]);
  const extData = data as ExtendedDashboardView;
  const status = data.status;
  const online = status?.running === true && !data.error;
  const active = !data.error && status?.running === true && status.attached === true && status.active_topology !== "standby";
  const observe = status?.running_mode === "observe";

  const [unit, setUnit] = useState<UnitMode>("PPS");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileRailOpen, setMobileRailOpen] = useState(false);

  // Per-class traffic counters & rolling 60-point PPS delta buffer (/api/v1/traffic/classes, 2s)
  const [classHistory, setClassHistory] = useState<ClassHistoryPoint[]>([]);
  const [classTotals, setClassTotals] = useState<ClassTotalsMap>(createEmptyClassTotals);
  const [latestClassRates, setLatestClassRates] = useState<ClassTotalsMap | null>(null);
  const [hasClassData, setHasClassData] = useState(false);
  const prevClassRef = useRef<TrafficClassesResponse | null>(null);

  // Rolling traffic history samples (/api/v1/traffic/history, mount & 10s)
  const [trafficHistorySamples, setTrafficHistorySamples] = useState<TrafficHistorySample[]>([]);

  // Split passive vs active latency summary (/api/v1/latency, 3s)
  const [latency, setLatency] = useState<LatencyApiResponse | null>(null);

  const kernelQuery = useQuery<KernelInfo>("kernel", {
    enabled: online,
    interval: 12000,
    partial: true,
  });

  // Poll /api/v1/traffic/classes every 2s with visibility & in-flight guards and uint64-safe computeClassDeltaRates
  useEffect(() => {
    if (!online || !active) {
      prevClassRef.current = null;
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const controller = new AbortController();

    const pollClasses = async () => {
      if (cancelled || document.hidden || inFlight) return;
      inFlight = true;
      try {
        const payload = await fetchJson<TrafficClassesResponse>("/api/v1/traffic/classes", controller.signal);
        if (cancelled || !payload?.ok || !payload.classes) return;

        const nextTotals = createEmptyClassTotals();
        for (const cls of CLASS_KEYS) {
          const entry = payload.classes[cls];
          nextTotals[cls] = {
            pass: parseCounter(entry?.pass),
            drop: parseCounter(entry?.drop),
          };
        }
        setClassTotals(nextTotals);
        setHasClassData(true);

        const deltaRates = computeClassDeltaRates(prevClassRef.current, payload);
        if (deltaRates) {
          const rates = createEmptyClassTotals();
          for (const cls of CLASS_KEYS) {
            const d = deltaRates[cls];
            rates[cls] = {
              pass: d?.passPps ?? 0,
              drop: d?.dropPps ?? 0,
            };
          }
          setLatestClassRates(rates);
          const point: ClassHistoryPoint = {
            ts: Date.now(),
            arp: rates.arp.pass,
            icmp: rates.icmp.pass,
            tcp: rates.tcp.pass,
            udp: rates.udp.pass,
            dns: rates.dns.pass,
            other: rates.other.pass,
            arpDrop: rates.arp.drop,
            icmpDrop: rates.icmp.drop,
            tcpDrop: rates.tcp.drop,
            udpDrop: rates.udp.drop,
            dnsDrop: rates.dns.drop,
            otherDrop: rates.other.drop,
          };
          setClassHistory(current => [...current.slice(-59), point]);
        }

        prevClassRef.current = payload;
      } finally {
        inFlight = false;
      }
    };

    const onVisibility = () => {
      if (!document.hidden) void pollClasses();
    };

    void pollClasses();
    const timer = window.setInterval(() => {
      void pollClasses();
    }, 2000);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [online, active, status?.instance_id]);

  // Poll /api/v1/traffic/history on mount & every 10s with visibility & in-flight guards
  useEffect(() => {
    if (!online) return;
    let cancelled = false;
    let inFlight = false;
    const controller = new AbortController();

    const pollHistory = async () => {
      if (cancelled || document.hidden || inFlight) return;
      inFlight = true;
      try {
        const payload = await fetchJson<TrafficHistoryApiResponse>("/api/v1/traffic/history", controller.signal);
        if (cancelled || !payload?.ok || !Array.isArray(payload.samples)) return;
        setTrafficHistorySamples(payload.samples);
      } finally {
        inFlight = false;
      }
    };

    const onVisibility = () => {
      if (!document.hidden) void pollHistory();
    };

    void pollHistory();
    const timer = window.setInterval(() => {
      void pollHistory();
    }, 10_000);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [online, status?.instance_id]);

  // Poll /api/v1/latency every 3s with visibility & in-flight guards
  useEffect(() => {
    if (!online) {
      setLatency(null);
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const controller = new AbortController();

    const pollLatency = async () => {
      if (cancelled || document.hidden || inFlight) return;
      inFlight = true;
      try {
        const payload = await fetchJson<LatencyApiResponse>("/api/v1/latency", controller.signal);
        if (cancelled || !payload?.ok) return;
        setLatency(payload);
      } finally {
        inFlight = false;
      }
    };

    const onVisibility = () => {
      if (!document.hidden) void pollLatency();
    };

    void pollLatency();
    const timer = window.setInterval(() => {
      void pollLatency();
    }, 3000);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [online, status?.instance_id]);

  const xdpModeLabel = formatXdpMode(status?.xdp_out || kernelQuery.data?.xdp_out || kernelQuery.data?.xdp_mode);

  // Derive Active Blocks summary directly from overview data already passed in (no redundant threats query)
  const blockSummary = useMemo(() => {
    const entries = extData.blocks?.available ? extData.blocks.entries : null;
    const sources = extData.v5_sources?.available ? extData.v5_sources.sources : null;
    const engineMicro = data.engine?.available ? data.engine.micro_blocked_cnt : null;
    const blockedCount = extData.blockedCount ?? null;

    if (!entries && !sources && engineMicro == null && blockedCount == null) {
      return { total: null, timed: 0, permanent: 0, v5: 0, hasBreakdown: false };
    }

    let permanent = 0;
    let timed = 0;
    for (const entry of entries ?? []) {
      if (entry.kind === "permanent") permanent += 1;
      else timed += 1;
    }
    const v5 = sources
      ? sources.filter(s => s.action === "block" || s.action === "probation").length
      : (engineMicro ?? 0);

    if (entries) {
      return { total: timed + permanent + v5, timed, permanent, v5, hasBreakdown: true };
    }
    if (blockedCount != null) {
      return { total: blockedCount + v5, timed: blockedCount, permanent: 0, v5, hasBreakdown: false };
    }
    return { total: v5, timed: 0, permanent: 0, v5, hasBreakdown: false };
  }, [extData.blocks, extData.v5_sources, extData.blockedCount, data.engine]);

  const attack = data.vectors.filter(v => v.mode.toUpperCase() === "ATTACK");
  const suspect = data.vectors.filter(v => v.mode.toUpperCase() === "SUSPECT");
  const focus = attack[0] ?? suspect[0];

  const events = useMemo(() => (active ? data.timelineEvents : []), [active, data.timelineEvents]);
  const selected = events.find(event => event.id === selectedId);
  const selection = selected && describeEvent(selected.event);

  useEffect(() => {
    if (selectedId && !selected) setSelectedId(null);
  }, [selectedId, selected]);

  const dirScope = active ? `${data.sample?.instance_id ?? ""}:${data.sample?.attachment ?? ""}` : "detached";
  const dirHistory = useDirectionalHistory(
    dirScope,
    data.lastSample ? data.lastSample * 1000 : null,
    active ? data.directions.outside : undefined,
    active ? data.directions.inside : undefined,
  );

  const bitsPerPacket = useMemo(() => {
    const nic = status?.out_if;
    const rate = nic ? data.interfaceRates?.[nic] : undefined;
    if (rate?.avg_rx_bytes && rate.avg_rx_bytes > 0) return rate.avg_rx_bytes * 8;
    if (rate?.rx_bps && data.rates?.rx && data.rates.rx > 0) return rate.rx_bps / data.rates.rx;
    return 512;
  }, [status?.out_if, data.interfaceRates, data.rates]);

  // Pass unscaled PPS points to MultiModeTrafficPanel; it applies `unit` & `bitsPerPacket` uniformly across all 3 modes
  const rawChartPoints = useMemo<Point[]>(() => {
    const dirMap = new Map(dirHistory.map(d => [d.t, d]));
    return data.points.map(point => {
      const dir = dirMap.get(point.t);
      const txVal = point.tx ?? dir?.tx ?? null;
      const redirectVal = point.redirect ?? dir?.redirect ?? null;
      return {
        t: point.t,
        rx: point.rx,
        pass: point.pass,
        drop: point.drop,
        shadow: point.shadow,
        tx: txVal !== null ? txVal : undefined,
        redirect: redirectVal !== null ? redirectVal : undefined,
      };
    });
  }, [data.points, dirHistory]);

  const heading = data.error
    ? "Live connection interrupted"
    : active
      ? attack.length
        ? "Attack activity detected"
        : suspect.length
          ? "Traffic under watch"
          : "Overview"
      : status?.running
        ? "Ready for attachment"
        : status
          ? "Daemon unavailable"
          : "Overview";

  const activeAlertsCount = attack.length + suspect.length;
  const outIfName = status?.out_if;
  const inIfName = status?.active_topology === "inline" ? status?.in_if : undefined;
  // Preserve theme prop reference for downstream chart theming if needed
  void theme;

  return (
    <div class="dashboard-page">
      <PageHeader
        title={heading}
        badge={
          (data.error || !active) ? (
            <Badge tone={data.error ? "red" : "gray"} dot>
              {data.error ? tr("Disconnected") : tr("Standby")}
            </Badge>
          ) : (attack.length > 0 || suspect.length > 0) ? (
            <Badge tone={attack.length > 0 ? "red" : "amber"} dot>
              {observe ? tr("Attack · OBSERVE") : tr("Attack · ENFORCE")}
            </Badge>
          ) : (
            <Badge tone={observe ? "amber" : "green"} dot>
              {observe ? tr("Monitoring · OBSERVE") : tr("Protected · ENFORCE")}
            </Badge>
          )
        }
        actions={
          focus ? (
            <a class="button sm primary" href={`#threats?vector=${encodeURIComponent(focus.class.toLowerCase())}`}>
              {focus.class.toUpperCase()} · {tr("Investigate")}
            </a>
          ) : !active ? (
            <a class="button sm" href="#network/daemon">
              {tr("Open Daemon")}
            </a>
          ) : undefined
        }
      />

      <KpiStrip
        data={data}
        active={active}
        observe={observe}
        blockSummary={blockSummary}
        latency={latency}
        xdpModeLabel={xdpModeLabel}
      />

      <ProtectedServiceAlertBanner latency={latency} />

      {data.serviceProbe?.available && data.serviceProbe.total_requested > 0 && (
        <section class="cc-probe inline-actions" aria-label={tr("Service probe report")}>
          <span>{tr("Service probe report")}</span>
          <strong class="tabular-nums">{format(data.serviceProbe.overall_sr_pct)}%</strong>
          <Badge tone={data.serviceProbe.freshness === "fresh" ? "green" : "amber"} dot>
            {tr({ fresh: "Fresh", stale: "Stale", unknown: "Age unknown" }[data.serviceProbe.freshness])}
          </Badge>
        </section>
      )}

      <div class="cc-split">
        <div class="cc-primary">
        <Panel
          title="Telemetry"
          subtitle={
            unit === "PPS"
              ? "Packets per second · Protocols / Pass-Drop / Directional"
              : "Estimated bits per second · Protocols / Pass-Drop / Directional"
          }
          icon={<ChartNoAxesCombined size={15} aria-hidden="true" />}
          action={
            <div class="panel-head-actions inline-flex items-center flex-nowrap gap-2">
              <Tabs
                options={["PPS", "bps"] as const}
                active={unit}
                onChange={setUnit}
                label={tr("Telemetry unit")}
              />
              <a
                class="header-link"
                href={selected
                  ? `#history?end=${Math.round(selected.t + 300000)}${selected.event.class ? `&vector=${encodeURIComponent(selected.event.class)}` : ""}`
                  : "#history"}
              >
                {tr("Replay")}
              </a>
            </div>
          }
          compact
        >
          {active ? (
            <div class="cc-traffic-body" id="cc-live-plot">
              <ErrorBoundary label="Live traffic">
                <MultiModeTrafficPanel
                  points={rawChartPoints}
                  classHistory={classHistory}
                  classTotals={classTotals}
                  directionalHistory={dirHistory}
                  outIfName={outIfName}
                  inIfName={inIfName}
                  trafficHistorySamples={trafficHistorySamples}
                  unit={unit}
                  bitsPerPacket={bitsPerPacket}
                />
              </ErrorBoundary>
            </div>
          ) : (
            <p class="cc-live-unavailable">
              {data.error
                ? tr("Live connection interrupted")
                : data.status
                  ? tr("Packet samples appear when XDP is attached.")
                  : tr("Waiting for telemetry…")}
            </p>
          )}
          <div class="cc-chart-selection" aria-live="polite">
            {selected && selection && (
              <>
                <span data-tone={selection.tone} class="cc-selection-dot" aria-hidden="true" />
                <strong>{selection.label}</strong>
                {selection.context && <span class="mono">{selection.context}</span>}
                <time class="mono tabular-nums" dateTime={new Date(selected.t).toISOString()}>
                  {nocTime.format(selected.t)}
                </time>
                <button type="button" class="header-link" onClick={() => setSelectedId(null)}>
                  {tr("Clear marker")}
                </button>
              </>
            )}
          </div>
        </Panel>

        <div id="cc-latency-heatmap" style={{ minWidth: 0 }}>
          <ErrorBoundary label="Latency Heatmap">
            <LatencyPanel compact heatmapOnly />
          </ErrorBoundary>
        </div>
        </div>

        <aside class="cc-rail" aria-label={tr("Operational rail")}>
          <OperationalStatus
            data={data}
            active={active}
            observe={observe}
            xdpModeLabel={xdpModeLabel}
            confirmRemainingSec={confirmRemainingSec}
          />
          <Panel
            title="Active attacks"
            icon={activeAlertsCount > 0 ? <ShieldAlert size={15} aria-hidden="true" /> : <ShieldCheck size={15} aria-hidden="true" />}
            action={
              <a class="header-link" href="#threats">
                {activeAlertsCount > 0 ? `${formatInt(activeAlertsCount)} ${tr("active")}` : tr("Threats")}
              </a>
            }
            compact
          >
            <ActiveFeedList
              data={data}
              active={active}
              observe={observe}
              selectedId={selectedId}
              onSelect={setSelectedId}
            />
          </Panel>
          <ErrorBoundary label="System">
            <SystemAndDataPlanePanel
              data={data}
              active={active}
              kernel={kernelQuery.data}
              latency={latency}
            />
          </ErrorBoundary>
          <ErrorBoundary label="Protocol matrix">
            <VectorDetectionAndTopology
              data={data}
              active={active}
              observe={observe}
              classTotals={classTotals}
              latestClassRates={latestClassRates}
              hasClassData={hasClassData}
            />
          </ErrorBoundary>
        </aside>
      </div>

      <div class="cc-mobile-rail" aria-label={tr("Mobile active attacks bar")}>
        <button
          type="button"
          class="cc-mobile-rail-trigger"
          aria-expanded={mobileRailOpen}
          onClick={() => setMobileRailOpen(open => !open)}
        >
          <span class="inline-flex items-center gap-2">
            <CircleAlert
              size={14}
              aria-hidden="true"
              class={activeAlertsCount > 0 ? "text-[var(--red)]" : "text-[var(--text-secondary)]"}
            />
            <span class="tabular-nums">
              {tr("Active Attacks & Feed")}
              {" · "}
              <strong class="mono">{formatInt(activeAlertsCount)}</strong>
              {blockSummary.total != null ? ` (${formatInt(blockSummary.total)} ${tr("blocks")})` : ""}
            </span>
          </span>
          {mobileRailOpen ? <ChevronDown size={15} aria-hidden="true" /> : <ChevronUp size={15} aria-hidden="true" />}
        </button>
        {mobileRailOpen && (
          <div class="cc-mobile-rail-body">
            <ActiveFeedList
              data={data}
              active={active}
              observe={observe}
              selectedId={selectedId}
              onSelect={id => {
                setSelectedId(id);
                setMobileRailOpen(false);
              }}
            />
          </div>
        )}
      </div>
    </div>
  );
}

export { CommandCenter as CommandCenterPage };
