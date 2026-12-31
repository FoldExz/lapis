import { endBrowserSession } from "./api";
import type { Topology } from "./topology";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  useQuery, vectors,
  type AuthoritativeDiff, type Config, type FieldMap, type Revision, type Service, type Source,
  type TrafficClassName, type TrafficClassesResponse,
} from "./api";

export type AuthRole = "observer" | "operator" | "admin";
export const canWriteRole = (role?: AuthRole) => role === "operator" || role === "admin";
export const isAdminRole = (role?: AuthRole) => role === "admin";

export function safeBigInt(v: unknown, fallback = 0n): bigint {
  if (typeof v === "bigint") return v;
  if (typeof v === "number") return Number.isFinite(v) && Number.isInteger(v) ? BigInt(v) : fallback;
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (!trimmed) return fallback;
    try {
      return BigInt(trimmed);
    } catch {
      return fallback;
    }
  }
  return fallback;
}

const groupedIntFormatter = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function normalizeEpochMs(numeric: number): number {
  const abs = Math.abs(numeric);
  if (abs >= 1e17) return numeric / 1e6;
  if (abs >= 1e14) return numeric / 1e3;
  if (abs < 1e11) return numeric * 1000;
  return numeric;
}

export function formatTimestamp24h(value: number | string | null | undefined, includeDate = false): string {
  if (value == null || value === "") return "—";
  let ms: number;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "—";
    ms = normalizeEpochMs(value);
  } else {
    const trimmed = value.trim();
    if (!trimmed) return "—";
    if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
      const numeric = Number(trimmed);
      if (!Number.isFinite(numeric)) return "—";
      ms = normalizeEpochMs(numeric);
    } else {
      ms = Date.parse(trimmed);
    }
  }
  if (!Number.isFinite(ms)) return "—";
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "—";
  const time = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  if (!includeDate) return time;
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${time}`;
}

export function formatGroupedInt(value: number | string | null | undefined): string {
  if (value == null || value === "") return "—";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "—";
    return groupedIntFormatter.format(Math.round(value));
  }
  const trimmed = value.trim();
  if (!trimmed) return "—";
  if (/^-?\d+$/.test(trimmed)) {
    try {
      return groupedIntFormatter.format(BigInt(trimmed));
    } catch {
      return trimmed;
    }
  }
  const numeric = Number(trimmed);
  if (!Number.isFinite(numeric)) return "—";
  return groupedIntFormatter.format(Math.round(numeric));
}

const bytesValueFormatter = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });

export function formatMs(value?: number | string | null): string {
  if (value == null || value === "") return "—";
  const numeric = typeof value === "number" ? value : Number(value.trim());
  if (!Number.isFinite(numeric) || numeric < 0) return "—";
  if (numeric >= 100) return `${Math.round(numeric)}`;
  if (numeric >= 10) return numeric.toFixed(1);
  return numeric.toFixed(2);
}

export function formatBytes(bytes?: number | string | null): string {
  if (bytes == null || bytes === "") return "—";
  const numeric = typeof bytes === "number" ? bytes : Number(bytes.trim());
  if (!Number.isFinite(numeric) || numeric < 0) return "—";
  if (numeric === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"] as const;
  const idx = Math.min(units.length - 1, Math.floor(Math.log2(numeric) / 10));
  return `${bytesValueFormatter.format(numeric / 1024 ** idx)} ${units[idx]}`;
}

export type TrafficClassDeltaRate = {
  passPps: number;
  dropPps: number;
  totalPps: number;
  dropPct: number;
};

export type TrafficClassDeltaRates = Partial<Record<TrafficClassName, TrafficClassDeltaRate>>;

const TRAFFIC_CLASS_NAMES: readonly TrafficClassName[] = ["arp", "icmp", "tcp", "udp", "dns", "other"];
const UINT64_MOD = 1n << 64n;
const MAX_WRAPAROUND_DELTA = 1n << 40n;

function deltaUint64(prevVal: unknown, currVal: unknown): bigint | null {
  const prev = safeBigInt(prevVal, -1n);
  const curr = safeBigInt(currVal, -1n);
  if (prev < 0n || curr < 0n) return null;
  if (curr >= prev) return curr - prev;
  const wrapped = UINT64_MOD - prev + curr;
  return wrapped < MAX_WRAPAROUND_DELTA ? wrapped : null;
}

export function computeClassDeltaRates(
  prev: TrafficClassesResponse | null | undefined,
  curr: TrafficClassesResponse | null | undefined,
): TrafficClassDeltaRates | null {
  if (!prev?.classes || !curr?.classes) return null;
  const prevNs = safeBigInt(prev.sample_ns, -1n);
  const currNs = safeBigInt(curr.sample_ns, -1n);
  if (prevNs < 0n || currNs <= prevNs) return null;

  const elapsedS = Number(currNs - prevNs) / 1e9;
  if (!Number.isFinite(elapsedS) || elapsedS < 0.05 || elapsedS > 60) return null;

  const result: TrafficClassDeltaRates = {};
  let hasAny = false;

  for (const name of TRAFFIC_CLASS_NAMES) {
    const a = prev.classes[name];
    const b = curr.classes[name];
    if (!a || !b) continue;
    const dPass = deltaUint64(a.pass, b.pass);
    const dDrop = deltaUint64(a.drop, b.drop);
    if (dPass === null || dDrop === null) continue;

    const passPps = Number(dPass) / elapsedS;
    const dropPps = Number(dDrop) / elapsedS;
    if (!Number.isFinite(passPps) || !Number.isFinite(dropPps) || passPps < 0 || dropPps < 0) continue;

    const totalPps = passPps + dropPps;
    const dropPct = totalPps > 0 ? (dropPps / totalPps) * 100 : 0;
    result[name] = { passPps, dropPps, totalPps, dropPct };
    hasAny = true;
  }

  return hasAny ? result : null;
}

export type Rates = { rx: number; pass: number; drop: number };
export type Point = { t: number; rx: number | null; pass: number | null; drop: number | null; shadow?: number | null; tx?: number | null; redirect?: number | null; aborted?: number | null };
export type LivePoint = Rates & { t: number; shadow?: number | null };
type Sample = { instance_id?: string; attachment: string; sample_ns: string; rx: string; pass: string; drop: string };

export type Vector = { class: string; mode: string; baseline_pps?: string };
export type Threat = {
  ev: "verdict" | "mode" | "block" | "window";
  t: number;
  class?: string;
  source?: string;
  mode?: number;
  d_pass?: number;
  d_drop?: number;
  would_drop?: number;
  off_pkts?: number;
  enforce?: number;
  valid?: number;
  duration_s?: number;
  window_end_s?: number;
  generation?: string;
};

export type TimelineEvent = { id: string; t: number; event: Threat };

export type VectorWindow = {
  t: number; end: number; duration: number | null; offered: number; rejected: number;
  pps: number | null; mode?: number;
};

export type InterfaceRate = { state: string | null; rx_bps: number | null; tx_bps: number | null; avg_rx_bytes: number | null };
type VerdictBreakdown = { elapsed_s: number; actions: Record<string, number>; reasons: Record<string, number> };
type ServiceProbe = { available: false } | {
  available: true; freshness: "fresh" | "stale" | "unknown"; overall_sr_pct: number; total_requested: number;
};

type DaemonState = {
  running: boolean | null;
  attached: boolean | null;
  running_mode: string;
  running_gen?: string;
  health: string;
  health_reason?: string;
  pending_confirm: boolean;
  confirm_remaining_s: number;
  active_topology: Topology | null;
  topology?: Exclude<Topology, "standby">;
  out_if: string;
  in_if: string;
  xdp_out?: string;
  xdp_in?: string;
  xdp_policy?: string;
};

export type Status = DaemonState & {
  available: boolean;
  instance_id?: string;
  candidate_generation?: string;
  running_revision?: string;
  persist_id?: string | null;
  candidate_locked?: boolean;
  candidate_lock_owner?: string;
  candidate_lock_ttl_s?: number;
  directional_verdicts?: boolean;
  observed_ms?: number;
  sample_age_ms?: number;
  session_expires_in_s?: number;
  revision: string;
  version?: string;
  build_profile?: string;
  logging?: string;
  v5_mode?: string;
  macro_engine?: string;
  window_ms?: string;
  flags_parsed?: Record<string, boolean>;
  commit_preparing?: boolean;
  mode_switch?: string;
  commit_preparation?: string;
  confirm_probe?: string;
  confirm_recovery?: string;
  persistence?: string;
};

export type Engine = { available: false } | {
  available: true;
  v5_mode: string;
  macro_engine: string;
  ml_ready: boolean;
  pop_ready_obs: number;
  pop_total_ref: number;
  micro_blocked_cnt: number;
  micro_probation_cnt: number;
  override_triggered: boolean;
};

type Live = DaemonState & {
  ok: boolean;
  ts: number;
  window_ms?: string;
  traffic: Sample | null;
  interface_rates: Record<string, InterfaceRate>;
  verdict_breakdown: VerdictBreakdown | null;
  modes: Vector[];
  recent_events: Threat[];
};

type HostResources = {
  hostname?: string;
  cpu_percent: number | null;
  memory: { used_bytes: number; total_bytes: number; used_percent: number } | null;
  load_1m: number;
  webui_rss_mb: number;
  daemon: { rss_bytes: number | null; uptime_s: number | null } | null;
};

export type Dashboard = Pick<Live, "ok" | "ts" | "traffic" | "modes" | "recent_events" | "interface_rates" | "verdict_breakdown"> & {
  services: { ok: boolean; services: Service[] } | null;
  service_probe: ServiceProbe;
  status: Status;
  series: LivePoint[];
  blocked_count: number | null;
  blocks: { available: boolean; truncated: boolean; entries: FieldMap[]; error: string };
  v5: Engine;
  v5_sources: { available: boolean; truncated: boolean; sources: Source[] };
  tcp_observer: { available: boolean; active: boolean; sk_established_cnt: string };
  storage: { state: string; event?: {
    state: string; available_bytes?: string; total_bytes?: string; dropped_records?: string; write_errors?: string;
  } } | null;
  host: HostResources;
  auth_role: AuthRole;
};

export type Review = {
  candidate: Config;
  running: Config;
  status: Status;
  candidate_services: Service[];
  running_services: Service[];
  revisions: Revision[];
  revisions_supported: boolean;
  candidate_base_revision: string;
  diff?: AuthoritativeDiff;
  has_changes?: boolean;
  acl_diff?: AuthoritativeDiff["acl_changes"];
};

export const WINDOW_SECONDS = 300;
const POLL_MS = 2000;
const SSE_INITIAL_BACKOFF_MS = 1000;
const SSE_MAX_BACKOFF_MS = 30000;

type SyncFingerprint = {
  candidate_generation: string;
  running_revision: string;
  candidate_locked: boolean | null;
  persist_id: string | null;
  running_gen: string;
  pending_confirm: boolean | null;
};

export function useEventStream(enabled: boolean, onSyncChange: () => void) {
  const [connected, setConnected] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [lastChangeReason, setLastChangeReason] = useState("");
  const [lastEventAt, setLastEventAt] = useState(0);
  const onChangeRef = useRef(onSyncChange);
  onChangeRef.current = onSyncChange;

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") {
      setConnected(false);
      setReconnecting(false);
      return;
    }
    let closed = false;
    let source: EventSource | null = null;
    let reconnectTimer: number | undefined;
    let probeAbort: AbortController | null = null;
    let last: SyncFingerprint | null = null;
    let backoffMs = SSE_INITIAL_BACKOFF_MS;
    let openedSinceConnect = false;
    let consecutiveCloses = 0;
    let pausedForHidden = false;

    function clearReconnectTimer() {
      if (reconnectTimer !== undefined) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = undefined;
      }
    }

    function closeSource() {
      if (source) {
        source.close();
        source = null;
      }
    }

    function abortProbe() {
      if (probeAbort) {
        probeAbort.abort();
        probeAbort = null;
      }
    }

    function scheduleReconnect() {
      if (closed || document.hidden) return;
      clearReconnectTimer();
      setReconnecting(true);
      const jittered = Math.min(SSE_MAX_BACKOFF_MS, Math.round(backoffMs * (0.85 + Math.random() * 0.3)));
      backoffMs = Math.min(SSE_MAX_BACKOFF_MS, backoffMs * 2);
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        connect();
      }, jittered);
    }

    async function probeAuthAndReconnect() {
      abortProbe();
      const ctrl = new AbortController();
      probeAbort = ctrl;
      try {
        const resp = await fetch("/api/v1/status", { cache: "no-store", signal: ctrl.signal });
        if (resp.status === 401) {
          closed = true;
          clearReconnectTimer();
          closeSource();
          setConnected(false);
          setReconnecting(false);
          endBrowserSession();
          return;
        }
      } catch {
        // Network or abort error: fall through to scheduled reconnect if still active.
      } finally {
        if (probeAbort === ctrl) probeAbort = null;
      }
      if (!closed && !document.hidden) scheduleReconnect();
    }

    function handlePayload(raw: string) {
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(raw);
      } catch {
        return;
      }
      if (!payload || typeof payload !== "object") return;
      const now = Date.now();
      setLastEventAt(now);
      const next: SyncFingerprint = {
        candidate_generation: payload.candidate_generation != null ? String(payload.candidate_generation) : "",
        running_revision: payload.running_revision != null ? String(payload.running_revision) : "",
        candidate_locked: typeof payload.candidate_locked === "boolean" ? payload.candidate_locked : null,
        persist_id: typeof payload.persist_id === "string" ? payload.persist_id : null,
        running_gen: payload.running_gen != null ? String(payload.running_gen) : "",
        pending_confirm: typeof payload.pending_confirm === "boolean" ? payload.pending_confirm : null,
      };
      const hasSyncFields = Boolean(
        next.candidate_generation || next.running_revision || next.candidate_locked !== null ||
        next.persist_id !== null || next.running_gen || next.pending_confirm !== null,
      );
      if (!hasSyncFields) return;
      if (last) {
        const changed: string[] = [];
        if (last.candidate_generation !== next.candidate_generation) changed.push("candidate_generation");
        if (last.running_revision !== next.running_revision) changed.push("running_revision");
        if (last.candidate_locked !== next.candidate_locked) changed.push("candidate_locked");
        if (last.persist_id !== next.persist_id) changed.push("persist_id");
        if (last.running_gen !== next.running_gen) changed.push("running_gen");
        if (last.pending_confirm !== next.pending_confirm) changed.push("pending_confirm");
        const rawReason =
          typeof payload.change_reason === "string" && payload.change_reason.trim()
            ? payload.change_reason.trim()
            : typeof payload.reason === "string" && payload.reason.trim()
              ? payload.reason.trim()
              : "";
        if (changed.length > 0 || rawReason) {
          setLastChangeReason(rawReason || changed.join(","));
          onChangeRef.current();
        }
      }
      last = next;
    }

    function connect() {
      if (closed || document.hidden) return;
      clearReconnectTimer();
      closeSource();
      openedSinceConnect = false;
      const es = new EventSource("/api/v1/events");
      source = es;
      es.onopen = () => {
        if (closed || source !== es) return;
        openedSinceConnect = true;
        consecutiveCloses = 0;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
        setConnected(true);
        setReconnecting(false);
      };
      es.onmessage = event => {
        if (!closed && source === es && typeof event.data === "string") handlePayload(event.data);
      };
      es.addEventListener("telemetry", event => {
        if (!closed && source === es && event instanceof MessageEvent && typeof event.data === "string") handlePayload(event.data);
      });
      es.onerror = () => {
        if (closed || source !== es) return;
        setConnected(false);
        closeSource();
        if (!openedSinceConnect) {
          consecutiveCloses += 1;
        } else {
          consecutiveCloses = 0;
        }
        if (consecutiveCloses >= 2) {
          setReconnecting(true);
          void probeAuthAndReconnect();
        } else {
          scheduleReconnect();
        }
      };
    }

    function handleVisibilityChange() {
      if (closed) return;
      if (document.hidden) {
        pausedForHidden = true;
        clearReconnectTimer();
        abortProbe();
        closeSource();
        setConnected(false);
        setReconnecting(false);
      } else if (pausedForHidden || !source) {
        pausedForHidden = false;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
        consecutiveCloses = 0;
        setLastChangeReason("visibility_resync");
        setLastEventAt(Date.now());
        connect();
      }
    }

    document.addEventListener("visibilitychange", handleVisibilityChange);
    if (document.hidden) {
      pausedForHidden = true;
    } else {
      connect();
    }

    return () => {
      closed = true;
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      setConnected(false);
      setReconnecting(false);
      clearReconnectTimer();
      abortProbe();
      closeSource();
    };
  }, [enabled]);

  return { connected, reconnecting, lastChangeReason, lastEventAt };
}

export function latestVectorWindows(live: Live | null, windowMs?: string) {
  const windows = new Map<string, VectorWindow>();
  if (!live?.attached || !live.traffic) return windows;

  const sampleTime = Number(safeBigInt(live.traffic.sample_ns) / 1_000_000n) / 1000;
  const attachedAt = Number(live.traffic.attachment);
  const seconds = Number(live.window_ms ?? windowMs) / 1000;
  const duration = Number.isFinite(seconds) && seconds > 0 ? seconds : null;
  const enforce = live.running_mode === "enforce" ? 1 : live.running_mode === "observe" ? 0 : null;
  if (enforce === null) return windows;

  const lookback = Math.max(duration ?? 0, 1) * 2 + (4 * POLL_MS) / 1000;
  const earliest = Math.max(sampleTime - lookback, Number.isFinite(attachedAt) ? attachedAt : 0);
  const matchedGen = new Map<string, boolean>();

  for (const event of live.recent_events) {
    const { t, off_pkts: offered, would_drop: rejected, mode } = event;
    const end = event.window_end_s ?? t;
    if (
      event.ev !== "window" ||
      !event.class ||
      (event.enforce != null && event.enforce !== enforce) ||
      event.valid === 0 ||
      t > sampleTime + 2 ||
      end < earliest ||
      offered == null ||
      rejected == null
    ) {
      continue;
    }

    const name = event.class.toLowerCase();
    const isCurrentGen = !event.generation || !live.running_gen || event.generation === live.running_gen;
    const prev = windows.get(name);
    const prevIsCurrentGen = matchedGen.get(name) ?? false;

    const shouldReplace =
      !prev ||
      (isCurrentGen && !prevIsCurrentGen) ||
      (isCurrentGen === prevIsCurrentGen && end >= prev.end) ||
      (!isCurrentGen && prevIsCurrentGen && end > prev.end + (duration ?? 1));

    if (shouldReplace) {
      const interval = event.duration_s ?? duration;
      windows.set(name, {
        t,
        end,
        duration: interval,
        offered,
        rejected,
        pps: interval === null ? null : offered / interval,
        mode,
      });
      matchedGen.set(name, isCurrentGen);
    }
  }
  return windows;
}

function shadowRate(windows: Map<string, VectorWindow>) {
  const first = windows.get(vectors[0]);
  if (!first?.duration) return null;
  let rejected = 0;
  for (const name of vectors) {
    const window = windows.get(name);
    if (!window || window.end !== first.end || window.duration !== first.duration) return null;
    rejected += window.rejected;
  }
  return rejected / first.duration;
}

function delta(previous: Sample, next: Sample): Rates | null {
  const elapsed = Number(safeBigInt(next.sample_ns) - safeBigInt(previous.sample_ns)) / 1e9;
  if (elapsed < 0.05 || elapsed > 15) return null;
  const rx = Number(safeBigInt(next.rx) - safeBigInt(previous.rx)) / elapsed;
  const pass = Number(safeBigInt(next.pass) - safeBigInt(previous.pass)) / elapsed;
  const drop = Number(safeBigInt(next.drop) - safeBigInt(previous.drop)) / elapsed;
  return Math.min(rx, pass, drop) < 0 ? null : { rx, pass, drop };
}

type Traffic = {
  sample: Sample | null;
  sampleAt: number | null;
  rates: Rates | null;
  points: Point[];
  timelineEvents: TimelineEvent[];
  hydratedFromHistory: boolean;
};
const emptyTraffic: Traffic = {
  sample: null,
  sampleAt: null,
  rates: null,
  points: [],
  timelineEvents: [],
  hydratedFromHistory: false,
};

function trackTimelineEvents(events: TimelineEvent[], recent: Threat[], sample: Sample, sampleAt: number, from: number) {
  // The receipt time and monotonic sample time come from the same telemetry frame.
  const clock = Number(safeBigInt(sample.sample_ns) / 1_000_000n) / 1000;
  const attach = Number(sample.attachment);
  if (!Number.isFinite(attach) || !Number.isFinite(clock) || clock < attach) return events;

  const retained = new Map(events.map(event => [event.id, event]));
  for (const event of recent) {
    if ((event.ev !== "mode" && event.ev !== "block") || !Number.isFinite(event.t) ||
        event.t < attach || event.t > clock) continue;
    const t = Math.round(sampleAt + (event.t - clock) * 1000);
    if (t < from) continue;
    const id = JSON.stringify([sample.attachment, event.ev, event.t, event.class, event.mode, event.source]);
    if (!retained.has(id)) retained.set(id, { id, t, event });
  }
  return [...retained.values()].sort((a, b) => a.t - b.t).slice(-150);
}

function appendTrafficPoint(points: Point[], point: Point) {
  const last = points.at(-1);
  if (last && point.t <= last.t) return;
  if (last && last.rx !== null && point.rx !== null && point.t - last.t > 15000) {
    points.push({ t: (last.t + point.t) / 2, rx: null, pass: null, drop: null });
  }
  points.push(point);
}

function mergeHistoryPoints(existing: Point[], history: LivePoint[], from: number, to: number): Point[] {
  const byTime = new Map<number, Point>();
  for (const point of history) {
    if (point.t >= from && point.t <= to) {
      byTime.set(point.t, point);
    }
  }
  for (const point of existing) {
    if (point.t >= from && point.t <= to && (point.rx !== null || point.pass !== null || point.drop !== null)) {
      byTime.set(point.t, point);
    }
  }
  const sorted = [...byTime.values()].sort((a, b) => a.t - b.t);
  const merged: Point[] = [];
  for (const point of sorted) appendTrafficPoint(merged, point);
  return merged;
}

function trackTraffic(traffic: Traffic, message: Live, shadow: number | null, interrupted: boolean,
  history: LivePoint[] = []): Traffic {
  if (!message.attached) return emptyTraffic;
  const previous = traffic.sample;
  const sample = message.traffic;
  const t = message.ts * 1000;
  const from = t - WINDOW_SECONDS * 1000;
  const reset = Boolean(sample && (sample.attachment !== previous?.attachment || sample.instance_id !== previous?.instance_id));
  const existingInWindow = traffic.points.filter(point => point.t >= from && point.t <= t);
  const existingDataCount = existingInWindow.filter(point => point.rx !== null).length;
  const historyInWindow = history.filter(point => point.t >= from && point.t <= t);

  let points: Point[];
  let hydratedFromHistory = reset ? false : traffic.hydratedFromHistory;
  if (reset) {
    points = [];
    for (const point of historyInWindow) appendTrafficPoint(points, point);
    hydratedFromHistory = historyInWindow.length > 0;
  } else if (historyInWindow.length > 0 && (!traffic.hydratedFromHistory || historyInWindow.length > existingDataCount)) {
    points = mergeHistoryPoints(existingInWindow, historyInWindow, from, t);
    hydratedFromHistory = true;
  } else {
    points = existingInWindow;
  }

  let timelineEvents = reset ? [] : traffic.timelineEvents.filter(event => event.t >= from);
  const addGap = (at = t) => {
    const last = points.at(-1);
    if (last && last.rx !== null) appendTrafficPoint(points, { t: at, rx: null, pass: null, drop: null });
  };
  if (interrupted && !reset) {
    const last = points.at(-1);
    if (last) addGap((last.t + t) / 2);
  }

  if (!sample) {
    addGap();
    return { ...traffic, rates: null, points, timelineEvents, hydratedFromHistory };
  }

  if (!previous || reset) {
    timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, sample, t, from);
    const latest = points.at(-1);
    const rates = latest && t - latest.t <= 15000 && latest.rx !== null && latest.pass !== null && latest.drop !== null
      ? { rx: latest.rx, pass: latest.pass, drop: latest.drop } : null;
    return { sample, sampleAt: t, rates, points, timelineEvents, hydratedFromHistory };
  }

  const sampleTime = safeBigInt(sample.sample_ns);
  const previousTime = safeBigInt(previous.sample_ns);
  if (sampleTime <= previousTime) {
    if (sampleTime === previousTime && traffic.sampleAt !== null) {
      timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, previous, traffic.sampleAt, from);
    }
    if (traffic.sampleAt !== null && t - traffic.sampleAt > 15000) {
      addGap();
      return { ...traffic, rates: null, points, timelineEvents, hydratedFromHistory };
    }
    return { ...traffic, points, timelineEvents, hydratedFromHistory };
  }

  const rates = delta(previous, sample);
  if (rates) appendTrafficPoint(points, { ...rates, shadow, t });
  else addGap();
  timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, sample, t, from);
  return { sample, sampleAt: t, rates, points, timelineEvents, hydratedFromHistory };
}

const sides = ["outside", "inside", "unknown"] as const;
const actions = ["pass", "drop", "tx", "redirect", "aborted"] as const;
export type Direction = typeof sides[number];
type DirectionCounts = Record<typeof actions[number], string> & { ifindex: number };
export type DirectionRates = Record<typeof actions[number], number> & { ifindex: number; rx: number };
type DirectionSample = {
  attachment: string; sample_ns: string; instance_id: string; directions: Record<Direction, DirectionCounts>;
};
type LiveFrame = Live & {
  auth_role: AuthRole;
  status: Status; directional?: DirectionSample | null;
};
export type ShellStatus = Pick<LiveFrame, "status" | "auth_role"> & {
  session_expires_in_s?: number;
};

function directionalRates(before: DirectionSample | null, now: DirectionSample | null): Partial<Record<Direction, DirectionRates>> {
  if (!before || !now || before.instance_id !== now.instance_id || before.attachment !== now.attachment) return {};
  function uint(value: unknown) { return typeof value === "string" && /^\d{1,20}$/.test(value); }
  if (!uint(before.sample_ns) || !uint(now.sample_ns)) return {};
  const elapsed = Number(safeBigInt(now.sample_ns) - safeBigInt(before.sample_ns)) / 1e9;
  if (elapsed < .05 || elapsed > 8) return {};
  const readings: Partial<Record<Direction, DirectionRates>> = {};
  for (const side of sides) {
    const a = before.directions?.[side], b = now.directions?.[side];
    if (!a || !b || a.ifindex !== b.ifindex || (b.ifindex === 0 && side !== "unknown") ||
        !actions.every(key => uint(a[key]) && uint(b[key]))) continue;
    const actionRates = Object.fromEntries(actions.map(key =>
      [key, Number(safeBigInt(b[key]) - safeBigInt(a[key])) / elapsed])) as Record<typeof actions[number], number>;
    const values = Object.values(actionRates);
    if (values.some(value => value < 0 || !Number.isFinite(value))) continue;
    readings[side] = { ...actionRates, ifindex: b.ifindex, rx: values.reduce((total, value) => total + value, 0) };
  }
  return readings;
}

export function useDashboard(enabled: boolean, revision: number) {
  const summary = useQuery<Dashboard>("overview", { enabled, interval: 12000, revision });
  const entry = useQuery<LiveFrame>("live", { enabled, interval: 2000, revision });
  const [traffic, setTraffic] = useState(emptyTraffic);
  const [directional, setDirectional] = useState<{ sample: DirectionSample | null; rates: ReturnType<typeof directionalRates> }>({ sample: null, rates: {} });
  const interrupted = useRef(false);
  const lastProcessedFrame = useRef<LiveFrame | null>(null);
  const frame = entry.data;
  const dashboard = summary.data;
  const dashboardRef = useRef(dashboard);
  dashboardRef.current = dashboard;
  const status = frame?.status ?? dashboard?.status;

  useEffect(() => {
    if (!enabled) {
      lastProcessedFrame.current = null;
      setTraffic(emptyTraffic);
      setDirectional({ sample: null, rates: {} });
      return;
    }
    if (!frame || entry.error) {
      if (entry.error) {
        lastProcessedFrame.current = null;
        interrupted.current = true;
        setDirectional({ sample: null, rates: {} });
      }
      return;
    }
    if (lastProcessedFrame.current === frame) return;
    lastProcessedFrame.current = frame;

    const trafficSample = frame.traffic && { ...frame.traffic, instance_id: frame.status.instance_id };
    const message = { ...frame, traffic: trafficSample };
    const shadow = frame.running_mode === "observe" ? shadowRate(latestVectorWindows(message)) : null;
    const gap = interrupted.current;
    interrupted.current = false;
    const currentDashboard = dashboardRef.current;
    const series = currentDashboard?.status.instance_id === frame.status.instance_id ? currentDashboard?.series : undefined;
    setTraffic(current => trackTraffic(current, message, shadow, gap, series));
    const sample = frame.directional ?? null;
    setDirectional(current => sample && current.sample && sample.sample_ns != null && sample.sample_ns === current.sample.sample_ns && sample.instance_id === current.sample.instance_id
      ? current : { sample, rates: directionalRates(current.sample, sample) });
  }, [enabled, frame, entry.error]);

  useEffect(() => {
    if (!enabled || !dashboard?.series?.length) return;
    if (frame && dashboard.status.instance_id && frame.status.instance_id &&
        dashboard.status.instance_id !== frame.status.instance_id) return;
    setTraffic(current => {
      if (!current.sample) return current;
      const t = current.sampleAt ?? (frame ? frame.ts * 1000 : Date.now());
      const from = t - WINDOW_SECONDS * 1000;
      const historyInWindow = dashboard.series.filter(point => point.t >= from && point.t <= t);
      if (!historyInWindow.length) return current;
      const existingDataCount = current.points.filter(point => point.t >= from && point.t <= t && point.rx !== null).length;
      if (current.hydratedFromHistory && historyInWindow.length <= existingDataCount) return current;
      const points = mergeHistoryPoints(current.points, historyInWindow, from, t);
      const latest = points.at(-1);
      const rates = current.rates ?? (
        latest && t - latest.t <= 15000 && latest.rx !== null && latest.pass !== null && latest.drop !== null
          ? { rx: latest.rx, pass: latest.pass, drop: latest.drop }
          : null
      );
      return { ...current, points, rates, hydratedFromHistory: true };
    });
  }, [enabled, dashboard, frame]);

  const error = Boolean(entry.error);
  const fresh = !error && Boolean(frame?.status.attached);
  const sameDirection = frame?.directional?.instance_id === directional.sample?.instance_id &&
    frame?.directional?.attachment === directional.sample?.attachment;
  const running = status?.running === true && !error;
  const vectorWindows = useMemo(
    () => latestVectorWindows(error ? null : frame, status?.window_ms),
    [error, frame, status?.window_ms],
  );
  return {
    status,
    engine: dashboard?.v5,
    tcp: dashboard?.tcp_observer,
    storage: dashboard?.storage,
    host: dashboard?.host,
    role: frame?.auth_role ?? dashboard?.auth_role,
    sample: traffic.sample,
    rates: fresh ? traffic.rates : null,
    directions: fresh && sameDirection ? directional.rates : {},
    points: traffic.points,
    vectors: error ? [] : frame?.modes ?? [],
    vectorWindows,
    shadowPps: status?.running_mode === "observe" ? shadowRate(vectorWindows) : null,
    interfaceRates: error ? undefined : frame?.interface_rates,
    breakdown: error ? null : frame?.verdict_breakdown,
    serviceCount: running && dashboard?.services?.ok ? dashboard.services.services.length : null,
    serviceProbe: running ? dashboard?.service_probe : undefined,
    timelineEvents: traffic.timelineEvents,
    lastSample: error ? null : frame?.ts ?? null,
    refreshing: entry.loading || entry.refreshing,
    error,
  };
}

export type DashboardView = ReturnType<typeof useDashboard>;
