import type { Topology } from "./topology";
import { useEffect, useRef, useState } from "preact/hooks";
import { useQuery, vectors, type Config, type FieldMap, type Revision, type Service, type Source } from "./api";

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
  directional_verdicts?: boolean;
  observed_ms?: number;
  sample_age_ms?: number;
  revision: string;
  abi?: string;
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
  tcp_observer: { available: boolean; active: boolean; sk_established_cnt: number };
  storage: { state: string; event?: {
    state: string; available_bytes?: number; total_bytes?: number; dropped_records?: number; write_errors?: number;
  } } | null;
  host: HostResources;
  auth_role: "operator" | "observer";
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
};

export const WINDOW_SECONDS = 300;
const POLL_MS = 2000;


function latestVectorWindows(live: Live | null, windowMs?: string) {
  const windows = new Map<string, VectorWindow>();
  if (!live?.attached || !live.traffic) return windows;

  const sampleTime = Number(live.traffic.sample_ns) / 1e9;
  const attachedAt = Number(live.traffic.attachment);
  const seconds = Number(live.window_ms ?? windowMs) / 1000;
  const duration = Number.isFinite(seconds) && seconds > 0 ? seconds : null;
  const enforce = live.running_mode === "enforce" ? 1 : live.running_mode === "observe" ? 0 : null;
  if (enforce === null) return windows;

  const earliest = Math.max(sampleTime - (duration ?? 0) - 2 * POLL_MS / 1000, Number.isFinite(attachedAt) ? attachedAt : 0);
  for (const event of live.recent_events) {
    const { t, off_pkts: offered, would_drop: rejected, mode } = event;
    const end = event.window_end_s ?? t;
    if (event.ev !== "window" || !event.class || event.enforce !== enforce || event.valid === 0 ||
        (event.generation && live.running_gen && event.generation !== live.running_gen) ||
        t > sampleTime + 1 || end < earliest || offered == null || rejected == null) continue;

    const name = event.class.toLowerCase();
    if (end >= (windows.get(name)?.end ?? -Infinity)) {
      const interval = event.duration_s ?? duration;
      windows.set(name, { t, end, duration: interval, offered, rejected, pps: interval === null ? null : offered / interval, mode });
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
  const elapsed = Number(BigInt(next.sample_ns) - BigInt(previous.sample_ns)) / 1e9;
  if (elapsed < 0.05 || elapsed > 15) return null;
  const rx = Number(BigInt(next.rx) - BigInt(previous.rx)) / elapsed;
  const pass = Number(BigInt(next.pass) - BigInt(previous.pass)) / elapsed;
  const drop = Number(BigInt(next.drop) - BigInt(previous.drop)) / elapsed;
  return Math.min(rx, pass, drop) < 0 ? null : { rx, pass, drop };
}

type Traffic = {
  sample: Sample | null;
  sampleAt: number | null;
  rates: Rates | null;
  points: Point[];
  timelineEvents: TimelineEvent[];
};
const emptyTraffic: Traffic = { sample: null, sampleAt: null, rates: null, points: [], timelineEvents: [] };

function trackTimelineEvents(events: TimelineEvent[], recent: Threat[], sample: Sample, sampleAt: number, from: number) {
  // The receipt time and monotonic sample time come from the same telemetry frame.
  const clock = Number(sample.sample_ns) / 1e9;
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

function trackTraffic(traffic: Traffic, message: Live, shadow: number | null, interrupted: boolean,
  history: LivePoint[] = []): Traffic {
  if (!message.attached) return emptyTraffic;
  const previous = traffic.sample;
  const sample = message.traffic;
  const t = message.ts * 1000;
  const from = t - WINDOW_SECONDS * 1000;
  const reset = sample && (sample.attachment !== previous?.attachment || sample.instance_id !== previous?.instance_id);
  const fromHistory = reset || !traffic.points.length;
  const recent = (fromHistory ? history : traffic.points).filter(point => point.t >= from && point.t <= t);
  const points: Point[] = fromHistory ? [] : recent;
  if (fromHistory) for (const point of recent) appendTrafficPoint(points, point);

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
    return { ...traffic, rates: null, points, timelineEvents };
  }

  if (!previous || reset) {
    timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, sample, t, from);
    const latest = points.at(-1);
    const rates = latest && t - latest.t <= 15000 && latest.rx !== null && latest.pass !== null && latest.drop !== null
      ? { rx: latest.rx, pass: latest.pass, drop: latest.drop } : null;
    return { sample, sampleAt: t, rates, points, timelineEvents };
  }

  const sampleTime = BigInt(sample.sample_ns);
  const previousTime = BigInt(previous.sample_ns);
  if (sampleTime <= previousTime) {
    if (sampleTime === previousTime && traffic.sampleAt !== null) {
      timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, previous, traffic.sampleAt, from);
    }
    if (traffic.sampleAt !== null && t - traffic.sampleAt > 15000) {
      addGap();
      return { ...traffic, rates: null, points, timelineEvents };
    }
    return { ...traffic, points, timelineEvents };
  }

  const rates = delta(previous, sample);
  if (rates) appendTrafficPoint(points, { ...rates, shadow, t });
  else addGap();
  timelineEvents = trackTimelineEvents(timelineEvents, message.recent_events, sample, t, from);
  return { sample, sampleAt: t, rates, points, timelineEvents };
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
  auth_role: "operator" | "observer";
  status: Status; directional?: DirectionSample | null;
};
export type ShellStatus = Pick<LiveFrame, "status" | "auth_role">;

function directionalRates(before: DirectionSample | null, now: DirectionSample | null): Partial<Record<Direction, DirectionRates>> {
  if (!before || !now || before.instance_id !== now.instance_id || before.attachment !== now.attachment) return {};
  function uint(value: unknown) { return typeof value === "string" && /^\d{1,20}$/.test(value); }
  if (!uint(before.sample_ns) || !uint(now.sample_ns)) return {};
  const elapsed = Number(BigInt(now.sample_ns) - BigInt(before.sample_ns)) / 1e9;
  if (elapsed < .05 || elapsed > 8) return {};
  const readings: Partial<Record<Direction, DirectionRates>> = {};
  for (const side of sides) {
    const a = before.directions?.[side], b = now.directions?.[side];
    if (!a || !b || a.ifindex !== b.ifindex || (b.ifindex === 0 && side !== "unknown") ||
        !actions.every(key => uint(a[key]) && uint(b[key]))) continue;
    const actionRates = Object.fromEntries(actions.map(key =>
      [key, Number(BigInt(b[key]) - BigInt(a[key])) / elapsed])) as Record<typeof actions[number], number>;
    const values = Object.values(actionRates);
    if (values.some(value => value < 0 || !Number.isFinite(value))) continue;
    readings[side] = { ...actionRates, ifindex: b.ifindex, rx: values.reduce((total, value) => total + value, 0) };
  }
  return readings;
}

export function useDashboard(enabled: boolean, revision: number) {
  const summary = useQuery<Dashboard>("v2/overview", { enabled, interval: 12000, revision });
  const entry = useQuery<LiveFrame>("v2/live", { enabled, interval: 2000, revision });
  const [traffic, setTraffic] = useState(emptyTraffic);
  const [directional, setDirectional] = useState<{ sample: DirectionSample | null; rates: ReturnType<typeof directionalRates> }>({ sample: null, rates: {} });
  const interrupted = useRef(false);
  const frame = entry.data;
  const dashboard = summary.data;
  const status = frame?.status ?? dashboard?.status;

  useEffect(() => {
    if (!enabled) {
      setTraffic(emptyTraffic);
      setDirectional({ sample: null, rates: {} });
      return;
    }
    if (!frame || entry.error) {
      if (entry.error) {
        interrupted.current = true;
        setDirectional({ sample: null, rates: {} });
      }
      return;
    }
    const trafficSample = frame.traffic && { ...frame.traffic, instance_id: frame.status.instance_id };
    const message = { ...frame, traffic: trafficSample };
    const shadow = frame.running_mode === "observe" ? shadowRate(latestVectorWindows(message)) : null;
    const gap = interrupted.current;
    interrupted.current = false;
    const series = dashboard?.status.instance_id === frame.status.instance_id ? dashboard?.series : undefined;
    setTraffic(current => trackTraffic(current, message, shadow, gap, series));
    const sample = frame.directional ?? null;
    setDirectional(current => sample && sample.sample_ns === current.sample?.sample_ns && sample.instance_id === current.sample.instance_id
      ? current : { sample, rates: directionalRates(current.sample, sample) });
  }, [enabled, frame, entry.error, dashboard]);

  const error = Boolean(entry.error);
  const fresh = !error && Boolean(frame?.status.attached);
  const sameDirection = frame?.directional?.instance_id === directional.sample?.instance_id &&
    frame?.directional?.attachment === directional.sample?.attachment;
  const running = status?.running === true && !error;
  const vectorWindows = latestVectorWindows(error ? null : frame, status?.window_ms);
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
    refreshing: entry.loading,
    error,
  };
}

export type DashboardView = ReturnType<typeof useDashboard>;
