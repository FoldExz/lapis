import { endBrowserSession } from "./api";
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";

export type CliTuiDescriptor = {
  mode: "traffic" | "latency";
  live: boolean;
  interval_ms: number;
  stream_url: string;
};

type TrafficTab = 0 | 1 | 2;
type LatencySource = "combined" | "passive" | "active";
type LatencyHeatMode = "density" | "cumulative";
type ConnectionState = "LIVE" | "PAUSED" | "RECONNECTING" | "OFFLINE";

type Rgb = readonly [number, number, number];
type SeriesPalette = {
  stroke: Rgb;
  fill: Rgb;
};

const MAX_TRAFFIC_POINTS = 120;
const MAX_VNSTAT_BUCKETS = 16;
const VNSTAT_BUCKET_SEC = 10;
const MIN_INTERVAL_MS = 1000;
const MAX_INTERVAL_MS = 10000;
const INTERVAL_STEPS = [1000, 2000, 3000, 5000, 10000] as const;

const PROTO_NAMES = ["TCP", "DNS", "ARP", "ICMP", "UDP"] as const;
const THEME_NAMES = ["Lapis", "Neon", "Soft"] as const;

/* Exact 3-theme 5-series Grafana palettes from src/cli/lapisctl_tui.h (TUI_PALETTES) */
const TUI_PALETTES: readonly (readonly SeriesPalette[])[] = [
  /* Theme 0: Lapis (Grafana bright top-edge stroke + muted body fill) */
  [
    { stroke: [96, 165, 250], fill: [37, 99, 175] },   /* TCP:  Sky Blue / Deep Navy */
    { stroke: [74, 222, 128], fill: [21, 128, 61] },   /* DNS:  Emerald  / Deep Forest */
    { stroke: [192, 132, 252], fill: [126, 58, 186] }, /* ARP:  Lavender / Deep Plum */
    { stroke: [251, 146, 60], fill: [180, 75, 24] },   /* ICMP: Orange   / Burnt Rust */
    { stroke: [250, 204, 21], fill: [185, 125, 14] },  /* UDP:  Yellow   / Warm Gold */
  ],
  /* Theme 1: Neon */
  [
    { stroke: [56, 189, 248], fill: [14, 116, 180] },  /* TCP:  Electric Cyan-Blue */
    { stroke: [34, 197, 94], fill: [21, 148, 68] },    /* DNS:  Neon Green */
    { stroke: [232, 121, 249], fill: [162, 28, 175] }, /* ARP:  Hot Magenta */
    { stroke: [244, 63, 94], fill: [190, 18, 60] },    /* ICMP: Hot Rose-Red */
    { stroke: [253, 224, 71], fill: [202, 138, 4] },   /* UDP:  Laser Yellow */
  ],
  /* Theme 2: Soft / Nord */
  [
    { stroke: [136, 192, 208], fill: [76, 106, 138] }, /* TCP:  Frost Blue */
    { stroke: [163, 190, 140], fill: [84, 112, 76] },  /* DNS:  Sage Green */
    { stroke: [180, 142, 173], fill: [104, 76, 102] }, /* ARP:  Muted Mauve */
    { stroke: [208, 135, 112], fill: [128, 74, 60] },  /* ICMP: Terracotta */
    { stroke: [235, 203, 139], fill: [148, 122, 74] }, /* UDP:  Warm Sand */
  ],
];

const PASS_PALETTE: SeriesPalette = { stroke: [74, 222, 128], fill: [21, 128, 61] };
const DROP_PALETTE: SeriesPalette = { stroke: [248, 113, 113], fill: [127, 29, 29] };

const LAT_BUCKET_COUNT = 10;
const LAT_MAX_SLICES = 120;
const LAT_BUCKET_LABELS: readonly string[] = [
  "< 1 ms",
  "2 ms",
  "5 ms",
  "10 ms",
  "25 ms",
  "50 ms",
  "100 ms",
  "250 ms",
  "1 s",
  "> 1 s",
];

/* Exact 8-stop Grafana Latency Heatmap spectrum from src/cli/lapisctl_lat_tui.h (lat_heat_rgb) */
const LAT_HEAT_STOPS: ReadonlyArray<readonly [number, number, number, number]> = [
  [0.00, 36, 28, 56],   /* deep dark plum-indigo */
  [0.14, 63, 49, 138],  /* indigo */
  [0.28, 52, 98, 224],  /* royal blue */
  [0.42, 29, 194, 214], /* cyan */
  [0.56, 86, 235, 112], /* bright green */
  [0.72, 245, 218, 48], /* warm yellow */
  [0.86, 245, 118, 22], /* vibrant orange */
  [1.00, 178, 18, 14],  /* deep crimson red */
];

function latHeatRgb(t: number): Rgb {
  if (!Number.isFinite(t) || t <= 0) {
    return [LAT_HEAT_STOPS[0][1], LAT_HEAT_STOPS[0][2], LAT_HEAT_STOPS[0][3]];
  }
  if (t >= 1) {
    const last = LAT_HEAT_STOPS[LAT_HEAT_STOPS.length - 1];
    return [last[1], last[2], last[3]];
  }
  for (let i = 0; i < LAT_HEAT_STOPS.length - 1; i++) {
    const a = LAT_HEAT_STOPS[i];
    const b = LAT_HEAT_STOPS[i + 1];
    if (t >= a[0] && t <= b[0]) {
      const f = (t - a[0]) / (b[0] - a[0]);
      return [
        Math.round(a[1] + f * (b[1] - a[1])),
        Math.round(a[2] + f * (b[2] - a[2])),
        Math.round(a[3] + f * (b[3] - a[3])),
      ];
    }
  }
  return [178, 18, 14];
}

function rgbStr(c: Rgb, alpha?: number): string {
  if (alpha === undefined) return `rgb(${c[0]}, ${c[1]}, ${c[2]})`;
  return `rgba(${c[0]}, ${c[1]}, ${c[2]}, ${alpha})`;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function toFiniteNumber(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function pickNum(sources: Record<string, unknown>[], keys: string[]): number | null {
  for (const src of sources) {
    for (const k of keys) {
      if (k in src) {
        const n = toFiniteNumber(src[k]);
        if (n !== null) return n;
      }
    }
  }
  return null;
}

function pickStr(sources: Record<string, unknown>[], keys: string[]): string {
  for (const src of sources) {
    for (const k of keys) {
      const v = src[k];
      if (typeof v === "string" && v.trim() !== "") return v.trim();
      if (typeof v === "number" && Number.isFinite(v)) return String(v);
    }
  }
  return "";
}

function formatRate(pps: number): string {
  if (!Number.isFinite(pps) || pps < 0) return "0.0";
  if (pps >= 1_000_000) return `${(pps / 1_000_000).toFixed(2)}M`;
  if (pps >= 1_000) return `${(pps / 1_000).toFixed(1)}k`;
  return pps.toFixed(1);
}

function formatBps(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 B/s";
  const bits = bps * 8;
  if (bits >= 1_000_000_000) return `${(bits / 1_000_000_000).toFixed(2)} Gbps`;
  if (bits >= 1_000_000) return `${(bits / 1_000_000).toFixed(2)} Mbps`;
  if (bits >= 1_000) return `${(bits / 1_000).toFixed(1)} Kbps`;
  return `${Math.round(bits)} bps`;
}

function formatCount(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "0";
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2)}G`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return Math.round(n).toLocaleString("en-US");
}

function formatClock(tsSec: number): string {
  if (!Number.isFinite(tsSec) || tsSec <= 0) return "--:--:--";
  const d = new Date(tsSec > 1e12 ? tsSec : tsSec * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function formatMs(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return "0.00";
  return val.toFixed(2);
}

function buildStreamUrl(
  baseUrl: string,
  intervalMs: number,
  mode: "traffic" | "latency",
  latSource: LatencySource,
): string {
  try {
    const origin = typeof window !== "undefined" ? window.location.origin : "http://localhost";
    const parsed = new URL(baseUrl, origin);
    parsed.searchParams.set("interval_ms", String(intervalMs));
    if (mode === "latency") {
      parsed.searchParams.set("source", latSource);
    }
    if (parsed.origin === origin) {
      return `${parsed.pathname}${parsed.search}`;
    }
    return parsed.toString();
  } catch {
    const sep = baseUrl.includes("?") ? "&" : "?";
    const extra = mode === "latency" ? `&source=${encodeURIComponent(latSource)}` : "";
    return `${baseUrl}${sep}interval_ms=${intervalMs}${extra}`;
  }
}

function stepInterval(current: number, direction: "faster" | "slower"): number {
  const clamped = Math.max(MIN_INTERVAL_MS, Math.min(MAX_INTERVAL_MS, current));
  if (direction === "faster") {
    for (let i = INTERVAL_STEPS.length - 1; i >= 0; i--) {
      if (INTERVAL_STEPS[i] < clamped) return INTERVAL_STEPS[i];
    }
    return MIN_INTERVAL_MS;
  }
  for (let i = 0; i < INTERVAL_STEPS.length; i++) {
    if (INTERVAL_STEPS[i] > clamped) return INTERVAL_STEPS[i];
  }
  return MAX_INTERVAL_MS;
}

/* ==========================================================================
   Traffic Data Model & Cumulative Counter Delta Engine
   ========================================================================== */

type TrafficPoint = {
  tsSec: number;
  rxPps: number;
  passPps: number;
  dropPps: number;
  rxBps: number;
  outPps: number;
  inPps: number;
  outPassPps: number;
  outDropPps: number;
  inPassPps: number;
  inDropPps: number;
  protoPps: [number, number, number, number, number];
  protoDropPps: [number, number, number, number, number];
};

type VnStatBucket = {
  startTs: number;
  rxPkts: number;
  passPkts: number;
  dropPkts: number;
  sumRxPps: number;
  ticks: number;
};

type TrafficClassRow = {
  name: string;
  mode: string;
  ratePps: number | null;
  dropPct: number | null;
};

type TrafficCountersSnapshot = {
  sampleSec: number;
  rxPkts: number | null;
  passPkts: number | null;
  dropPkts: number | null;
  rxBytes: number | null;
  outPass: number | null;
  outDrop: number | null;
  inPass: number | null;
  inDrop: number | null;
  protoPass: (number | null)[];
  protoDrop: (number | null)[];
};

type TrafficEngineState = {
  points: TrafficPoint[];
  buckets: VnStatBucket[];
  prevCounters: TrafficCountersSnapshot | null;
  totalRxPkts: number;
  totalPassPkts: number;
  totalDropPkts: number;
  outIf: string;
  inIf: string;
  hostMode: boolean;
  protoSupported: boolean;
  blockedCount: string;
  tcpObsActive: boolean;
  classes: TrafficClassRow[];
  lastSampleSec: number;
};

function createEmptyTrafficState(): TrafficEngineState {
  return {
    points: [],
    buckets: [],
    prevCounters: null,
    totalRxPkts: 0,
    totalPassPkts: 0,
    totalDropPkts: 0,
    outIf: "out",
    inIf: "in",
    hostMode: false,
    protoSupported: false,
    blockedCount: "0",
    tcpObsActive: false,
    classes: [],
    lastSampleSec: 0,
  };
}

function collectTrafficSources(raw: unknown): Record<string, unknown>[] {
  if (!isRecord(raw)) return [];
  const out: Record<string, unknown>[] = [raw];
  const nestedKeys = [
    "data",
    "traffic",
    "summary",
    "counters",
    "directional",
    "class_traffic",
    "classes",
    "protocols",
    "proto",
    "status",
    "stats",
  ];
  for (const key of nestedKeys) {
    const val = raw[key];
    if (isRecord(val)) {
      out.push(val);
      if (isRecord(val.out)) out.push({ out_nested: val.out });
    }
  }
  return out;
}

function ingestTrafficFrame(
  prev: TrafficEngineState,
  raw: unknown,
  fallbackIntervalMs: number,
): TrafficEngineState {
  if (!isRecord(raw)) return prev;

  /* If frame carries a pre-populated history array (e.g. snapshot or initial burst) */
  let baseState = prev;
  if (Array.isArray(raw.history) && raw.history.length > 0 && prev.points.length === 0) {
    let st = prev;
    for (const item of raw.history) {
      if (!isRecord(item)) continue;
      const tVal = pickNum([item], ["t", "ts", "timestamp", "time"]);
      if (tVal === null || tVal <= 0) continue; /* skip count=N header rows */
      const hRx = pickNum([item], ["rx_pps", "rx", "rx_packets"]) ?? 0;
      const hPass = pickNum([item], ["pass_pps", "pass", "pass_packets"]) ?? 0;
      const hDrop = pickNum([item], ["drop_pps", "drop", "drop_packets"]) ?? 0;
      const tsSec = tVal > 1e12 ? tVal / 1000 : tVal;
      const pt: TrafficPoint = {
        tsSec,
        rxPps: hRx > 0 ? hRx : hPass + hDrop,
        passPps: hPass,
        dropPps: hDrop,
        rxBps: 0,
        outPps: hRx > 0 ? hRx : hPass + hDrop,
        inPps: 0,
        outPassPps: hPass,
        outDropPps: hDrop,
        inPassPps: 0,
        inDropPps: 0,
        protoPps: [0, 0, 0, 0, 0],
        protoDropPps: [0, 0, 0, 0, 0],
      };
      const nextPoints = [...st.points, pt].slice(-MAX_TRAFFIC_POINTS);
      st = { ...st, points: nextPoints };
    }
    baseState = { ...st, prevCounters: null };
    if (!isRecord(raw.traffic) && !isRecord(raw.directional) && !isRecord(raw.classes)) {
      return baseState;
    }
  }
  prev = baseState;

  const sources = collectTrafficSources(raw);
  const nowSec = Date.now() / 1000;

  let sampleSec = nowSec;
  const sampleNs = pickNum(sources, ["sample_ns", "ts_ns"]);
  if (sampleNs !== null && sampleNs > 1e12) {
    sampleSec = sampleNs / 1e9;
  } else {
    const tsVal = pickNum(sources, ["ts", "t", "timestamp", "time", "sample_ts"]);
    if (tsVal !== null && tsVal > 0) {
      sampleSec = tsVal > 1e12 ? tsVal / 1000 : tsVal;
    }
  }

  const rawDt =
    prev.prevCounters && sampleSec > prev.prevCounters.sampleSec
      ? sampleSec - prev.prevCounters.sampleSec
      : null;
  /* Ignore sub-150ms back-to-back frames (e.g. initialData immediately followed by first SSE tick)
     so counter deltas never divide by a tiny dt and create a false Y-axis spike. */
  if (rawDt !== null && rawDt < 0.15) {
    return prev;
  }
  const dtFromPrev =
    rawDt !== null
      ? Math.max(0.15, rawDt)
      : Math.max(0.15, fallbackIntervalMs / 1000);

  /* Cumulative counters */
  const rxPkts = pickNum(sources, ["rx_packets", "rx_pkts", "total_packets", "packets", "rx"]);
  const passPkts = pickNum(sources, ["pass_packets", "pass_pkts", "xdp_pass", "pass"]);
  const dropPkts = pickNum(sources, ["drop_packets", "drop_pkts", "xdp_drop", "drop"]);
  const rxBytes = pickNum(sources, ["rx_bytes", "total_bytes", "bytes"]);

  const dirObj = isRecord(raw.directional) ? raw.directional : null;
  const outObj =
    dirObj && isRecord(dirObj.outside)
      ? dirObj.outside
      : dirObj && isRecord(dirObj.out)
        ? dirObj.out
        : isRecord(raw.outside)
          ? raw.outside
          : isRecord(raw.out)
            ? raw.out
            : null;
  const inObj =
    dirObj && isRecord(dirObj.inside)
      ? dirObj.inside
      : dirObj && isRecord(dirObj.in)
        ? dirObj.in
        : isRecord(raw.inside)
          ? raw.inside
          : isRecord(raw.in)
            ? raw.in
            : null;

  const outPass =
    pickNum(sources, ["out_pass", "out_pass_packets", "wan_pass"]) ??
    (outObj ? pickNum([outObj], ["pass", "pass_packets", "pass_pkts"]) : null);
  const outDrop =
    pickNum(sources, ["out_drop", "out_drop_packets", "wan_drop"]) ??
    (outObj ? pickNum([outObj], ["drop", "drop_packets", "drop_pkts"]) : null);
  const inPass =
    pickNum(sources, ["in_pass", "in_pass_packets", "lan_pass"]) ??
    (inObj ? pickNum([inObj], ["pass", "pass_packets", "pass_pkts"]) : null);
  const inDrop =
    pickNum(sources, ["in_drop", "in_drop_packets", "lan_drop"]) ??
    (inObj ? pickNum([inObj], ["drop", "drop_packets", "drop_pkts"]) : null);

  const protoKeys = ["tcp", "dns", "arp", "icmp", "udp"] as const;
  const protoPass: (number | null)[] = protoKeys.map((k) =>
    pickNum(sources, [`${k}_pass`, `${k}_pass_packets`, `${k}_pass_pkts`]),
  );
  const protoDrop: (number | null)[] = protoKeys.map((k) =>
    pickNum(sources, [`${k}_drop`, `${k}_drop_packets`, `${k}_drop_pkts`]),
  );

  const deltaRate = (cur: number | null, old: number | null): number | null => {
    if (cur === null || old === null) return null;
    if (cur < old) return 0;
    return (cur - old) / dtFromPrev;
  };

  /* Pre-computed rate fields (preferred if explicitly provided, else derived from cumulative deltas) */
  let passPps =
    pickNum(sources, ["pass_pps", "xdp_pass_pps"]) ??
    deltaRate(passPkts, prev.prevCounters?.passPkts ?? null) ??
    0;
  let dropPps =
    pickNum(sources, ["drop_pps", "xdp_drop_pps"]) ??
    deltaRate(dropPkts, prev.prevCounters?.dropPkts ?? null) ??
    0;
  let rxPps =
    pickNum(sources, ["rx_pps", "total_pps", "pps"]) ??
    deltaRate(rxPkts, prev.prevCounters?.rxPkts ?? null) ??
    passPps + dropPps;
  if (rxPps === 0 && (passPps > 0 || dropPps > 0)) {
    rxPps = passPps + dropPps;
  }

  const rxBps =
    pickNum(sources, ["rx_bps", "bps", "bytes_per_sec"]) ??
    deltaRate(rxBytes, prev.prevCounters?.rxBytes ?? null) ??
    0;

  const outPassPps =
    pickNum(sources, ["out_pass_pps", "wan_pass_pps"]) ??
    (outObj ? pickNum([outObj], ["pass_pps"]) : null) ??
    deltaRate(outPass, prev.prevCounters?.outPass ?? null) ??
    0;
  const outDropPps =
    pickNum(sources, ["out_drop_pps", "wan_drop_pps"]) ??
    (outObj ? pickNum([outObj], ["drop_pps"]) : null) ??
    deltaRate(outDrop, prev.prevCounters?.outDrop ?? null) ??
    0;
  const inPassPps =
    pickNum(sources, ["in_pass_pps", "lan_pass_pps"]) ??
    (inObj ? pickNum([inObj], ["pass_pps"]) : null) ??
    deltaRate(inPass, prev.prevCounters?.inPass ?? null) ??
    0;
  const inDropPps =
    pickNum(sources, ["in_drop_pps", "lan_drop_pps"]) ??
    (inObj ? pickNum([inObj], ["drop_pps"]) : null) ??
    deltaRate(inDrop, prev.prevCounters?.inDrop ?? null) ??
    0;

  const outPps =
    pickNum(sources, ["out_pps", "wan_pps"]) ??
    (outObj ? pickNum([outObj], ["pps", "rx_pps"]) : null) ??
    (outPassPps + outDropPps > 0 ? outPassPps + outDropPps : rxPps);
  const inPps =
    pickNum(sources, ["in_pps", "lan_pps"]) ??
    (inObj ? pickNum([inObj], ["pps", "rx_pps"]) : null) ??
    inPassPps + inDropPps;

  const protoPps: [number, number, number, number, number] = [0, 0, 0, 0, 0];
  const protoDropPps: [number, number, number, number, number] = [0, 0, 0, 0, 0];
  let protoSupported = prev.protoSupported;

  const protoArray = Array.isArray(raw.proto_pps) ? raw.proto_pps : null;
  for (let i = 0; i < 5; i++) {
    const k = protoKeys[i];
    const directTotal =
      pickNum(sources, [`${k}_pps`]) ??
      (protoArray && i < protoArray.length ? toFiniteNumber(protoArray[i]) : null);
    const directPass = pickNum(sources, [`${k}_pass_pps`]);
    const directDrop = pickNum(sources, [`${k}_drop_pps`]);

    if (directTotal !== null || directPass !== null || directDrop !== null) {
      protoSupported = true;
      const dp = directDrop ?? 0;
      const pp = directPass ?? Math.max(0, (directTotal ?? 0) - dp);
      protoDropPps[i] = Math.max(0, dp);
      protoPps[i] = Math.max(0, directTotal ?? pp + dp);
    } else if (protoPass[i] !== null || protoDrop[i] !== null) {
      protoSupported = true;
      const pp = deltaRate(protoPass[i], prev.prevCounters?.protoPass[i] ?? null) ?? 0;
      const dp = deltaRate(protoDrop[i], prev.prevCounters?.protoDrop[i] ?? null) ?? 0;
      protoDropPps[i] = Math.max(0, dp);
      protoPps[i] = Math.max(0, pp + dp);
    }
  }

  /* Extract metadata */
  const outIf =
    pickStr(sources, ["out_if", "wan_if", "ingress_if", "iface"]) ||
    (outObj ? pickStr([outObj], ["ifname", "iface", "name"]) : "") ||
    prev.outIf;
  const inIf =
    pickStr(sources, ["in_if", "lan_if", "egress_if"]) ||
    (inObj ? pickStr([inObj], ["ifname", "iface", "name"]) : "") ||
    prev.inIf;
  const hostMode =
    raw.host_mode === true ||
    raw.mode === "host" ||
    (inIf === "" && prev.hostMode);
  const blockedCount = pickStr(sources, ["blocked_count", "active_blocks", "blocks"]) || prev.blockedCount;
  const tcpObsActive =
    raw.tcp_observer_active === true || raw.tcp_obs_active === true || prev.tcpObsActive;

  /* Parse class rows if present */
  let classes = prev.classes;
  const rawClasses = Array.isArray(raw.classes)
    ? raw.classes
    : isRecord(raw.traffic) && Array.isArray(raw.traffic.classes)
      ? raw.traffic.classes
      : null;
  if (rawClasses) {
    const parsed: TrafficClassRow[] = [];
    for (const row of rawClasses) {
      if (!isRecord(row)) continue;
      const name = pickStr([row], ["name", "class", "proto"]);
      if (!name) continue;
      parsed.push({
        name,
        mode: pickStr([row], ["mode", "state", "status"]) || "NORMAL",
        ratePps: pickNum([row], ["rate_pps", "pps", "rate"]),
        dropPct: pickNum([row], ["drop_pct", "drop_ratio"]),
      });
    }
    if (parsed.length > 0) classes = parsed;
  }

  const point: TrafficPoint = {
    tsSec: Math.floor(sampleSec),
    rxPps: Math.max(0, rxPps),
    passPps: Math.max(0, passPps),
    dropPps: Math.max(0, dropPps),
    rxBps: Math.max(0, rxBps),
    outPps: Math.max(0, outPps),
    inPps: Math.max(0, inPps),
    outPassPps: Math.max(0, outPassPps),
    outDropPps: Math.max(0, outDropPps),
    inPassPps: Math.max(0, inPassPps),
    inDropPps: Math.max(0, inDropPps),
    protoPps,
    protoDropPps,
  };

  const nextPoints =
    prev.points.length >= MAX_TRAFFIC_POINTS
      ? [...prev.points.slice(prev.points.length - MAX_TRAFFIC_POINTS + 1), point]
      : [...prev.points, point];

  /* Update 10s vnStat-style buckets */
  const tickRxDelta =
    rxPkts !== null && prev.prevCounters?.rxPkts !== null && prev.prevCounters && rxPkts >= prev.prevCounters.rxPkts
      ? rxPkts - prev.prevCounters.rxPkts
      : Math.round(point.rxPps * dtFromPrev);
  const tickPassDelta =
    passPkts !== null &&
    prev.prevCounters?.passPkts !== null &&
    prev.prevCounters &&
    passPkts >= prev.prevCounters.passPkts
      ? passPkts - prev.prevCounters.passPkts
      : Math.round(point.passPps * dtFromPrev);
  const tickDropDelta =
    dropPkts !== null &&
    prev.prevCounters?.dropPkts !== null &&
    prev.prevCounters &&
    dropPkts >= prev.prevCounters.dropPkts
      ? dropPkts - prev.prevCounters.dropPkts
      : Math.round(point.dropPps * dtFromPrev);

  const winStart = Math.floor(sampleSec / VNSTAT_BUCKET_SEC) * VNSTAT_BUCKET_SEC;
  const nextBuckets = prev.buckets.slice();
  const lastBucket = nextBuckets[nextBuckets.length - 1];
  if (lastBucket && lastBucket.startTs === winStart) {
    nextBuckets[nextBuckets.length - 1] = {
      startTs: lastBucket.startTs,
      rxPkts: lastBucket.rxPkts + Math.max(0, tickRxDelta),
      passPkts: lastBucket.passPkts + Math.max(0, tickPassDelta),
      dropPkts: lastBucket.dropPkts + Math.max(0, tickDropDelta),
      sumRxPps: lastBucket.sumRxPps + point.rxPps,
      ticks: lastBucket.ticks + 1,
    };
  } else {
    nextBuckets.push({
      startTs: winStart,
      rxPkts: Math.max(0, tickRxDelta),
      passPkts: Math.max(0, tickPassDelta),
      dropPkts: Math.max(0, tickDropDelta),
      sumRxPps: point.rxPps,
      ticks: 1,
    });
    if (nextBuckets.length > MAX_VNSTAT_BUCKETS) {
      nextBuckets.splice(0, nextBuckets.length - MAX_VNSTAT_BUCKETS);
    }
  }

  return {
    points: nextPoints,
    buckets: nextBuckets,
    prevCounters: {
      sampleSec,
      rxPkts,
      passPkts,
      dropPkts,
      rxBytes,
      outPass,
      outDrop,
      inPass,
      inDrop,
      protoPass,
      protoDrop,
    },
    totalRxPkts: rxPkts !== null ? rxPkts : prev.totalRxPkts + Math.max(0, tickRxDelta),
    totalPassPkts: passPkts !== null ? passPkts : prev.totalPassPkts + Math.max(0, tickPassDelta),
    totalDropPkts: dropPkts !== null ? dropPkts : prev.totalDropPkts + Math.max(0, tickDropDelta),
    outIf,
    inIf,
    hostMode,
    protoSupported,
    blockedCount,
    tcpObsActive,
    classes,
    lastSampleSec: sampleSec,
  };
}

/* ==========================================================================
   Latency Data Model & Frame Parser
   ========================================================================== */

type LatencySlice = {
  tsSec: number;
  buckets: number[];
};

type LatencyServiceRow = {
  svc: string;
  status: string;
  srPct: string;
  p50: string;
  p95: string;
  p99: string;
  max: string;
  samples: string;
};

type LatencyState = {
  passiveSamples: number;
  passiveP50: number | null;
  passiveP95: number | null;
  passiveP99: number | null;
  passiveMax: number | null;
  activeEnabled: boolean;
  activeIntervalMs: number | null;
  activeSamples: number;
  activeSrPct: number | null;
  activeP50: number | null;
  activeP95: number | null;
  activeP99: number | null;
  activeMax: number | null;
  services: LatencyServiceRow[];
  slices: LatencySlice[];
  lastSampleSec: number;
};

function createEmptyLatencyState(): LatencyState {
  return {
    passiveSamples: 0,
    passiveP50: null,
    passiveP95: null,
    passiveP99: null,
    passiveMax: null,
    activeEnabled: false,
    activeIntervalMs: null,
    activeSamples: 0,
    activeSrPct: null,
    activeP50: null,
    activeP95: null,
    activeP99: null,
    activeMax: null,
    services: [],
    slices: [],
    lastSampleSec: 0,
  };
}

function parseSliceArray(rawSlices: unknown): LatencySlice[] {
  if (!Array.isArray(rawSlices)) return [];
  const out: LatencySlice[] = [];
  for (const item of rawSlices) {
    if (!isRecord(item)) continue;
    const rawBuckets = Array.isArray(item.buckets)
      ? item.buckets
      : Array.isArray(item.b)
        ? item.b
        : typeof item.b === "string" && item.b.trim() !== ""
          ? item.b.split(",")
          : typeof item.buckets === "string" && item.buckets.trim() !== ""
            ? item.buckets.split(",")
            : null;
    if (!rawBuckets) continue;
    const buckets = new Array<number>(LAT_BUCKET_COUNT).fill(0);
    for (let i = 0; i < LAT_BUCKET_COUNT && i < rawBuckets.length; i++) {
      const n = toFiniteNumber(rawBuckets[i]);
      buckets[i] = n !== null && n > 0 ? Math.floor(n) : 0;
    }
    const tsRaw = toFiniteNumber(item.ts ?? item.t ?? item.timestamp) ?? Math.floor(Date.now() / 1000);
    const tsSec = tsRaw > 1e12 ? Math.floor(tsRaw / 1000) : Math.floor(tsRaw);
    out.push({ tsSec, buckets });
  }
  return out.slice(-LAT_MAX_SLICES);
}

function parseLatencyFrame(
  prev: LatencyState,
  raw: unknown,
  source: LatencySource,
): LatencyState {
  if (!isRecord(raw)) return prev;

  const sources: Record<string, unknown>[] = [raw];
  const latencyListSvcs: Record<string, unknown>[] = [];
  if (Array.isArray(raw.latency)) {
    for (const row of raw.latency) {
      if (!isRecord(row)) continue;
      if ("svc" in row || "service" in row) {
        latencyListSvcs.push(row);
      } else {
        sources.push(row);
      }
    }
  }
  for (const key of ["data", "summary", "latency", "passive", "active"]) {
    if (isRecord(raw[key])) sources.push(raw[key] as Record<string, unknown>);
  }
  const passiveObj = isRecord(raw.passive)
    ? raw.passive
    : isRecord(raw.summary) && isRecord(raw.summary.passive)
      ? raw.summary.passive
      : null;
  const activeObj = isRecord(raw.active)
    ? raw.active
    : isRecord(raw.summary) && isRecord(raw.summary.active)
      ? raw.summary.active
      : null;

  const passiveSamples =
    pickNum(sources, ["passive_samples"]) ??
    (passiveObj ? pickNum([passiveObj], ["samples", "count"]) : null) ??
    prev.passiveSamples;
  const passiveP50 =
    pickNum(sources, ["passive_p50_ms", "p50_ms"]) ??
    (passiveObj ? pickNum([passiveObj], ["p50_ms", "p50"]) : null) ??
    prev.passiveP50;
  const passiveP95 =
    pickNum(sources, ["passive_p95_ms", "p95_ms"]) ??
    (passiveObj ? pickNum([passiveObj], ["p95_ms", "p95"]) : null) ??
    prev.passiveP95;
  const passiveP99 =
    pickNum(sources, ["passive_p99_ms", "p99_ms"]) ??
    (passiveObj ? pickNum([passiveObj], ["p99_ms", "p99"]) : null) ??
    prev.passiveP99;
  const passiveMax =
    pickNum(sources, ["passive_max_ms", "max_ms"]) ??
    (passiveObj ? pickNum([passiveObj], ["max_ms", "max"]) : null) ??
    prev.passiveMax;

  const activeEnabledRaw =
    raw.active_enabled ??
    (isRecord(raw.summary) ? raw.summary.active_enabled : undefined) ??
    (activeObj ? activeObj.enabled : undefined);
  const activeEnabled =
    activeEnabledRaw === true || activeEnabledRaw === 1 || activeEnabledRaw === "1"
      ? true
      : activeEnabledRaw === false || activeEnabledRaw === 0 || activeEnabledRaw === "0"
        ? false
        : prev.activeEnabled;

  const activeIntervalMs =
    pickNum(sources, ["active_interval_ms"]) ??
    (activeObj ? pickNum([activeObj], ["interval_ms"]) : null) ??
    prev.activeIntervalMs;
  const activeSamples =
    pickNum(sources, ["active_samples"]) ??
    (activeObj ? pickNum([activeObj], ["samples", "count"]) : null) ??
    prev.activeSamples;
  const activeSrPct =
    pickNum(sources, ["active_sr_pct", "active_success_rate"]) ??
    (activeObj ? pickNum([activeObj], ["sr_pct", "success_rate"]) : null) ??
    prev.activeSrPct;
  const activeP50 =
    pickNum(sources, ["active_p50_ms"]) ??
    (activeObj ? pickNum([activeObj], ["p50_ms", "p50"]) : null) ??
    prev.activeP50;
  const activeP95 =
    pickNum(sources, ["active_p95_ms"]) ??
    (activeObj ? pickNum([activeObj], ["p95_ms", "p95"]) : null) ??
    prev.activeP95;
  const activeP99 =
    pickNum(sources, ["active_p99_ms"]) ??
    (activeObj ? pickNum([activeObj], ["p99_ms", "p99"]) : null) ??
    prev.activeP99;
  const activeMax =
    pickNum(sources, ["active_max_ms"]) ??
    (activeObj ? pickNum([activeObj], ["max_ms", "max"]) : null) ??
    prev.activeMax;

  /* Parse per-service latency rows */
  let services = prev.services;
  const rawServices = Array.isArray(raw.services)
    ? raw.services
    : isRecord(raw.summary) && Array.isArray(raw.summary.services)
      ? raw.summary.services
      : isRecord(raw.latency) && Array.isArray(raw.latency.services)
        ? raw.latency.services
        : latencyListSvcs.length > 0
          ? latencyListSvcs
          : null;
  if (rawServices) {
    const parsedSvcs: LatencyServiceRow[] = [];
    for (const item of rawServices) {
      if (!isRecord(item)) continue;
      const svc = pickStr([item], ["svc", "service", "name", "id"]);
      if (!svc) continue;
      parsedSvcs.push({
        svc,
        status: pickStr([item], ["status", "state"]) || "ok",
        srPct: pickStr([item], ["sr_pct", "success_rate"]) || "0.0",
        p50: pickStr([item], ["p50_ms", "p50"]) || "0.00",
        p95: pickStr([item], ["p95_ms", "p95"]) || "0.00",
        p99: pickStr([item], ["p99_ms", "p99"]) || "0.00",
        max: pickStr([item], ["max_ms", "max"]) || "0.00",
        samples: pickStr([item], ["samples", "count"]) || "0",
      });
    }
    services = parsedSvcs;
  }

  /* Parse 10-bucket heatmap slices */
  let slices = prev.slices;
  const historyObj = isRecord(raw.history) ? raw.history : null;
  const candidateSlices =
    (historyObj && isRecord(historyObj[source]) && Array.isArray((historyObj[source] as Record<string, unknown>).slices)
      ? (historyObj[source] as Record<string, unknown>).slices
      : null) ??
    (historyObj && Array.isArray(historyObj[source]) ? historyObj[source] : null) ??
    (historyObj && Array.isArray(historyObj.slices) ? historyObj.slices : null) ??
    (Array.isArray(raw.history) ? raw.history : null) ??
    (Array.isArray(raw.slices) ? raw.slices : null) ??
    (isRecord(raw.data) && Array.isArray(raw.data.slices) ? raw.data.slices : null);

  if (candidateSlices) {
    slices = parseSliceArray(candidateSlices);
  } else if (Array.isArray(raw.buckets)) {
    const one = parseSliceArray([{ ts: raw.ts ?? Date.now() / 1000, buckets: raw.buckets }]);
    if (one.length > 0) {
      slices = [...prev.slices, ...one].slice(-LAT_MAX_SLICES);
    }
  }

  return {
    passiveSamples,
    passiveP50,
    passiveP95,
    passiveP99,
    passiveMax,
    activeEnabled,
    activeIntervalMs,
    activeSamples,
    activeSrPct,
    activeP50,
    activeP95,
    activeP99,
    activeMax,
    services,
    slices,
    lastSampleSec: Date.now() / 1000,
  };
}

/* ==========================================================================
   Canvas Drawing Routines (100% CSP3-safe, zero inline CSS styles)
   ========================================================================== */

function setupHiDpiCanvas(
  canvas: HTMLCanvasElement,
  cssWidth: number,
  cssHeight: number,
): CanvasRenderingContext2D | null {
  const dpr = typeof window !== "undefined" ? Math.min(window.devicePixelRatio || 1, 2) : 1;
  const targetW = Math.max(1, Math.floor(cssWidth * dpr));
  const targetH = Math.max(1, Math.floor(cssHeight * dpr));
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

function drawTrafficCanvas(
  canvas: HTMLCanvasElement,
  width: number,
  height: number,
  points: TrafficPoint[],
  tab: TrafficTab,
  lineMode: boolean,
  themeIdx: number,
  outIf: string,
  inIf: string,
  hostMode: boolean,
): void {
  const ctx = setupHiDpiCanvas(canvas, width, height);
  if (!ctx) return;

  const BG = "#111217";
  const GRID = "#232734";
  const AXIS = "#33394A";
  const TEXT_DIM = "#8E99AD";
  const TEXT_LBL = "#C4CCDA";
  const MONO_FONT = '11px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

  ctx.fillStyle = BG;
  ctx.fillRect(0, 0, width, height);

  const padL = 56;
  const padR = 14;
  const padT = 14;
  const padB = 24;
  const plotW = Math.max(40, width - padL - padR);
  const plotH = Math.max(40, height - padT - padB);

  const pal = TUI_PALETTES[themeIdx % TUI_PALETTES.length];

  /* Vertical gridlines & X-axis timestamps */
  ctx.font = MONO_FONT;
  ctx.textBaseline = "top";
  const vSteps = 5;
  for (let i = 0; i <= vSteps; i++) {
    const x = padL + (plotW * i) / vSteps;
    ctx.strokeStyle = GRID;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(Math.round(x) + 0.5, padT);
    ctx.lineTo(Math.round(x) + 0.5, padT + plotH);
    ctx.stroke();

    if (points.length > 0) {
      const idx = Math.min(
        points.length - 1,
        Math.max(0, Math.round(((points.length - 1) * i) / vSteps)),
      );
      const label = formatClock(points[idx].tsSec);
      ctx.fillStyle = TEXT_DIM;
      ctx.textAlign = i === 0 ? "left" : i === vSteps ? "right" : "center";
      ctx.fillText(label, x, padT + plotH + 6);
    }
  }

  /* Empty state */
  if (points.length === 0) {
    ctx.strokeStyle = AXIS;
    ctx.strokeRect(padL + 0.5, padT + 0.5, plotW - 1, plotH - 1);
    ctx.fillStyle = TEXT_DIM;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("Waiting for traffic telemetry frames...", padL + plotW / 2, padT + plotH / 2);
    return;
  }

  const n = points.length;
  const xFor = (i: number): number =>
    n <= 1 ? padL + plotW : padL + (plotW * i) / (n - 1);

  if (tab === 0) {
    /* TAB 0: 5-Series Protocols (Stacked Area or Overlaid Lines) */
    let maxY = 10;
    for (let i = 0; i < n; i++) {
      if (lineMode) {
        for (let k = 0; k < 5; k++) {
          if (points[i].protoPps[k] > maxY) maxY = points[i].protoPps[k];
        }
      } else {
        let sum = 0;
        for (let k = 0; k < 5; k++) sum += points[i].protoPps[k];
        if (sum > maxY) maxY = sum;
      }
    }
    const ceilY = maxY * 1.15;

    /* Horizontal gridlines + Y ticks */
    const hTicks = 4;
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let t = 0; t <= hTicks; t++) {
      const frac = t / hTicks;
      const y = padT + plotH * (1 - frac);
      ctx.strokeStyle = t === 0 ? AXIS : GRID;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, Math.round(y) + 0.5);
      ctx.lineTo(padL + plotW, Math.round(y) + 0.5);
      ctx.stroke();

      ctx.fillStyle = TEXT_LBL;
      ctx.fillText(formatRate(ceilY * frac), padL - 6, y);
    }

    if (!lineMode) {
      /* Stacked area bottom->top (TCP, DNS, ARP, ICMP, UDP) */
      const prevCum = new Array<number>(n).fill(0);
      for (let k = 0; k < 5; k++) {
        const curCum = new Array<number>(n);
        let hasSignal = false;
        for (let i = 0; i < n; i++) {
          const v = points[i].protoPps[k];
          if (v > 0) hasSignal = true;
          curCum[i] = prevCum[i] + v;
        }
        if (hasSignal) {
          ctx.beginPath();
          for (let i = 0; i < n; i++) {
            const x = xFor(i);
            const y = padT + plotH * (1 - Math.min(1, curCum[i] / ceilY));
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          for (let i = n - 1; i >= 0; i--) {
            const x = xFor(i);
            const y = padT + plotH * (1 - Math.min(1, prevCum[i] / ceilY));
            ctx.lineTo(x, y);
          }
          ctx.closePath();
          ctx.fillStyle = rgbStr(pal[k].fill, 0.62);
          ctx.fill();

          ctx.beginPath();
          for (let i = 0; i < n; i++) {
            const x = xFor(i);
            const y = padT + plotH * (1 - Math.min(1, curCum[i] / ceilY));
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          }
          ctx.strokeStyle = rgbStr(pal[k].stroke);
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }
        for (let i = 0; i < n; i++) prevCum[i] = curCum[i];
      }
    } else {
      /* Unstacked bright lines */
      for (let k = 0; k < 5; k++) {
        ctx.beginPath();
        for (let i = 0; i < n; i++) {
          const x = xFor(i);
          const y = padT + plotH * (1 - Math.min(1, points[i].protoPps[k] / ceilY));
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = rgbStr(pal[k].stroke);
        ctx.lineWidth = 1.75;
        ctx.stroke();
      }
    }
  } else if (tab === 1) {
    /* TAB 1: PASS (+up) vs DROP (-down) Mirror Chart with independent Y scales */
    const midY = padT + plotH / 2;
    const halfH = plotH / 2;

    let maxPass = 10;
    let maxDrop = 10;
    for (let i = 0; i < n; i++) {
      if (points[i].passPps > maxPass) maxPass = points[i].passPps;
      if (points[i].dropPps > maxDrop) maxDrop = points[i].dropPps;
    }
    const ceilPass = maxPass * 1.15;
    const ceilDrop = maxDrop * 1.15;

    /* Horizontal guide lines */
    ctx.strokeStyle = GRID;
    ctx.lineWidth = 1;
    for (const frac of [0.5, 1]) {
      const yTop = midY - halfH * frac;
      const yBot = midY + halfH * frac;
      ctx.beginPath();
      ctx.moveTo(padL, Math.round(yTop) + 0.5);
      ctx.lineTo(padL + plotW, Math.round(yTop) + 0.5);
      ctx.moveTo(padL, Math.round(yBot) + 0.5);
      ctx.lineTo(padL + plotW, Math.round(yBot) + 0.5);
      ctx.stroke();
    }

    /* Center zero axis */
    ctx.strokeStyle = "#475066";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padL, Math.round(midY) + 0.5);
    ctx.lineTo(padL + plotW, Math.round(midY) + 0.5);
    ctx.stroke();

    const passPal = pal[1] ?? PASS_PALETTE;
    const dropPal = pal[3] ?? DROP_PALETTE;
    /* Y-axis labels */
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.fillStyle = rgbStr(passPal.stroke);
    ctx.fillText(`+${formatRate(ceilPass)}`, padL - 6, padT + 4);
    ctx.fillText("+PASS", padL - 6, midY - halfH * 0.5);
    ctx.fillStyle = TEXT_DIM;
    ctx.fillText("0", padL - 6, midY);
    ctx.fillStyle = rgbStr(dropPal.stroke);
    ctx.fillText("-DROP", padL - 6, midY + halfH * 0.5);
    ctx.fillText(`-${formatRate(ceilDrop)}`, padL - 6, padT + plotH - 4);

    /* +PASS upward */
    if (!lineMode) {
      ctx.beginPath();
      ctx.moveTo(xFor(0), midY);
      for (let i = 0; i < n; i++) {
        const y = midY - halfH * Math.min(1, points[i].passPps / ceilPass);
        ctx.lineTo(xFor(i), y);
      }
      ctx.lineTo(xFor(n - 1), midY);
      ctx.closePath();
      ctx.fillStyle = rgbStr(passPal.fill, 0.58);
      ctx.fill();
    }
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const y = midY - halfH * Math.min(1, points[i].passPps / ceilPass);
      if (i === 0) ctx.moveTo(xFor(i), y);
      else ctx.lineTo(xFor(i), y);
    }
    ctx.strokeStyle = rgbStr(passPal.stroke);
    ctx.lineWidth = 1.75;
    ctx.stroke();

    /* -DROP downward */
    if (!lineMode) {
      ctx.beginPath();
      ctx.moveTo(xFor(0), midY);
      for (let i = 0; i < n; i++) {
        const y = midY + halfH * Math.min(1, points[i].dropPps / ceilDrop);
        ctx.lineTo(xFor(i), y);
      }
      ctx.lineTo(xFor(n - 1), midY);
      ctx.closePath();
      ctx.fillStyle = rgbStr(dropPal.fill, 0.58);
      ctx.fill();
    }
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const y = midY + halfH * Math.min(1, points[i].dropPps / ceilDrop);
      if (i === 0) ctx.moveTo(xFor(i), y);
      else ctx.lineTo(xFor(i), y);
    }
    ctx.strokeStyle = rgbStr(dropPal.stroke);
    ctx.lineWidth = 1.75;
    ctx.stroke();
  } else {
    /* TAB 2: Directional OUT (ingress) vs IN (egress) */
    const outPal = pal[0];
    const inPal = pal[1];
    let maxOut = 10;
    let maxIn = 10;
    for (let i = 0; i < n; i++) {
      if (points[i].outPps > maxOut) maxOut = points[i].outPps;
      if (points[i].inPps > maxIn) maxIn = points[i].inPps;
    }
    const ceilOut = maxOut * 1.15;
    const ceilIn = maxIn * 1.15;

    if (hostMode) {
      /* Single full-height chart for host NIC */
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      for (let t = 0; t <= 4; t++) {
        const frac = t / 4;
        const y = padT + plotH * (1 - frac);
        ctx.strokeStyle = t === 0 ? AXIS : GRID;
        ctx.beginPath();
        ctx.moveTo(padL, Math.round(y) + 0.5);
        ctx.lineTo(padL + plotW, Math.round(y) + 0.5);
        ctx.stroke();
        ctx.fillStyle = TEXT_LBL;
        ctx.fillText(formatRate(ceilOut * frac), padL - 6, y);
      }

      if (!lineMode) {
        ctx.beginPath();
        ctx.moveTo(xFor(0), padT + plotH);
        for (let i = 0; i < n; i++) {
          ctx.lineTo(xFor(i), padT + plotH * (1 - Math.min(1, points[i].outPps / ceilOut)));
        }
        ctx.lineTo(xFor(n - 1), padT + plotH);
        ctx.closePath();
        ctx.fillStyle = rgbStr(outPal.fill, 0.58);
        ctx.fill();
      }
      ctx.beginPath();
      for (let i = 0; i < n; i++) {
        const y = padT + plotH * (1 - Math.min(1, points[i].outPps / ceilOut));
        if (i === 0) ctx.moveTo(xFor(i), y);
        else ctx.lineTo(xFor(i), y);
      }
      ctx.strokeStyle = rgbStr(outPal.stroke);
      ctx.lineWidth = 1.75;
      ctx.stroke();
    } else {
      /* Split mirror: OUT (ingress) up, IN (egress) down */
      const midY = padT + plotH / 2;
      const halfH = plotH / 2;

      ctx.strokeStyle = GRID;
      for (const frac of [0.5, 1]) {
        ctx.beginPath();
        ctx.moveTo(padL, Math.round(midY - halfH * frac) + 0.5);
        ctx.lineTo(padL + plotW, Math.round(midY - halfH * frac) + 0.5);
        ctx.moveTo(padL, Math.round(midY + halfH * frac) + 0.5);
        ctx.lineTo(padL + plotW, Math.round(midY + halfH * frac) + 0.5);
        ctx.stroke();
      }

      ctx.strokeStyle = "#475066";
      ctx.beginPath();
      ctx.moveTo(padL, Math.round(midY) + 0.5);
      ctx.lineTo(padL + plotW, Math.round(midY) + 0.5);
      ctx.stroke();

      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillStyle = rgbStr(outPal.stroke);
      ctx.fillText(formatRate(ceilOut), padL - 6, padT + 4);
      ctx.fillText(outIf.slice(0, 6) || "OUT", padL - 6, midY - halfH * 0.5);
      ctx.fillStyle = TEXT_DIM;
      ctx.fillText("0", padL - 6, midY);
      ctx.fillStyle = rgbStr(inPal.stroke);
      ctx.fillText(inIf.slice(0, 6) || "IN", padL - 6, midY + halfH * 0.5);
      ctx.fillText(formatRate(ceilIn), padL - 6, padT + plotH - 4);

      /* OUT upward */
      if (!lineMode) {
        ctx.beginPath();
        ctx.moveTo(xFor(0), midY);
        for (let i = 0; i < n; i++) {
          ctx.lineTo(xFor(i), midY - halfH * Math.min(1, points[i].outPps / ceilOut));
        }
        ctx.lineTo(xFor(n - 1), midY);
        ctx.closePath();
        ctx.fillStyle = rgbStr(outPal.fill, 0.58);
        ctx.fill();
      }
      ctx.beginPath();
      for (let i = 0; i < n; i++) {
        const y = midY - halfH * Math.min(1, points[i].outPps / ceilOut);
        if (i === 0) ctx.moveTo(xFor(i), y);
        else ctx.lineTo(xFor(i), y);
      }
      ctx.strokeStyle = rgbStr(outPal.stroke);
      ctx.lineWidth = 1.75;
      ctx.stroke();

      /* IN downward */
      if (!lineMode) {
        ctx.beginPath();
        ctx.moveTo(xFor(0), midY);
        for (let i = 0; i < n; i++) {
          ctx.lineTo(xFor(i), midY + halfH * Math.min(1, points[i].inPps / ceilIn));
        }
        ctx.lineTo(xFor(n - 1), midY);
        ctx.closePath();
        ctx.fillStyle = rgbStr(inPal.fill, 0.58);
        ctx.fill();
      }
      ctx.beginPath();
      for (let i = 0; i < n; i++) {
        const y = midY + halfH * Math.min(1, points[i].inPps / ceilIn);
        if (i === 0) ctx.moveTo(xFor(i), y);
        else ctx.lineTo(xFor(i), y);
      }
      ctx.strokeStyle = rgbStr(inPal.stroke);
      ctx.lineWidth = 1.75;
      ctx.stroke();
    }
  }
}

function drawLatencyHeatmapCanvas(
  canvas: HTMLCanvasElement,
  width: number,
  height: number,
  slices: LatencySlice[],
  heatMode: LatencyHeatMode,
  source: LatencySource,
): void {
  const ctx = setupHiDpiCanvas(canvas, width, height);
  if (!ctx) return;

  const BG = "#111217";
  const EMPTY_TILE = "rgb(26, 28, 37)";
  const VGRID = "rgb(42, 46, 58)";
  const BASELINE = "rgb(46, 51, 66)";
  const LBL = "rgb(196, 204, 218)";
  const DIM = "rgb(115, 124, 142)";
  const MONO_FONT = '11px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

  ctx.fillStyle = BG;
  ctx.fillRect(0, 0, width, height);

  const padL = 62;
  const padR = 14;
  const padT = 10;
  const legendH = 38;
  const axisH = 22;
  const plotW = Math.max(60, width - padL - padR);
  const plotH = Math.max(90, height - padT - axisH - legendH);

  /* Determine visible tile columns (up to 60 tiles cleanly spaced, matching Grafana mosaic) */
  const minTilePitch = 8;
  const maxColsByWidth = Math.max(12, Math.min(LAT_MAX_SLICES, Math.floor(plotW / minTilePitch)));
  const tileCols = Math.min(maxColsByWidth, Math.max(24, slices.length));
  const vis = Math.min(slices.length, tileCols);

  /* Precompute grid[b][x] and peakVal (exact 1:1 with lapisctl_lat_tui.h) */
  const grid: number[][] = Array.from({ length: LAT_BUCKET_COUNT }, () =>
    new Array<number>(tileCols).fill(0),
  );
  let peakVal = 1;

  for (let x = 0; x < tileCols; x++) {
    const off = x - (tileCols - vis);
    let acc = 0;
    for (let b = 0; b < LAT_BUCKET_COUNT; b++) {
      const raw = off >= 0 && off < vis ? slices[slices.length - vis + off].buckets[b] : 0;
      acc += raw;
      const val = heatMode === "cumulative" ? acc : raw;
      grid[b][x] = val;
      if (val > peakVal) peakVal = val;
    }
  }

  const colW = plotW / tileCols;
  const rowH = plotH / LAT_BUCKET_COUNT;
  const gapX = colW >= 7 ? 2 : 1;
  const gapY = rowH >= 10 ? 2 : 1;
  const vgridStep = Math.max(5, Math.floor(tileCols / 5));

  ctx.font = MONO_FONT;
  ctx.textBaseline = "middle";

  /* Draw 10 logarithmic Y-axis rows (high latency at top, low latency at bottom) */
  for (let b = LAT_BUCKET_COUNT - 1; b >= 0; b--) {
    const rowIdx = LAT_BUCKET_COUNT - 1 - b;
    const y = padT + rowIdx * rowH;

    ctx.fillStyle = LBL;
    ctx.textAlign = "right";
    ctx.fillText(LAT_BUCKET_LABELS[b], padL - 8, y + rowH / 2);

    for (let x = 0; x < tileCols; x++) {
      const tx = padL + x * colW;
      const val = grid[b][x];

      if (x > 0 && x % vgridStep === 0) {
        ctx.fillStyle = VGRID;
        ctx.fillRect(Math.floor(tx) - 1, y, 1, rowH);
      }

      if (val <= 0) {
        ctx.fillStyle = EMPTY_TILE;
      } else {
        const ratio = val / peakVal;
        const norm = Math.min(1, 0.08 + 0.92 * ratio);
        ctx.fillStyle = rgbStr(latHeatRgb(norm));
      }

      const drawW = Math.max(1, colW - gapX);
      const drawH = Math.max(2, rowH - gapY);
      ctx.fillRect(tx, y + gapY / 2, drawW, drawH);
    }
  }

  /* X-axis baseline & 5 aligned timestamps */
  const baseY = padT + plotH + 2;
  ctx.strokeStyle = BASELINE;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(padL, Math.round(baseY) + 0.5);
  ctx.lineTo(padL + plotW, Math.round(baseY) + 0.5);
  ctx.stroke();

  ctx.textBaseline = "top";
  const xTickCount = plotW < 420 ? 3 : 5;
  for (let k = 0; k < xTickCount; k++) {
    const txIdx = Math.round((k * Math.max(0, tileCols - 1)) / (xTickCount - 1));
    const px =
      k === 0
        ? padL
        : k === xTickCount - 1
          ? padL + plotW
          : padL + (txIdx + 0.5) * colW;
    let label = "--:--:--";
    if (vis > 0) {
      const off = txIdx - (tileCols - vis);
      const idx =
        off < 0
          ? slices.length - vis
          : off >= vis
            ? slices.length - 1
            : slices.length - vis + off;
      label = formatClock(slices[idx].tsSec);
    }
    ctx.fillStyle = LBL;
    ctx.textAlign = k === 0 ? "left" : k === xTickCount - 1 ? "right" : "center";
    ctx.fillText(label, px, baseY + 4);
  }

  /* Bottom 8-stop Grafana horizontal color scale legend bar + 0 / mid / max ticks */
  const barY = baseY + axisH + 2;
  const barW = Math.min(260, Math.max(120, Math.floor(plotW * 0.45)));
  const barH = 10;
  const steps = 64;
  const segW = barW / steps;
  for (let i = 0; i < steps; i++) {
    const t = i / (steps - 1);
    ctx.fillStyle = rgbStr(latHeatRgb(t));
    ctx.fillRect(padL + i * segW, barY, Math.ceil(segW), barH);
  }

  ctx.fillStyle = DIM;
  ctx.textAlign = "left";
  ctx.textBaseline = "middle";
  const modeLabel = heatMode === "cumulative" ? "Cumulative" : "Density";
  const srcLabel =
    source === "passive" ? "Passive" : source === "active" ? "Active" : "Combined";
  ctx.fillText(`${modeLabel} (${srcLabel})`, padL + barW + 12, barY + barH / 2);

  ctx.fillStyle = LBL;
  ctx.textBaseline = "top";
  ctx.textAlign = "left";
  ctx.fillText("0", padL, barY + barH + 3);
  ctx.textAlign = "center";
  ctx.fillText(formatCount(Math.floor(peakVal / 2)), padL + barW / 2, barY + barH + 3);
  ctx.textAlign = "right";
  ctx.fillText(formatCount(peakVal), padL + barW, barY + barH + 3);
}

/* ==========================================================================
   Shared Canvas Hook (ResizeObserver, zero inline styles)
   ========================================================================== */

function useContainerWidth(ref: { current: HTMLDivElement | null }): number {
  const [width, setWidth] = useState(640);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth;
      if (w > 0) setWidth(w);
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);

  return width;
}

/* ==========================================================================
   Traffic View Component (used by both CliLiveTui and CliTuiSnapshot)
   ========================================================================== */

function TrafficTuiView({
  state,
  tab,
  lineMode,
  themeIdx,
  compact,
}: {
  state: TrafficEngineState;
  tab: TrafficTab;
  lineMode: boolean;
  themeIdx: number;
  compact: boolean;
}) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const width = useContainerWidth(wrapRef);
  const canvasHeight = compact ? 150 : 210;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    drawTrafficCanvas(
      canvas,
      width,
      canvasHeight,
      state.points,
      tab,
      lineMode,
      themeIdx,
      state.outIf,
      state.inIf,
      state.hostMode,
    );
  }, [state.points, width, canvasHeight, tab, lineMode, themeIdx, state.outIf, state.inIf, state.hostMode]);

  const latest = state.points[state.points.length - 1] ?? null;

  const stats = useMemo(() => {
    const pts = state.points;
    const count = pts.length || 1;
    let passSum = 0;
    let passMin = Number.POSITIVE_INFINITY;
    let passMax = 0;
    let dropSum = 0;
    let dropMin = Number.POSITIVE_INFINITY;
    let dropMax = 0;
    const protoSum = [0, 0, 0, 0, 0];
    const protoMax = [0, 0, 0, 0, 0];

    for (const p of pts) {
      passSum += p.passPps;
      if (p.passPps < passMin) passMin = p.passPps;
      if (p.passPps > passMax) passMax = p.passPps;

      dropSum += p.dropPps;
      if (p.dropPps < dropMin) dropMin = p.dropPps;
      if (p.dropPps > dropMax) dropMax = p.dropPps;

      for (let k = 0; k < 5; k++) {
        protoSum[k] += p.protoPps[k];
        if (p.protoPps[k] > protoMax[k]) protoMax[k] = p.protoPps[k];
      }
    }

    if (pts.length === 0) {
      passMin = 0;
      dropMin = 0;
    }

    const totalPkts = state.totalPassPkts + state.totalDropPkts;
    const dropPct = totalPkts > 0 ? (100 * state.totalDropPkts) / totalPkts : 0;
    const passPct = totalPkts > 0 ? (100 * state.totalPassPkts) / totalPkts : 0;

    return {
      passAvg: passSum / count,
      passMin,
      passMax,
      dropAvg: dropSum / count,
      dropMin,
      dropMax,
      protoAvg: protoSum.map((s) => s / count),
      protoMax,
      dropPct,
      passPct,
    };
  }, [state.points, state.totalPassPkts, state.totalDropPkts]);

  const protoDotClass = [
    "text-sky-400",
    "text-emerald-400",
    "text-purple-400",
    "text-orange-400",
    "text-yellow-400",
  ] as const;

  const recentBuckets = useMemo(() => {
    const limit = tab === 2 ? 8 : 5;
    return state.buckets.slice(-limit).reverse();
  }, [state.buckets, tab]);

  return (
    <div class="cli-tui-body flex flex-col gap-2">
      <div
        ref={wrapRef}
        class="cli-tui-canvas-wrap w-full overflow-hidden rounded border border-slate-800 bg-[#111217]"
      >
        <canvas
          ref={canvasRef}
          class={compact ? "cli-tui-canvas block w-full h-[150px]" : "cli-tui-canvas block w-full h-[210px]"}
        />
      </div>

      {/* Tab-specific stats strip */}
      {tab === 0 && (
        <div class="cli-tui-stats-panel rounded border border-slate-800 bg-[#111217] px-2.5 py-2 text-[11px] font-mono">
          <div class="grid grid-cols-2 sm:grid-cols-5 gap-2 mb-1.5">
            {PROTO_NAMES.map((name, idx) => {
              const cur = latest ? latest.protoPps[idx] : 0;
              const curDrop = latest ? latest.protoDropPps[idx] : 0;
              const dp = cur > 0.01 ? (100 * curDrop) / cur : 0;
              return (
                <div key={name} class="cli-tui-proto-cell flex flex-col gap-0.5 rounded bg-slate-900/70 px-2 py-1">
                  <div class="flex items-center justify-between">
                    <span class={`font-semibold ${protoDotClass[idx]}`}>■ {name}</span>
                    <span class="text-slate-200">{formatRate(cur)} pps</span>
                  </div>
                  <div class="flex items-center justify-between text-[10px] text-slate-400">
                    <span>Avg {formatRate(stats.protoAvg[idx])}</span>
                    <span>Drop {dp.toFixed(1)}%</span>
                  </div>
                </div>
              );
            })}
          </div>
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-800 pt-1.5 text-slate-300">
            <span>
              <span class="text-slate-500">TOTAL:</span>{" "}
              <strong class="text-slate-100">{formatRate(latest?.rxPps ?? 0)} pps</strong>
            </span>
            {latest && latest.rxBps > 0 && (
              <span>
                <span class="text-slate-500">RATE:</span>{" "}
                <strong class="text-sky-300">{formatBps(latest.rxBps)}</strong>
              </span>
            )}
            <span>
              <span class="text-slate-500">PASS:</span>{" "}
              <span class="text-emerald-400">{formatRate(latest?.passPps ?? 0)}</span>
            </span>
            <span>
              <span class="text-slate-500">DROP:</span>{" "}
              <span class="text-red-400">{formatRate(latest?.dropPps ?? 0)}</span>
            </span>
            <span>
              <span class="text-slate-500">Drop%:</span>{" "}
              <span class={stats.dropPct >= 5 ? "text-red-400" : "text-slate-200"}>
                {stats.dropPct.toFixed(1)}%
              </span>
            </span>
            <span>
              <span class="text-slate-500">Pkts:</span>{" "}
              <span class="text-slate-200">{formatCount(state.totalRxPkts)}</span>
            </span>
          </div>
        </div>
      )}

      {tab === 1 && (
        <div class="cli-tui-stats-panel rounded border border-slate-800 bg-[#111217] px-2.5 py-2 text-[11px] font-mono">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div class="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-900/70 px-2.5 py-1.5">
              <span class="font-semibold text-emerald-400">▲ PASS</span>
              <span class="text-emerald-300">Cur {formatRate(latest?.passPps ?? 0)}</span>
              <span class="text-slate-400">Avg {formatRate(stats.passAvg)}</span>
              <span class="text-slate-400">Max {formatRate(stats.passMax)}</span>
              <span class="text-slate-200">
                {formatCount(state.totalPassPkts)} ({stats.passPct.toFixed(1)}%)
              </span>
            </div>
            <div class="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-900/70 px-2.5 py-1.5">
              <span class="font-semibold text-red-400">▼ DROP</span>
              <span class="text-red-300">Cur {formatRate(latest?.dropPps ?? 0)}</span>
              <span class="text-slate-400">Avg {formatRate(stats.dropAvg)}</span>
              <span class="text-slate-400">Max {formatRate(stats.dropMax)}</span>
              <span class="text-slate-200">
                {formatCount(state.totalDropPkts)} ({stats.dropPct.toFixed(1)}%)
              </span>
            </div>
          </div>
        </div>
      )}

      {tab === 2 && (
        <div class="cli-tui-directional-panel flex flex-col gap-2 text-[11px] font-mono">
          <div class="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-[#111217] px-2.5 py-1.5">
            <div class="flex items-center gap-3">
              <span class="text-sky-400 font-semibold">
                {state.hostMode ? `HOST(${state.outIf})` : `OUT/WAN(${state.outIf})`}
              </span>
              <span class="text-emerald-400">PASS {formatRate(latest?.outPassPps ?? 0)}</span>
              <span class="text-red-400">DROP {formatRate(latest?.outDropPps ?? 0)}</span>
            </div>
            {!state.hostMode ? (
              <div class="flex items-center gap-3">
                <span class="text-emerald-400 font-semibold">IN/LAN({state.inIf})</span>
                <span class="text-emerald-300">PASS {formatRate(latest?.inPassPps ?? 0)}</span>
                <span class="text-red-400">DROP {formatRate(latest?.inDropPps ?? 0)}</span>
              </div>
            ) : (
              <div class="flex items-center gap-3 text-slate-400">
                <span>TCP-Obs: {state.tcpObsActive ? "on" : "off"}</span>
                <span>Blk: {state.blockedCount}</span>
              </div>
            )}
          </div>

          {/* 10s vnStat-style history table */}
          <div class="cli-tui-vnstat-wrap overflow-x-auto rounded border border-slate-800 bg-[#111217]">
            <table class="cli-tui-table w-full border-collapse text-left text-[11px]">
              <thead>
                <tr class="border-b border-slate-800 text-slate-400">
                  <th class="px-2.5 py-1 font-medium">Window (10s)</th>
                  <th class="px-2.5 py-1 text-right font-medium">RX</th>
                  <th class="px-2.5 py-1 text-right font-medium">PASS</th>
                  <th class="px-2.5 py-1 text-right font-medium">DROP</th>
                  <th class="px-2.5 py-1 text-right font-medium">Avg PPS</th>
                  <th class="px-2.5 py-1 text-right font-medium">Drop%</th>
                </tr>
              </thead>
              <tbody>
                {recentBuckets.length === 0 ? (
                  <tr>
                    <td colSpan={6} class="px-2.5 py-2 text-center text-slate-500">
                      Collecting 10s vnStat windows...
                    </td>
                  </tr>
                ) : (
                  recentBuckets.map((b) => {
                    const tot = b.passPkts + b.dropPkts;
                    const dp = tot > 0 ? (100 * b.dropPkts) / tot : 0;
                    const avgPps = b.ticks > 0 ? b.sumRxPps / b.ticks : 0;
                    return (
                      <tr key={b.startTs} class="border-b border-slate-800/60 last:border-b-0">
                        <td class="px-2.5 py-1 text-slate-300">{formatClock(b.startTs)}</td>
                        <td class="px-2.5 py-1 text-right text-slate-200">{formatCount(b.rxPkts)}</td>
                        <td class="px-2.5 py-1 text-right text-emerald-400">{formatCount(b.passPkts)}</td>
                        <td class="px-2.5 py-1 text-right text-red-400">{formatCount(b.dropPkts)}</td>
                        <td class="px-2.5 py-1 text-right text-sky-300">{formatRate(avgPps)}</td>
                        <td class="px-2.5 py-1 text-right text-slate-300">{dp.toFixed(1)}%</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {state.classes.length > 0 && (
            <div class="cli-tui-classes-wrap overflow-x-auto rounded border border-slate-800 bg-[#111217]">
              <table class="cli-tui-table w-full border-collapse text-left text-[11px]">
                <thead>
                  <tr class="border-b border-slate-800 text-slate-400">
                    <th class="px-2.5 py-1 font-medium">Class</th>
                    <th class="px-2.5 py-1 font-medium">State</th>
                    <th class="px-2.5 py-1 text-right font-medium">Rate</th>
                    <th class="px-2.5 py-1 text-right font-medium">Drop%</th>
                  </tr>
                </thead>
                <tbody>
                  {state.classes.slice(0, 8).map((c) => {
                    const stCls =
                      c.mode === "ATTACK"
                        ? "text-red-400"
                        : c.mode === "SUSPECT"
                          ? "text-amber-400"
                          : "text-emerald-400";
                    return (
                      <tr key={c.name} class="border-b border-slate-800/60 last:border-b-0">
                        <td class="px-2.5 py-1 text-slate-200">{c.name}</td>
                        <td class={`px-2.5 py-1 font-semibold ${stCls}`}>{c.mode}</td>
                        <td class="px-2.5 py-1 text-right text-slate-200">
                          {c.ratePps !== null ? `${formatRate(c.ratePps)} pps` : "-"}
                        </td>
                        <td class="px-2.5 py-1 text-right text-slate-300">
                          {c.dropPct !== null ? `${c.dropPct.toFixed(1)}%` : "-"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ==========================================================================
   Latency View Component (used by both CliLiveTui and CliTuiSnapshot)
   ========================================================================== */

function LatencyTuiView({
  state,
  heatMode,
  source,
  compact,
}: {
  state: LatencyState;
  heatMode: LatencyHeatMode;
  source: LatencySource;
  compact: boolean;
}) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const width = useContainerWidth(wrapRef);
  const canvasHeight = compact ? 196 : 244;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    drawLatencyHeatmapCanvas(canvas, width, canvasHeight, state.slices, heatMode, source);
  }, [state.slices, width, canvasHeight, heatMode, source]);

  return (
    <div class="cli-tui-body flex flex-col gap-2">
      <div
        ref={wrapRef}
        class="cli-tui-canvas-wrap w-full overflow-hidden rounded border border-slate-800 bg-[#111217]"
      >
        <canvas
          ref={canvasRef}
          class={compact ? "cli-tui-canvas block w-full h-[196px]" : "cli-tui-canvas block w-full h-[244px]"}
        />
      </div>

      {/* Passive eBPF TCP RTT & Active Probe summary bars */}
      <div class="cli-tui-lat-summary flex flex-col gap-1.5 rounded border border-slate-800 bg-[#111217] px-2.5 py-2 text-[11px] font-mono">
        <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span class="font-semibold text-slate-100">
            PASSIVE <span class="font-normal text-slate-400">(eBPF TCP RTT)</span>
          </span>
          <span>
            <span class="text-slate-500">p50:</span>{" "}
            <span class="text-emerald-400">{formatMs(state.passiveP50)} ms</span>
          </span>
          <span>
            <span class="text-slate-500">p95:</span>{" "}
            <span class="text-amber-400">{formatMs(state.passiveP95)} ms</span>
          </span>
          <span>
            <span class="text-slate-500">p99:</span>{" "}
            <span class="text-red-400">{formatMs(state.passiveP99)} ms</span>
          </span>
          <span>
            <span class="text-slate-500">max:</span>{" "}
            <span class="text-slate-200">{formatMs(state.passiveMax)} ms</span>
          </span>
          <span class="text-slate-400">n={formatCount(state.passiveSamples)}</span>
        </div>

        {(state.activeEnabled || state.activeSamples > 0) && (
          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-slate-800 pt-1.5">
            <span class="font-semibold text-sky-400">
              ACTIVE{" "}
              <span class="font-normal text-slate-400">
                (Probe {state.activeIntervalMs ?? 1000}ms)
              </span>
            </span>
            <span>
              <span class="text-slate-500">p50:</span>{" "}
              <span class="text-emerald-400">{formatMs(state.activeP50)} ms</span>
            </span>
            <span>
              <span class="text-slate-500">p95:</span>{" "}
              <span class="text-amber-400">{formatMs(state.activeP95)} ms</span>
            </span>
            <span>
              <span class="text-slate-500">p99:</span>{" "}
              <span class="text-red-400">{formatMs(state.activeP99)} ms</span>
            </span>
            <span>
              <span class="text-slate-500">max:</span>{" "}
              <span class="text-slate-200">{formatMs(state.activeMax)} ms</span>
            </span>
            <span>
              <span class="text-slate-500">SR:</span>{" "}
              <span class="text-emerald-400">
                {state.activeSrPct !== null ? `${state.activeSrPct.toFixed(1)}%` : "0.0%"}
              </span>
            </span>
            <span class="text-slate-400">n={formatCount(state.activeSamples)}</span>
          </div>
        )}
      </div>

      {/* Per-service latency table when present */}
      {state.services.length > 0 && (
        <div class="cli-tui-lat-services overflow-x-auto rounded border border-slate-800 bg-[#111217]">
          <table class="cli-tui-table w-full border-collapse text-left text-[11px] font-mono">
            <thead>
              <tr class="border-b border-slate-800 text-slate-400">
                <th class="px-2.5 py-1 font-medium">Service</th>
                <th class="px-2.5 py-1 font-medium">Status</th>
                <th class="px-2.5 py-1 text-right font-medium">SR%</th>
                <th class="px-2.5 py-1 text-right font-medium">p50</th>
                <th class="px-2.5 py-1 text-right font-medium">p95</th>
                <th class="px-2.5 py-1 text-right font-medium">p99</th>
                <th class="px-2.5 py-1 text-right font-medium">max</th>
                <th class="px-2.5 py-1 text-right font-medium">Samples</th>
              </tr>
            </thead>
            <tbody>
              {state.services.map((sv) => {
                const statusLower = sv.status.toLowerCase();
                const statusCls =
                  statusLower === "up" || statusLower === "ok" || statusLower === "healthy"
                    ? "text-emerald-400"
                    : statusLower === "degraded" || statusLower === "warn"
                      ? "text-amber-400"
                      : "text-red-400";
                return (
                  <tr key={sv.svc} class="border-b border-slate-800/60 last:border-b-0">
                    <td class="px-2.5 py-1 text-slate-200">{sv.svc}</td>
                    <td class={`px-2.5 py-1 font-semibold ${statusCls}`}>{sv.status}</td>
                    <td class="px-2.5 py-1 text-right text-slate-300">{sv.srPct}%</td>
                    <td class="px-2.5 py-1 text-right text-emerald-400">{sv.p50} ms</td>
                    <td class="px-2.5 py-1 text-right text-amber-400">{sv.p95} ms</td>
                    <td class="px-2.5 py-1 text-right text-red-400">{sv.p99} ms</td>
                    <td class="px-2.5 py-1 text-right text-slate-200">{sv.max} ms</td>
                    <td class="px-2.5 py-1 text-right text-slate-400">{sv.samples}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* ==========================================================================
   Exported Live TUI Component (SSE + Keyboard + Mouse Controls)
   ========================================================================== */

export function CliLiveTui({
  descriptor,
  initialData,
  daemonOffline,
  onExit,
}: {
  descriptor: CliTuiDescriptor;
  initialData?: unknown;
  daemonOffline: boolean;
  onExit: () => void;
}) {
  const [intervalMs, setIntervalMs] = useState<number>(() =>
    Math.max(MIN_INTERVAL_MS, Math.min(MAX_INTERVAL_MS, descriptor.interval_ms || 1000)),
  );
  const [paused, setPaused] = useState(false);
  const [connState, setConnState] = useState<ConnectionState>(
    daemonOffline ? "OFFLINE" : descriptor.live ? "RECONNECTING" : "LIVE",
  );

  /* Traffic controls */
  const [trafficTab, setTrafficTab] = useState<TrafficTab>(0);
  const [lineMode, setLineMode] = useState(false);
  const [themeIdx, setThemeIdx] = useState(0);
  const [trafficState, setTrafficState] = useState<TrafficEngineState>(() =>
    initialData && descriptor.mode === "traffic"
      ? ingestTrafficFrame(createEmptyTrafficState(), initialData, descriptor.interval_ms || 1000)
      : createEmptyTrafficState(),
  );

  /* Latency controls */
  const [latHeatMode, setLatHeatMode] = useState<LatencyHeatMode>("density");
  const [latSource, setLatSource] = useState<LatencySource>("combined");
  const [latencyState, setLatencyState] = useState<LatencyState>(() =>
    initialData && descriptor.mode === "latency"
      ? parseLatencyFrame(createEmptyLatencyState(), initialData, "combined")
      : createEmptyLatencyState(),
  );

  const rootRef = useRef<HTMLDivElement>(null);
  const [hidden, setHidden] = useState(() => document.hidden);
  useEffect(() => {
    const onVisibility = () => setHidden(document.hidden);
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);
  const intervalRef = useRef(intervalMs);
  intervalRef.current = intervalMs;
  const latSourceRef = useRef(latSource);
  latSourceRef.current = latSource;

  /* Sync interval when descriptor changes */
  useEffect(() => {
    const next = Math.max(MIN_INTERVAL_MS, Math.min(MAX_INTERVAL_MS, descriptor.interval_ms || 1000));
    setIntervalMs(next);
  }, [descriptor.interval_ms, descriptor.stream_url, descriptor.mode]);

  /* Sync offline status */
  useEffect(() => {
    if (daemonOffline) {
      setConnState("OFFLINE");
    } else if (paused) {
      setConnState("PAUSED");
    }
  }, [daemonOffline, paused]);

  const effectiveUrl = useMemo(
    () => buildStreamUrl(descriptor.stream_url, intervalMs, descriptor.mode, latSource),
    [descriptor.stream_url, intervalMs, descriptor.mode, latSource],
  );

  /* SSE EventSource streaming */
  useEffect(() => {
    if (!descriptor.live || daemonOffline || paused || hidden) {
      setConnState(daemonOffline ? "OFFLINE" : (paused || hidden) ? "PAUSED" : "LIVE");
      return;
    }

    if (typeof EventSource === "undefined") {
      setConnState("OFFLINE");
      return;
    }

    let stopped = false;
    let source: EventSource | null = null;
    let retryTimer: number | null = null;
    let backoff = 1000;
    const abort = new AbortController();

    const handlePayload = (rawData: string) => {
      if (stopped) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawData);
      } catch {
        return;
      }
      if (isRecord(parsed) && parsed.daemon_offline === true) {
        setConnState("OFFLINE");
        return;
      }
      setConnState("LIVE");
      if (descriptor.mode === "traffic") {
        setTrafficState((prev) => ingestTrafficFrame(prev, parsed, intervalRef.current));
      } else {
        setLatencyState((prev) => parseLatencyFrame(prev, parsed, latSourceRef.current));
      }
    };

    const onFrame = (ev: Event) => {
      const msg = ev as MessageEvent<string>;
      if (typeof msg.data === "string") handlePayload(msg.data);
    };

    function connect() {
      if (stopped) return;
      setConnState("RECONNECTING");
      const es = new EventSource(effectiveUrl);
      source = es;
      es.addEventListener("frame", onFrame);
      es.onmessage = onFrame;
      es.onopen = () => {
        if (source !== es) return;
        backoff = 1000;
        setConnState("LIVE");
      };
      es.onerror = async () => {
        if (stopped || source !== es) return;
        es.close();
        source = null;
        setConnState("RECONNECTING");
        try {
          const res = await fetch("/api/v1/status", {
            cache: "no-store",
            signal: AbortSignal.any([abort.signal, AbortSignal.timeout(5000)]),
          });
          if (!stopped && res.status === 401) {
            endBrowserSession();
            return;
          }
        } catch { /* Retry transient transport errors. */ }
        if (stopped) return;
        retryTimer = window.setTimeout(connect, backoff);
        backoff = Math.min(16000, backoff * 2);
      };
    }
    connect();
    return () => {
      stopped = true;
      abort.abort();
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      source?.close();
    };
  }, [descriptor.live, descriptor.mode, daemonOffline, effectiveUrl, paused, hidden]);

  const handleTogglePause = useCallback(() => {
    setPaused((p) => {
      const next = !p;
      setConnState(daemonOffline ? "OFFLINE" : next ? "PAUSED" : "LIVE");
      return next;
    });
  }, [daemonOffline]);

  const handleResetTraffic = useCallback(() => {
    setTrafficState(createEmptyTrafficState());
  }, []);

  const handleCycleLatSource = useCallback(() => {
    setLatSource((s) => (s === "combined" ? "passive" : s === "passive" ? "active" : "combined"));
  }, []);

  const handleToggleLatMode = useCallback(() => {
    setLatHeatMode((m) => (m === "density" ? "cumulative" : "density"));
  }, []);

  const handleFaster = useCallback(() => {
    setIntervalMs((cur) => stepInterval(cur, "faster"));
  }, []);

  const handleSlower = useCallback(() => {
    setIntervalMs((cur) => stepInterval(cur, "slower"));
  }, []);

  /* Keyboard shortcuts (1:1 with lapisctl_tui.h and lapisctl_lat_tui.h) */
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target !== null &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      const consume = () => {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
      };

      /* Allow Escape or Ctrl+C (when no text is selected) to exit TUI without closing parent drawer */
      if (e.key === "Escape") {
        consume();
        onExit();
        return;
      }
      if (e.ctrlKey && !e.metaKey && !e.altKey && (e.key === "c" || e.key === "C")) {
        const sel = window.getSelection()?.toString() ?? "";
        if (!sel) {
          consume();
          onExit();
        }
        return;
      }

      if (inInput || e.metaKey || e.altKey || e.ctrlKey) return;

      const k = e.key;
      if (k === "q" || k === "Q") {
        consume();
        onExit();
        return;
      }
      if (k === "p" || k === "P" || k === " ") {
        consume();
        handleTogglePause();
        return;
      }
      if (k === "+" || k === "=") {
        consume();
        handleFaster();
        return;
      }
      if (k === "-" || k === "_") {
        consume();
        handleSlower();
        return;
      }

      if (descriptor.mode === "traffic") {
        if (k === "1") {
          consume();
          setTrafficTab(0);
        } else if (k === "2") {
          consume();
          setTrafficTab(1);
        } else if (k === "3") {
          consume();
          setTrafficTab(2);
        } else if (k === "ArrowRight" || (k === "Tab" && !e.shiftKey)) {
          consume();
          setTrafficTab((t) => ((t + 1) % 3) as TrafficTab);
        } else if (k === "ArrowLeft" || (k === "Tab" && e.shiftKey)) {
          consume();
          setTrafficTab((t) => ((t + 2) % 3) as TrafficTab);
        } else if (k === "g" || k === "G") {
          consume();
          setLineMode((m) => !m);
        } else if (k === "c" || k === "C") {
          consume();
          setThemeIdx((idx) => (idx + 1) % THEME_NAMES.length);
        } else if (k === "r" || k === "R") {
          consume();
          handleResetTraffic();
        }
      } else {
        if (k === "m" || k === "M") {
          consume();
          handleToggleLatMode();
        } else if (k === "s" || k === "S") {
          consume();
          handleCycleLatSource();
        }
      }
    };

    const root = rootRef.current;
    root?.addEventListener("keydown", onKeyDown);
    return () => root?.removeEventListener("keydown", onKeyDown);
  }, [
    descriptor.mode,
    onExit,
    handleTogglePause,
    handleFaster,
    handleSlower,
    handleResetTraffic,
    handleToggleLatMode,
    handleCycleLatSource,
  ]);

  const badgeClass =
    connState === "LIVE"
      ? "bg-sky-400 text-[#111217]"
      : connState === "PAUSED"
        ? "bg-amber-400 text-[#111217]"
        : connState === "RECONNECTING"
          ? "bg-indigo-500 text-white"
          : "bg-red-500 text-white";

  const clockLabel = formatClock(
    descriptor.mode === "traffic" ? trafficState.lastSampleSec : latencyState.lastSampleSec,
  );

  return (
    <div
      ref={rootRef}
      tabIndex={0}
      class="cli-tui-container flex flex-col gap-2 rounded border border-slate-700 bg-[#0d1016] p-2.5 text-slate-200 font-mono"
      role="region"
      aria-label={descriptor.mode === "traffic" ? "Live Traffic Detail TUI" : "Live Latency Heatmap TUI"}
    >
      {/* Header bar */}
      <div class="cli-tui-header flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2 text-xs">
        <div class="flex flex-wrap items-center gap-2">
          <span class={`cli-tui-badge rounded px-1.5 py-0.5 text-[10px] font-bold tracking-wider ${badgeClass}`}>
            {connState}
          </span>
          <span class="font-semibold text-slate-100">
            {descriptor.mode === "traffic"
              ? `LAPIS Traffic Monitor · ${lineMode ? "Line" : "Area"} · ${THEME_NAMES[themeIdx]}`
              : `LAPIS Latency Heatmap · ${latSource.toUpperCase()} · ${latHeatMode === "cumulative" ? "Cumulative" : "Density"}`}
          </span>
          <span class="text-slate-400">
            {intervalMs}ms · {clockLabel}
          </span>
        </div>

        {/* Traffic tabs or Latency quick switches */}
        {descriptor.mode === "traffic" ? (
          <div class="cli-tui-tabs flex items-center gap-1" role="tablist">
            {(
              [
                [0, "[1] Protocols"],
                [1, "[2] PASS / DROP"],
                [2, "[3] Directional"],
              ] as const
            ).map(([idx, label]) => (
              <button
                key={idx}
                type="button"
                role="tab"
                aria-selected={trafficTab === idx}
                onClick={() => setTrafficTab(idx)}
                class={
                  trafficTab === idx
                    ? "cli-tui-tab active rounded border border-sky-500/70 bg-sky-500/20 px-2 py-0.5 text-[11px] font-semibold text-sky-300 cursor-pointer"
                    : "cli-tui-tab rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer"
                }
              >
                {label}
              </button>
            ))}
          </div>
        ) : (
          <div class="cli-tui-lat-switches flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleToggleLatMode}
              class="cli-tui-btn rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-200 hover:border-sky-500/70 cursor-pointer"
            >
              [m] {latHeatMode === "cumulative" ? "Cumulative" : "Density"}
            </button>
            <button
              type="button"
              onClick={handleCycleLatSource}
              class="cli-tui-btn rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-sky-300 hover:border-sky-500/70 cursor-pointer"
            >
              [s] {latSource === "combined" ? "Combined" : latSource === "passive" ? "Passive" : "Active"}
            </button>
          </div>
        )}
      </div>

      {/* Main Canvas + Tables */}
      {descriptor.mode === "traffic" ? (
        <TrafficTuiView
          state={trafficState}
          tab={trafficTab}
          lineMode={lineMode}
          themeIdx={themeIdx}
          compact={false}
        />
      ) : (
        <LatencyTuiView
          state={latencyState}
          heatMode={latHeatMode}
          source={latSource}
          compact={false}
        />
      )}

      {/* Interactive Footer Bar */}
      <div class="cli-tui-footer flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2 text-[11px] text-slate-400">
        <div class="flex flex-wrap items-center gap-1.5">
          {descriptor.mode === "traffic" && (
            <>
              <button
                type="button"
                onClick={() => setLineMode((m) => !m)}
                class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
              >
                [g] {lineMode ? "Area" : "Line"}
              </button>
              <button
                type="button"
                onClick={() => setThemeIdx((i) => (i + 1) % THEME_NAMES.length)}
                class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
              >
                [c] Theme
              </button>
              <button
                type="button"
                onClick={handleResetTraffic}
                class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
              >
                [r] Reset
              </button>
            </>
          )}
          <button
            type="button"
            onClick={handleTogglePause}
            class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
          >
            [p] {paused ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            onClick={handleFaster}
            class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
            title="Decrease refresh interval"
          >
            [+] Faster
          </button>
          <button
            type="button"
            onClick={handleSlower}
            class="cli-tui-ctl rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 cursor-pointer"
            title="Increase refresh interval"
          >
            [-] Slower
          </button>
        </div>

        <button
          type="button"
          onClick={onExit}
          class="cli-tui-exit rounded border border-red-500/50 bg-red-500/15 px-2.5 py-0.5 font-semibold text-red-300 hover:bg-red-500/25 cursor-pointer"
        >
          [q] Exit TUI
        </button>
      </div>
    </div>
  );
}

/* ==========================================================================
   Exported Snapshot Component (for `--once` inline snapshots in transcript)
   ========================================================================== */

export function CliTuiSnapshot({
  mode,
  data,
}: {
  mode: "traffic" | "latency";
  data: unknown;
}) {
  const [tab, setTab] = useState<TrafficTab>(0);
  const [heatMode, setHeatMode] = useState<LatencyHeatMode>("density");

  const trafficState = useMemo(
    () => (mode === "traffic" ? ingestTrafficFrame(createEmptyTrafficState(), data, 1000) : createEmptyTrafficState()),
    [mode, data],
  );

  const latencyState = useMemo(
    () => (mode === "latency" ? parseLatencyFrame(createEmptyLatencyState(), data, "combined") : createEmptyLatencyState()),
    [mode, data],
  );

  return (
    <div class="cli-tui-snapshot flex flex-col gap-2 rounded border border-slate-800 bg-[#0d1016] p-2 text-slate-200 font-mono">
      <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div class="flex items-center gap-2">
          <span class="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-slate-300">
            SNAPSHOT
          </span>
          <span class="font-semibold text-slate-200">
            {mode === "traffic" ? "Traffic Detail (--once)" : "Latency Heatmap (--once)"}
          </span>
        </div>

        {mode === "traffic" ? (
          <div class="flex items-center gap-1">
            {(
              [
                [0, "Protocols"],
                [1, "PASS/DROP"],
                [2, "Directional"],
              ] as const
            ).map(([idx, label]) => (
              <button
                key={idx}
                type="button"
                onClick={() => setTab(idx)}
                class={
                  tab === idx
                    ? "rounded border border-sky-500/60 bg-sky-500/20 px-1.5 py-0.5 text-[10px] text-sky-300 cursor-pointer"
                    : "rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-400 cursor-pointer"
                }
              >
                {label}
              </button>
            ))}
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setHeatMode((m) => (m === "density" ? "cumulative" : "density"))}
            class="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-300 cursor-pointer"
          >
            {heatMode === "cumulative" ? "Cumulative" : "Density"}
          </button>
        )}
      </div>

      {mode === "traffic" ? (
        <TrafficTuiView state={trafficState} tab={tab} lineMode={false} themeIdx={0} compact={true} />
      ) : (
        <LatencyTuiView state={latencyState} heatMode={heatMode} source="combined" compact={true} />
      )}
    </div>
  );
}
