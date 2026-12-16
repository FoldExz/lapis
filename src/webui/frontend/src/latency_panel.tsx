import { endBrowserSession } from "./api";
import { Pause, Play } from "lucide-preact";
import type { JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { request, useQuery } from "./api";
import { tr } from "./language";
import { EmptyState, Modal, PageHeader } from "./ui";

export type LatencySource = "combined" | "passive" | "active";
export type LatencyHeatmapMode = "delta" | "cumulative";

const archiveRanges = { "15m": 900000, "1h": 3600000, "6h": 21600000, "24h": 86400000, "7d": 604800000 };
type ArchiveRange = keyof typeof archiveRanges;
const archiveDayFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });

function localDateTime(timestamp: number | null) {
  if (timestamp == null) return "";
  const offset = new Date(timestamp).getTimezoneOffset() * 60000;
  return new Date(timestamp - offset).toISOString().slice(0, 16);
}

interface LatencyServiceRow {
  svc: string;
  status: string;
  sr_pct: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  max_ms: number | null;
  samples: string | number;
}

interface LatencySummaryPayload {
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
  services?: LatencyServiceRow[];
}

interface LatencyHistorySlice {
  t: string | number;
  buckets: Array<string | number>;
  observed?: boolean;
}

interface LatencyHistoryPayload {
  ok?: boolean;
  source?: string;
  count?: number;
  slices?: LatencyHistorySlice[];
  step_s?: number;
  bucket_mode?: "interval";
}

interface ParsedSlice {
  tsMs: number;
  buckets: number[];
  observed: boolean;
}

interface HoverCell {
  col: number;
  bucketIdx: number;
  tsMs: number;
  value: number;
  rawValue: number;
}

const BUCKET_LABELS = [
  "<1ms",
  "2ms",
  "5ms",
  "10ms",
  "25ms",
  "50ms",
  "100ms",
  "250ms",
  "1s",
  ">1s",
] as const;

const BUCKET_COUNT = BUCKET_LABELS.length;
const POLL_INTERVAL_OPTIONS = [
  { ms: 500, label: "500ms" },
  { ms: 1000, label: "1s" },
  { ms: 3000, label: "3s" },
] as const;
const DEFAULT_POLL_INTERVAL_MS = 1000;
const FALLBACK_SVG_W = 860;

// 1:1 parity with native lapisctl_lat_tui.h 8-stop Grafana Latency Heatmap spectrum
// Thermal Copper Ramp — Obsidian Carbon -> Deep Terracotta -> Burnt Copper -> Warm Gold
const LAT_HEAT_STOPS: ReadonlyArray<readonly [number, number, number, number]> = [
  [0.00, 24, 24, 27],   // obsidian carbon
  [0.16, 67, 20, 7],    // dark oxide
  [0.32, 124, 45, 18],  // deep terracotta
  [0.48, 154, 52, 18],  // burnt sienna
  [0.64, 194, 65, 12],  // copper
  [0.78, 234, 88, 12],  // burnt copper
  [0.90, 249, 115, 22], // bright copper
  [1.00, 253, 224, 71], // thermal gold peak
];

const LAT_SPECTRUM_GRADIENT =
  "linear-gradient(90deg, rgb(24,24,27) 0%, rgb(67,20,7) 16%, rgb(124,45,18) 32%, rgb(154,52,18) 48%, rgb(194,65,12) 64%, rgb(234,88,12) 78%, rgb(249,115,22) 90%, rgb(253,224,71) 100%)";

function latHeatRgb(tRaw: number): string {
  const t = Math.max(0, Math.min(1, tRaw));
  for (let i = 0; i < LAT_HEAT_STOPS.length - 1; i++) {
    const [t0, r0, g0, b0] = LAT_HEAT_STOPS[i];
    const [t1, r1, g1, b1] = LAT_HEAT_STOPS[i + 1];
    if (t <= t1) {
      const f = t1 > t0 ? (t - t0) / (t1 - t0) : 0;
      const r = Math.round(r0 + (r1 - r0) * f);
      const g = Math.round(g0 + (g1 - g0) * f);
      const b = Math.round(b0 + (b1 - b0) * f);
      return `rgb(${r},${g},${b})`;
    }
  }
  const [, r, g, b] = LAT_HEAT_STOPS[LAT_HEAT_STOPS.length - 1];
  return `rgb(${r},${g},${b})`;
}

function heatCellColor(value: number, maxValue: number, isDark: boolean): string {
  if (value <= 0 || maxValue <= 0) {
    return isDark ? "#181b24" : "#f1f5f9";
  }
  const ratio = Math.log1p(value) / Math.log1p(maxValue);
  return latHeatRgb(ratio);
}

const intFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const time24Fmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function useDocumentTheme(): "light" | "dark" {
  const readTheme = (): "light" | "dark" => {
    if (typeof document === "undefined") return "light";
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  };

  const [theme, setTheme] = useState<"light" | "dark">(readTheme);

  useEffect(() => {
    if (typeof document === "undefined") return;
    setTheme(readTheme());
    const observer = new MutationObserver(() => {
      setTheme(readTheme());
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => observer.disconnect();
  }, []);

  return theme;
}

async function fetchJsonSafe<T>(url: string, signal: AbortSignal): Promise<{ ok: boolean; data: T | null; error?: string }> {
  try {
    const res = await fetch(url, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal,
    });
    if (res.status === 401) endBrowserSession();
    const text = await res.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }
    if (!res.ok) {
      const detail =
        parsed && typeof parsed === "object" && "detail" in parsed && typeof (parsed as { detail?: unknown }).detail === "string"
          ? (parsed as { detail: string }).detail
          : `HTTP ${res.status}`;
      return { ok: false, data: null, error: detail };
    }
    return { ok: true, data: (parsed as T) ?? null };
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      return { ok: false, data: null, error: "aborted" };
    }
    return { ok: false, data: null, error: err instanceof Error ? err.message : "Network error" };
  }
}

function toFiniteNumber(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function toNonNegInt(v: unknown): number {
  const n = toFiniteNumber(v);
  if (n === null || n < 0) return 0;
  return Math.round(n);
}

function formatMs(v: number | null | undefined): string {
  const n = toFiniteNumber(v);
  if (n === null) return "N/A";
  return `${n.toFixed(2)} ms`;
}

function latencyColor(v: number | null | undefined): string {
  const n = toFiniteNumber(v);
  if (n === null) return "var(--text-muted)";
  if (n < 5) return "var(--status-pass)";
  if (n <= 50) return "var(--status-warn)";
  return "var(--status-drop)";
}

function formatPct(v: number | null | undefined): string {
  const n = toFiniteNumber(v);
  if (n === null) return "N/A";
  return `${n.toFixed(1)}%`;
}

function formatCount(v: string | number | null | undefined): string {
  const n = toFiniteNumber(v);
  if (n === null) return "0";
  return intFmt.format(Math.max(0, Math.round(n)));
}

function parseTimestampMs(raw: string | number): number {
  const n = toFiniteNumber(raw);
  if (n === null || n <= 0) return 0;
  return n > 1e12 ? n : n * 1000;
}

function formatTime24(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "--:--:--";
  return time24Fmt.format(tsMs);
}

function parseSlices(rawSlices: LatencyHistorySlice[] | undefined): ParsedSlice[] {
  if (!Array.isArray(rawSlices) || rawSlices.length === 0) return [];
  return rawSlices.map(sl => {
    const buckets = new Array<number>(BUCKET_COUNT).fill(0);
    if (Array.isArray(sl.buckets)) {
      for (let i = 0; i < BUCKET_COUNT && i < sl.buckets.length; i++) {
        buckets[i] = toNonNegInt(sl.buckets[i]);
      }
    }
    return {
      tsMs: parseTimestampMs(sl.t),
      buckets,
      observed: sl.observed !== false,
    };
  });
}

/**
 * Detects whether consecutive slices are monotonically cumulative over time.
 * If so, Delta mode computes per-slice diffs; otherwise slices are already
 * per-interval density counts and are displayed directly.
 */
function isMonotonicCumulativeSeries(slices: ParsedSlice[]): boolean {
  if (slices.length < 3) return false;
  let increasingSteps = 0;
  for (let i = 1; i < slices.length; i++) {
    const prev = slices[i - 1].buckets;
    const curr = slices[i].buckets;
    let stepIncreased = false;
    for (let b = 0; b < BUCKET_COUNT; b++) {
      if (curr[b] < prev[b]) return false;
      if (curr[b] > prev[b]) stepIncreased = true;
    }
    if (stepIncreased) increasingSteps++;
  }
  return increasingSteps > 0;
}



function statusMeta(statusRaw: string): { label: string; colorVar: string; isDown: boolean; isWarn: boolean; isUnverified: boolean } {
  const s = (statusRaw || "").trim().toUpperCase();
  if (s === "UP" || s === "OK" || s === "HEALTHY" || s === "PASS") {
    return { label: s, colorVar: "var(--status-pass)", isDown: false, isWarn: false, isUnverified: false };
  }
  if (s === "DOWN" || s === "FAIL" || s === "ERROR" || s === "UNREACHABLE") {
    return { label: s, colorVar: "var(--status-drop)", isDown: true, isWarn: false, isUnverified: false };
  }
  if (s === "DEGRADED" || s === "STALE" || s === "WARN") {
    return { label: s, colorVar: "var(--status-warn)", isDown: false, isWarn: true, isUnverified: false };
  }
  if (s === "UNVERIFIED" || s === "NO_REPLY") {
    return { label: "NO REPLY", colorVar: "var(--text-muted)", isDown: false, isWarn: false, isUnverified: true };
  }
  return { label: s || "UNKNOWN", colorVar: "var(--text-muted)", isDown: false, isWarn: false, isUnverified: false };
}

function extractServiceHost(svc: string): string {
  const trimmed = (svc || "").trim();
  if (!trimmed) return "";
  // Handle IPv4:port or host:port (avoid splitting bare IPv6 without brackets)
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    return closeIdx > 1 ? trimmed.slice(1, closeIdx) : trimmed;
  }
  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon) {
    return trimmed.slice(0, firstColon);
  }
  return trimmed;
}

export function LatencyPanel({
  compact = false,
  heatmapOnly = false,
  refreshKey = 0,
  instance = "",
  canWrite = false,
  onChange,
}: {
  compact?: boolean;
  heatmapOnly?: boolean;
  refreshKey?: number;
  instance?: string;
  canWrite?: boolean;
  onChange?: () => void;
}) {
  const theme = useDocumentTheme();
  const isDark = theme === "dark";

  const [source, setSource] = useState<LatencySource>("combined");
  const [range, setRange] = useState<"live" | ArchiveRange>("live");
  const [archiveEnd, setArchiveEnd] = useState<number | null>(null);
  const [mode, setMode] = useState<LatencyHeatmapMode>("delta");
  const [pollIntervalMs, setPollIntervalMs] = useState<number>(DEFAULT_POLL_INTERVAL_MS);
  const [paused, setPaused] = useState<boolean>(false);
  const [summary, setSummary] = useState<LatencySummaryPayload | null>(null);
  const [history, setHistory] = useState<LatencyHistoryPayload | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [hover, setHover] = useState<HoverCell | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(FALLBACK_SVG_W);
  const [probeModalOpen, setProbeModalOpen] = useState<boolean>(false);
  const [probeEnabledDraft, setProbeEnabledDraft] = useState<boolean>(false);
  const [probeIntervalDraft, setProbeIntervalDraft] = useState<string>("5000");
  const [probeTimeoutDraft, setProbeTimeoutDraft] = useState<string>("1000");
  const [probeSaving, setProbeSaving] = useState<boolean>(false);
  const [probeFeedback, setProbeFeedback] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  const archived = range !== "live";
  const archivedSource = source === "combined" ? "passive" : source;
  const archiveQuery = new URLSearchParams({ view: "heatmap", source: archivedSource,
    range: archived ? range : "15m", end: archiveEnd == null ? "" : String(archiveEnd) });
  const archive = useQuery<LatencyHistoryPayload>(`history/latency?${archiveQuery}`, {
    enabled: archived, revision: refreshKey, interval: archiveEnd == null && !paused ? 30000 : 0,
  });
  const heatmapHistory = archived ? archive.data : history;
  const heatmapError = archived ? archive.error : error;
  const heatmapLoading = archived ? !archive.data && !archive.error : loading;
  const displayedSource = archived ? archivedSource : source;

  const mountedRef = useRef(true);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const gChordUntilRef = useRef(0);

  // Measure heatmap container dynamically so SVG fills 100% width with zero letterboxing
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const updateWidth = (rawW: number) => {
      const next = Math.max(320, Math.floor(rawW));
      if (next > 0) {
        setContainerWidth(prev => (Math.abs(prev - next) >= 2 ? next : prev));
      }
    };

    const initialW = el.clientWidth || el.getBoundingClientRect().width;
    if (initialW > 0) {
      updateWidth(initialW);
    }

    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(entries => {
      for (const entry of entries) {
        const w = entry.contentRect?.width ?? el.clientWidth;
        if (w > 0) updateWidth(w);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // CLI TUI keyboard shortcuts: m (Density/Cumulative), s (Source), p / Space (Pause)
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (document.querySelector("dialog[open], .cli-tui-viewport")) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      const now = Date.now();
      if (event.key === "g" && !event.shiftKey) {
        gChordUntilRef.current = now + 800;
        return;
      }
      if (gChordUntilRef.current > now) {
        gChordUntilRef.current = 0;
        return;
      }
      gChordUntilRef.current = 0;
      if (event.key === "m" || event.key === "M") {
        event.preventDefault();
        setHover(null);
        setMode(prev => (prev === "delta" ? "cumulative" : "delta"));
      } else if (event.key === "s" || event.key === "S") {
        event.preventDefault();
        setHover(null);
        setSource(prev => (prev === "combined" ? "passive" : prev === "passive" ? "active" : "combined"));
      } else if (event.key === "p" || event.key === "P") {
        event.preventDefault();
        setPaused(prev => !prev);
      } else if (event.key === " ") {
        if (target && (target.tagName === "BUTTON" || target.tagName === "A")) return;
        event.preventDefault();
        setPaused(prev => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    if (paused) {
      return () => {
        mountedRef.current = false;
      };
    }

    let activeController: AbortController | null = null;
    let inFlight = false;

    const load = async (fromInterval = false) => {
      if (fromInterval && (document.hidden || inFlight)) return;
      if (activeController) activeController.abort();
      const controller = new AbortController();
      activeController = controller;
      inFlight = true;

      try {
        const [sumRes, histRes] = await Promise.all([
          fetchJsonSafe<LatencySummaryPayload>("/api/v1/latency", controller.signal),
          fetchJsonSafe<LatencyHistoryPayload>(
            `/api/v1/latency/history?source=${encodeURIComponent(source)}`,
            controller.signal,
          ),
        ]);

        if (!mountedRef.current || controller.signal.aborted) return;

        if (sumRes.ok && sumRes.data) {
          setSummary(sumRes.data);
        }
        if (histRes.ok && histRes.data) {
          setHistory(histRes.data);
        }

        if (!sumRes.ok || !histRes.ok) {
          const msg = (!sumRes.ok && sumRes.error && sumRes.error !== "aborted")
            ? sumRes.error
            : (!histRes.ok && histRes.error && histRes.error !== "aborted")
              ? histRes.error
              : "Latency telemetry unavailable";
          setError(msg);
        } else {
          setError(null);
        }
        setLoading(false);
      } finally {
        if (activeController === controller) {
          inFlight = false;
        }
      }
    };

    void load(false);
    const timer = window.setInterval(() => {
      if (document.hidden || inFlight) return;
      void load(true);
    }, pollIntervalMs);

    const onVisibilityChange = () => {
      if (!document.hidden && !inFlight) {
        void load(true);
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      mountedRef.current = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      if (activeController) activeController.abort();
    };
  }, [source, refreshKey, paused, pollIntervalMs]);

  useEffect(() => {
    setHover(null);
  }, [heatmapHistory, range, archiveEnd]);

  const parsedSlices = useMemo(() => {
    const all = parseSlices(heatmapHistory?.slices);
    if (archived) return all;
    const maxCols = compact ? 48 : 90;
    return all.length > maxCols ? all.slice(all.length - maxCols) : all;
  }, [heatmapHistory?.slices, archived, compact]);

  const { matrix, maxVal, isCumulativeInput } = useMemo(() => {
    const cols = parsedSlices.length;
    if (cols === 0) {
      return { matrix: [] as number[][], maxVal: 0, isCumulativeInput: false };
    }

    const monotonic = !archived && heatmapHistory?.bucket_mode !== "interval" && isMonotonicCumulativeSeries(parsedSlices);

    // First derive per-slice delta counts
    const deltaCols: number[][] = parsedSlices.map((sl, idx) => {
      if (!monotonic || idx === 0) return sl.buckets.slice();
      const prev = parsedSlices[idx - 1].buckets;
      return sl.buckets.map((val, b) => Math.max(0, val - prev[b]));
    });

    // Compute display grid: matrix[col][bucketIdx]
    let peak = 0;
    const grid: number[][] = deltaCols.map((colBuckets, idx) => {
      if (mode === "delta") {
        for (let b = 0; b < BUCKET_COUNT; b++) {
          if (colBuckets[b] > peak) peak = colBuckets[b];
        }
        return colBuckets;
      }
      // Cumulative mode: if input was monotonic over time, use cumulative totals;
      // otherwise accumulate across buckets (bottom-to-top, Grafana _bucket style).
      if (monotonic) {
        const orig = parsedSlices[idx].buckets;
        for (let b = 0; b < BUCKET_COUNT; b++) {
          if (orig[b] > peak) peak = orig[b];
        }
        return orig;
      }
      let acc = 0;
      const cum = new Array<number>(BUCKET_COUNT).fill(0);
      for (let b = 0; b < BUCKET_COUNT; b++) {
        acc += colBuckets[b];
        cum[b] = acc;
        if (acc > peak) peak = acc;
      }
      return cum;
    });

    return { matrix: grid, maxVal: peak, isCumulativeInput: monotonic };
  }, [parsedSlices, mode, archived, heatmapHistory?.bucket_mode]);

  const services = summary?.services ?? [];
  const visibleServices = compact ? services.slice(0, 4) : services;
  const activeEnabled = Boolean(summary?.active_enabled);
  const activeIntervalLabel = summary?.active_interval_ms != null ? `${summary.active_interval_ms}ms` : "—";

  // Responsive SVG Heatmap geometry
  const svgW = containerWidth || FALLBACK_SVG_W;
  const padLeft = 54;
  const padRight = 10;
  const padTop = 8;
  const padBottom = 22;
  const rowH = compact ? 15 : 19;
  const plotH = rowH * BUCKET_COUNT;
  const svgH = padTop + plotH + padBottom;
  const plotW = Math.max(120, svgW - padLeft - padRight);
  const colCount = parsedSlices.length;
  const colW = colCount > 0 ? plotW / colCount : plotW;

  const xTicks = useMemo(() => {
    if (colCount === 0) return [] as Array<{ col: number; label: string }>;
    const targetTicks = compact ? 4 : Math.max(6, Math.min(10, Math.floor(plotW / 140)));
    const rawTicks: Array<{ col: number; tsMs: number }> = [];
    if (colCount <= targetTicks) {
      for (let i = 0; i < colCount; i++) {
        rawTicks.push({ col: i, tsMs: parsedSlices[i].tsMs });
      }
    } else {
      for (let i = 0; i < targetTicks; i++) {
        const idx = Math.min(colCount - 1, Math.round((i * (colCount - 1)) / (targetTicks - 1)));
        rawTicks.push({ col: idx, tsMs: parsedSlices[idx].tsMs });
      }
    }
    return rawTicks
      .filter(t => t.tsMs > 0)
      .map(t => ({ col: t.col, label: range === "7d" ? archiveDayFormat.format(t.tsMs) : formatTime24(t.tsMs) }));
  }, [parsedSlices, colCount, compact, plotW, range]);

  const cardStyle: JSX.CSSProperties = {
    background: "var(--bg-surface)",
    border: "1px solid var(--border-default)",
    borderRadius: "var(--radius-sm, 4px)",
    padding: compact ? "10px 12px" : "12px 14px",
    color: "var(--text-primary)",
    minWidth: 0,
  };

  const segGroupStyle: JSX.CSSProperties = {
    display: "inline-flex",
    alignItems: "center",
    background: "var(--bg-subtle)",
    border: "1px solid var(--border-default)",
    borderRadius: "var(--radius-xs, 2px)",
    padding: "2px",
    gap: "2px",
  };

  const segBtnStyle = (active: boolean): JSX.CSSProperties => ({
    border: "none",
    background: active ? "var(--accent-primary)" : "transparent",
    color: active ? "#FFFFFF" : "var(--text-secondary)",
    fontSize: "11px",
    fontWeight: active ? 600 : 500,
    padding: "3px 8px",
    borderRadius: "var(--radius-xs, 2px)",
    lineHeight: 1.2,
    whiteSpace: "nowrap",
    cursor: "pointer",
  });



  return (
    <div class={compact || heatmapOnly ? undefined : "operational-page"} style={{ display: "flex", flexDirection: "column", gap: compact || heatmapOnly ? "10px" : "12px", minWidth: 0 }}>
      {!compact && !heatmapOnly && (
        <PageHeader
          title="Latency"
          subtitle="Live passive eBPF RTT heatmap and active service probes."
          actions={
            <div class="inline-flex flex-wrap items-center gap-2">
              <a href="#policy/services" class="button sm">
                {tr("Target Servers")} ({services.length}) →
              </a>
              <button
                type="button"
                class="button sm primary"
                onClick={() => {
                  setProbeEnabledDraft(Boolean(summary?.active_enabled));
                  setProbeIntervalDraft(String(summary?.active_interval_ms ?? 5000));
                  setProbeTimeoutDraft(String(summary?.active_timeout_ms ?? 1000));
                  setProbeFeedback(null);
                  setProbeModalOpen(true);
                }}
              >
                {tr("Probe Settings")}
              </button>
            </div>
          }
        />
      )}
      {probeModalOpen && (
        <Modal
          title={tr("Probe Settings")}
          description={tr("Configure active service latency probes targeting Policy → Services endpoints.")}
          onClose={() => !probeSaving && setProbeModalOpen(false)}
        >
          <form
            class="flex flex-col gap-3"
            onSubmit={async e => {
              e.preventDefault();
              setProbeSaving(true);
              setProbeFeedback(null);
              const iv = Math.max(1000, Math.min(60000, Math.round(Number(probeIntervalDraft) || 5000)));
              const to = Math.max(200, Math.min(5000, Math.round(Number(probeTimeoutDraft) || 1500)));
              try {
                const body = probeEnabledDraft
                  ? { enabled: true, interval_ms: iv, timeout_ms: to }
                  : { enabled: false };
                await request("net/probe", { instance, body });
                onChange?.();
                setProbeFeedback({
                  tone: "ok",
                  text: probeEnabledDraft
                    ? tr("Active service probe enabled.")
                    : tr("Active service probe disabled."),
                });
                setSummary(prev => prev ? {
                  ...prev,
                  active_enabled: probeEnabledDraft,
                  active_interval_ms: iv,
                  active_timeout_ms: to,
                } : prev);
              } catch (err) {
                setProbeFeedback({
                  tone: "err",
                  text: err instanceof Error ? err.message : tr("Failed to update probe settings."),
                });
              } finally {
                setProbeSaving(false);
              }
            }}
          >
            <label class="flex items-center justify-between gap-3 py-1">
              <span class="text-xs font-medium">{tr("Active probe status")}</span>
              <input
                type="checkbox"
                checked={probeEnabledDraft}
                disabled={probeSaving || !canWrite}
                onChange={e => setProbeEnabledDraft((e.currentTarget as HTMLInputElement).checked)}
              />
            </label>
            <div class="grid grid-cols-2 gap-3">
              <label class="flex flex-col gap-1 text-xs">
                <span>{tr("Interval (ms)")}</span>
                <input
                  type="number"
                  min={1000}
                  max={60000}
                  step={100}
                  value={probeIntervalDraft}
                  disabled={probeSaving || !canWrite || !probeEnabledDraft}
                  onInput={e => setProbeIntervalDraft((e.currentTarget as HTMLInputElement).value)}
                />
              </label>
              <label class="flex flex-col gap-1 text-xs">
                <span>{tr("Timeout (ms)")}</span>
                <input
                  type="number"
                  min={200}
                  max={5000}
                  step={50}
                  value={probeTimeoutDraft}
                  disabled={probeSaving || !canWrite || !probeEnabledDraft}
                  onInput={e => setProbeTimeoutDraft((e.currentTarget as HTMLInputElement).value)}
                />
              </label>
            </div>
            <div class="text-xs muted leading-relaxed">
              {tr("Passive eBPF RTT runs automatically on live TCP traffic. Active probes target IPv4 endpoints in Policy → Services (interval 1,000–60,000 ms, timeout 200–5,000 ms; persisted across daemon restarts; silent non-53 UDP timeouts are classified as NO REPLY instead of DOWN).")}
            </div>
            {probeFeedback && (
              <p class="notice" data-tone={probeFeedback.tone === "err" ? "red" : "green"} role={probeFeedback.tone === "err" ? "alert" : "status"}>
                {probeFeedback.text}
              </p>
            )}
            <div class="flex items-center justify-between gap-2 pt-2">
              <a href="#policy/services" class="button sm" onClick={() => setProbeModalOpen(false)}>
                {tr("Manage Targets")} ({services.length})
              </a>
              <div class="inline-flex items-center gap-2">
                <button type="button" class="button sm" disabled={probeSaving} onClick={() => setProbeModalOpen(false)}>
                  {tr("Close")}
                </button>
                <button type="submit" class="button sm primary" disabled={probeSaving || !canWrite}>
                  {probeSaving ? tr("Saving…") : tr("Apply")}
                </button>
              </div>
            </div>
          </form>
        </Modal>
      )}
      {/* Heatmap Card */}
      <div style={cardStyle}>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            marginBottom: "8px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: 0 }}>
            <span style={{ fontSize: "12px", fontWeight: 600, letterSpacing: "0.01em", color: "var(--text-primary)" }}>
              Latency Heatmap
            </span>
            <span
              class="mono"
              style={{
                fontSize: "11px",
                color: "var(--text-muted)",
                whiteSpace: "nowrap",
              }}
            >
              {archived && heatmapHistory?.step_s ? `${heatmapHistory.step_s}s intervals · ` : ""}
              {colCount > 0 ? `${colCount} slices · ${mode === "delta" ? (isCumulativeInput ? "Δ/slice" : "per-bucket") : "cumulative"}` : "10 log buckets"}
            </span>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px" }}>
            <label>
              {tr("Time range")}{" "}
              <select aria-label="Heatmap time range" value={range} onChange={event => {
                setRange(event.currentTarget.value as "live" | ArchiveRange);
                setArchiveEnd(null);
              }}>
                <option value="live">{tr("Live")}</option>
                {(Object.keys(archiveRanges) as ArchiveRange[]).map(option => <option key={option}>{option}</option>)}
              </select>
            </label>
            {archived && (
              <div role="group" aria-label="Heatmap history navigation" style={segGroupStyle}>
                <input type="datetime-local" aria-label="Heatmap end time"
                  value={localDateTime(archiveEnd)} max={localDateTime(Date.now())}
                  onChange={event => {
                    const selected = Date.parse(event.currentTarget.value);
                    setArchiveEnd(Number.isFinite(selected) ? Math.min(selected, Date.now()) : null);
                  }} />
                <button type="button" style={segBtnStyle(false)}
                  onClick={() => setArchiveEnd((archiveEnd ?? Date.now()) - archiveRanges[range])}>{tr("Earlier")}</button>
                <button type="button" style={segBtnStyle(false)} disabled={archiveEnd == null}
                  onClick={() => {
                    if (archiveEnd != null) {
                      const next = archiveEnd + archiveRanges[range];
                      setArchiveEnd(next >= Date.now() ? null : next);
                    }
                  }}>{tr("Later")}</button>
                <button type="button" style={segBtnStyle(false)} disabled={archiveEnd == null}
                  onClick={() => setArchiveEnd(null)}>{tr("Latest")}</button>
              </div>
            )}
            {!archived && <button
              type="button"
              aria-pressed={paused}
              aria-keyshortcuts="p"
              aria-label={paused ? "Resume live updates" : "Pause live updates"}
              title={paused ? "Resume live updates (Shortcut: p)" : "Pause live updates (Shortcut: p)"}
              onClick={() => setPaused(prev => !prev)}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "4px",
                border: `1px solid ${paused ? "var(--status-warn)" : "var(--border-default)"}`,
                background: paused ? "var(--amber-bg)" : "var(--bg-subtle)",
                color: paused ? "var(--status-warn)" : "var(--text-secondary)",
                padding: "4px 7px",
                borderRadius: "var(--radius-xs, 2px)",
                lineHeight: 1.2,
                cursor: "pointer",
              }}
            >
              <span
                aria-hidden="true"
                style={{
                  width: "6px",
                  height: "6px",
                  borderRadius: "50%",
                  background: error ? "var(--status-drop)" : paused ? "var(--status-warn)" : "var(--status-pass)",
                  display: "inline-block",
                }}
              />
              {paused ? <Play size={11} aria-hidden="true" /> : <Pause size={11} aria-hidden="true" />}
            </button>}

            <div role="group" aria-label="Latency source" style={segGroupStyle}>
              {(["combined", "passive", "active"] as const).filter(src => !archived || src !== "combined").map(src => (
                <button
                  key={src}
                  type="button"
                  aria-pressed={displayedSource === src}
                  style={segBtnStyle(displayedSource === src)}
                  onClick={() => {
                    setHover(null);
                    setSource(src);
                  }}
                >
                  {src === "combined" ? "Combined" : src === "passive" ? "Passive" : "Active"}
                </button>
              ))}
            </div>

            <div role="group" aria-label="Heatmap mode" style={segGroupStyle}>
              {(["delta", "cumulative"] as const).map(m => (
                <button
                  key={m}
                  type="button"
                  aria-pressed={mode === m}
                  title={m === "delta" ? "Per-interval density (shortcut: m)" : "Cumulative histogram (shortcut: m)"}
                  style={segBtnStyle(mode === m)}
                  onClick={() => {
                    setHover(null);
                    setMode(m);
                  }}
                >
                  {m === "delta" ? "Density" : "Cumulative"}
                </button>
              ))}
            </div>

            <div role="group" aria-label="Refresh interval" style={segGroupStyle}>
              {POLL_INTERVAL_OPTIONS.map(opt => (
                <button
                  key={opt.ms}
                  type="button"
                  aria-pressed={pollIntervalMs === opt.ms}
                  title={`Poll latency telemetry every ${opt.label}`}
                  style={segBtnStyle(pollIntervalMs === opt.ms)}
                  onClick={() => setPollIntervalMs(opt.ms)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {heatmapError && colCount > 0 && (
          <p class="notice" data-tone="amber" role="alert" style={{ marginBottom: "8px" }}>
            {archived ? tr("Latency telemetry unavailable") : tr("Live latency refresh failed — showing last cached samples.")} ({heatmapError})
          </p>
        )}
        {/* Heatmap SVG + Floating Tooltip */}
        <div ref={containerRef} style={{ position: "relative", width: "100%", overflow: "hidden" }}>
          {heatmapLoading && colCount === 0 ? (
            <div
              style={{
                height: `${svgH}px`,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "var(--text-muted)",
                fontSize: "12px",
                border: "1px dashed var(--border-default)",
                borderRadius: "var(--radius-xs, 2px)",
              }}
            >
              {tr("Loading latency histogram…")}
            </div>
          ) : heatmapError && colCount === 0 ? (
            <div
              style={{
                height: `${svgH}px`,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "var(--text-muted)",
                fontSize: "12px",
                border: "1px dashed var(--border-default)",
                borderRadius: "var(--radius-xs, 2px)",
              }}
            >
              {tr("Latency telemetry unavailable")} ({heatmapError})
            </div>
          ) : colCount === 0 ? (
            <div
              style={{
                height: `${svgH}px`,
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "var(--text-muted)",
                fontSize: "12px",
                border: "1px dashed var(--border-default)",
                borderRadius: "var(--radius-xs, 2px)",
              }}
            >
              <EmptyState
                illustration="latency-pulse"
                compact
                title={archived ? "No archived latency histogram in this range" : "Waiting for latency histogram samples"}
                description={archived ? "Choose a different time range or source." : "Passive eBPF RTT and active service probe buckets populate automatically once traffic or probes are active."}
              />
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${svgW} ${svgH}`}
              width="100%"
              height={svgH}
              preserveAspectRatio="none"
              role="img"
              aria-label={`Latency heatmap (${displayedSource}, ${mode})`}
              style={{ display: "block", userSelect: "none" }}
              onMouseLeave={() => setHover(null)}
            >
              {/* Plot background */}
              <rect
                x={padLeft}
                y={padTop}
                width={plotW}
                height={plotH}
                fill={isDark ? "#09090B" : "#F8FAFC"}
                stroke="var(--border-default)"
                strokeWidth="1"
              />

              {/* Y-axis bucket labels (bottom = <1ms [idx 0], top = >1s [idx 9]) */}
              {BUCKET_LABELS.map((label, bucketIdx) => {
                const rowFromTop = BUCKET_COUNT - 1 - bucketIdx;
                const y = padTop + rowFromTop * rowH;
                return (
                  <g key={label}>
                    <text
                      x={padLeft - 6}
                      y={y + rowH / 2 + 3.5}
                      text-anchor="end"
                      fill="var(--text-secondary)"
                      style={{
                        fontSize: "10px",
                        fontFamily: "var(--mono)",
                        fontVariantNumeric: "tabular-nums",
                      }}
                    >
                      {label}
                    </text>
                    {rowFromTop > 0 && (
                      <line
                        x1={padLeft}
                        x2={padLeft + plotW}
                        y1={y}
                        y2={y}
                        stroke={isDark ? "rgba(148,163,184,0.08)" : "rgba(15,23,42,0.06)"}
                        strokeWidth="1"
                      />
                    )}
                  </g>
                );
              })}

              {/* Heatmap cells */}
              {matrix.map((colBuckets, colIdx) => {
                if (!parsedSlices[colIdx].observed) return null;
                const x = padLeft + colIdx * colW;
                const gapX = colW > 5 ? 1 : 0.4;
                const cellW = Math.max(1, colW - gapX);
                return (
                  <g key={colIdx}>
                    {colBuckets.map((val, bucketIdx) => {
                      const rowFromTop = BUCKET_COUNT - 1 - bucketIdx;
                      const y = padTop + rowFromTop * rowH;
                      const cellFill = heatCellColor(val, maxVal, isDark);
                      const isHovered = hover?.col === colIdx && hover?.bucketIdx === bucketIdx;
                      return (
                        <rect
                          key={bucketIdx}
                          x={x + gapX / 2}
                          y={y + 0.75}
                          width={cellW}
                          height={Math.max(2, rowH - 1.5)}
                          rx={1}
                          fill={cellFill}
                          stroke={isHovered ? "var(--text-primary)" : "none"}
                          strokeWidth={isHovered ? 1.25 : 0}
                          onMouseEnter={() =>
                            setHover({
                              col: colIdx,
                              bucketIdx,
                              tsMs: parsedSlices[colIdx].tsMs,
                              value: val,
                              rawValue: parsedSlices[colIdx].buckets[bucketIdx],
                            })
                          }
                        />
                      );
                    })}
                  </g>
                );
              })}

              {/* X-axis 24h timestamp ticks */}
              {xTicks.map((tick, idx) => {
                const x = padLeft + tick.col * colW + colW / 2;
                const anchor = idx === 0 ? "start" : idx === xTicks.length - 1 ? "end" : "middle";
                return (
                  <g key={`${tick.col}-${idx}`}>
                    <line
                      x1={x}
                      x2={x}
                      y1={padTop + plotH}
                      y2={padTop + plotH + 4}
                      stroke="var(--border-strong)"
                      strokeWidth="1"
                    />
                    <text
                      x={x}
                      y={padTop + plotH + 15}
                      text-anchor={anchor}
                      fill="var(--text-secondary)"
                      style={{
                        fontSize: "10px",
                        fontFamily: "var(--mono)",
                        fontVariantNumeric: "tabular-nums",
                      }}
                    >
                      {tick.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          {hover && colCount > 0 && (
            <div
              role="tooltip"
              style={{
                position: "absolute",
                top: "10px",
                ...(hover.col < colCount / 2 ? { right: "14px" } : { left: "58px" }),
                background: "var(--bg-surface)",
                border: "1px solid var(--border-strong)",
                borderRadius: "var(--radius-sm, 4px)",
                padding: "6px 9px",
                fontSize: "11px",
                color: "var(--text-primary)",
                pointerEvents: "none",
                zIndex: 10,
                minWidth: "152px",
              }}
            >
              <div class="mono" style={{ fontWeight: 600, marginBottom: "3px", color: "var(--text-primary)" }}>
                {hover.tsMs > 0 ? archived ? new Date(hover.tsMs).toLocaleString() : formatTime24(hover.tsMs) : "—"}
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", color: "var(--text-secondary)" }}>
                <span>Bucket</span>
                <strong class="mono" style={{ color: "var(--text-primary)" }}>{BUCKET_LABELS[hover.bucketIdx]}</strong>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", color: "var(--text-secondary)" }}>
                <span>{mode === "delta" ? "Samples" : "Cumulative"}</span>
                <strong class="mono" style={{ color: "var(--text-primary)" }}>{intFmt.format(hover.value)}</strong>
              </div>
            </div>
          )}
        </div>

        {/* Continuous 8-stop Grafana Latency Spectrum Legend */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "10px",
            marginTop: "6px",
            paddingTop: "6px",
            borderTop: "1px solid var(--border-default)",
            fontSize: "11px",
            color: "var(--text-secondary)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <span style={{ color: "var(--text-muted)", fontWeight: 500 }}>
              {mode === "delta" ? "Density (log):" : "Cumulative (log):"}
            </span>
            <span class="mono" style={{ color: "var(--text-secondary)" }}>0</span>
            <span
              aria-hidden="true"
              style={{
                display: "inline-block",
                width: "160px",
                height: "10px",
                borderRadius: "2px",
                background: LAT_SPECTRUM_GRADIENT,
                border: "1px solid var(--border-default)",
              }}
            />
            <span class="mono" style={{ color: "var(--text-secondary)" }}>
              {maxVal > 0 ? intFmt.format(Math.max(1, Math.round(Math.expm1(0.5 * Math.log1p(maxVal))))) : "mid"}
            </span>
            <span style={{ color: "var(--text-muted)" }}>→</span>
            <span class="mono" style={{ color: "var(--text-primary)", fontWeight: 600 }}>
              {maxVal > 0 ? intFmt.format(maxVal) : "max"}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <span class="mono" style={{ color: "var(--text-muted)" }}>
              Peak cell: {intFmt.format(maxVal)}
            </span>
          </div>
        </div>
      </div>

      {!heatmapOnly && <>
      {/* Dual Summary Strip (side-by-side cards) */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
          gap: compact ? "10px" : "12px",
        }}
      >
        {/* Card 1: PASSIVE (eBPF TCP RTT) */}
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
            <span style={{ fontSize: "11px", fontWeight: 700, letterSpacing: "0.04em", color: "var(--text-secondary)" }}>
              PASSIVE (eBPF TCP RTT)
            </span>
            <span
              class="mono"
              style={{
                fontSize: "10px",
                fontWeight: 600,
                padding: "1px 6px",
                borderRadius: "2px",
                background: "transparent",
                color: "var(--text-muted)",
                border: "1px solid var(--border-default)",
              }}
            >
              KERNEL
            </span>
          </div>
          <div class="latency-metric-grid">
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p50</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.passive_samples ?? 0) > 0 ? latencyColor(summary?.passive_p50_ms) : "var(--text-muted)" }}>
                {Number(summary?.passive_samples ?? 0) > 0 ? formatMs(summary?.passive_p50_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p95</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.passive_samples ?? 0) > 0 ? latencyColor(summary?.passive_p95_ms) : "var(--text-muted)" }}>
                {Number(summary?.passive_samples ?? 0) > 0 ? formatMs(summary?.passive_p95_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p99</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.passive_samples ?? 0) > 0 ? latencyColor(summary?.passive_p99_ms) : "var(--text-muted)" }}>
                {Number(summary?.passive_samples ?? 0) > 0 ? formatMs(summary?.passive_p99_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>max</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.passive_samples ?? 0) > 0 ? latencyColor(summary?.passive_max_ms) : "var(--text-muted)" }}>
                {Number(summary?.passive_samples ?? 0) > 0 ? formatMs(summary?.passive_max_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>n</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px" }}>
                {formatCount(summary?.passive_samples)}
              </div>
            </div>
          </div>
        </div>

        {/* Card 2: ACTIVE (Probe ...) */}
        <div style={cardStyle}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
            <span style={{ fontSize: "11px", fontWeight: 700, letterSpacing: "0.04em", color: "var(--text-secondary)" }}>
              {activeEnabled && activeIntervalLabel !== "0ms" ? `ACTIVE (Probe ${activeIntervalLabel})` : "ACTIVE (Probe)"}
            </span>
            <span
              class="mono"
              style={{
                fontSize: "10px",
                fontWeight: 600,
                padding: "1px 6px",
                borderRadius: "2px",
                background: activeEnabled ? "var(--green-bg)" : "var(--gray-bg)",
                color: activeEnabled ? "var(--status-pass)" : "var(--text-muted)",
                border: "1px solid var(--border-default)",
              }}
            >
              {activeEnabled ? "Enabled" : "Disabled"}
            </span>
          </div>
          <div class="latency-metric-grid">
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p50</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.active_samples ?? 0) > 0 ? latencyColor(summary?.active_p50_ms) : "var(--text-muted)" }}>
                {Number(summary?.active_samples ?? 0) > 0 ? formatMs(summary?.active_p50_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p95</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.active_samples ?? 0) > 0 ? latencyColor(summary?.active_p95_ms) : "var(--text-muted)" }}>
                {Number(summary?.active_samples ?? 0) > 0 ? formatMs(summary?.active_p95_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>p99</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.active_samples ?? 0) > 0 ? latencyColor(summary?.active_p99_ms) : "var(--text-muted)" }}>
                {Number(summary?.active_samples ?? 0) > 0 ? formatMs(summary?.active_p99_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>max</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px", color: Number(summary?.active_samples ?? 0) > 0 ? latencyColor(summary?.active_max_ms) : "var(--text-muted)" }}>
                {Number(summary?.active_samples ?? 0) > 0 ? formatMs(summary?.active_max_ms) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>SR%</div>
              <div
                class="mono"
                style={{
                  fontSize: "13px",
                  fontWeight: 600,
                  marginTop: "2px",
                  color:
                    Number(summary?.active_samples ?? 0) === 0
                      ? "var(--text-muted)"
                      : summary?.active_sr_pct != null && summary.active_sr_pct < 99
                        ? "var(--status-warn)"
                        : "var(--text-primary)",
                }}
              >
                {Number(summary?.active_samples ?? 0) > 0 ? formatPct(summary?.active_sr_pct) : "—"}
              </div>
            </div>
            <div>
              <div style={{ fontSize: "11px", color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.04em" }}>n</div>
              <div class="mono" style={{ fontSize: "14px", fontWeight: 600, marginTop: "2px" }}>
                {formatCount(summary?.active_samples)}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Per-Service Probe Status Table */}
      <div style={cardStyle}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            marginBottom: "8px",
          }}
        >
          <span style={{ fontSize: "12px", fontWeight: 600, color: "var(--text-primary)" }}>
            Per-Service Probe Status
          </span>
          <span class="mono" style={{ fontSize: "11px", color: "var(--text-muted)" }}>
            {services.length > 0
              ? compact && services.length > visibleServices.length
                ? `Showing ${visibleServices.length} of ${services.length} services`
                : `${services.length} service${services.length === 1 ? "" : "s"}`
              : "0 services"}
          </span>
        </div>

        {visibleServices.length === 0 ? (
          <div
            style={{
              padding: compact ? "12px 10px" : "16px 12px",
              textAlign: "center",
              fontSize: "12px",
              color: "var(--text-muted)",
              background: "var(--bg-subtle)",
              border: "1px solid var(--border-default)",
              borderRadius: "var(--radius-xs, 2px)",
            }}
          >
            <EmptyState
              illustration="network-probe"
              compact
              title="No protected services configured for probing"
              description="Add service endpoints in Policy and enable active probes in Network to track per-service RTT and uptime."
              primaryAction={{ label: "Open Policy Services", href: "#policy/services" }}
              secondaryAction={{ label: "Configure Probes", href: "#network/probes" }}
            />
          </div>
        ) : (
          <div style={{ width: "100%", overflowX: "auto" }}>
            <table
              style={{
                width: "100%",
                borderCollapse: "collapse",
                fontSize: "12px",
                fontVariantNumeric: "tabular-nums",
              }}
            >
              <thead>
                <tr
                  style={{
                    borderBottom: "1px solid var(--border-strong)",
                    color: "var(--text-secondary)",
                    fontSize: "11px",
                    textTransform: "uppercase",
                    letterSpacing: "0.03em",
                  }}
                >
                  <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>Service</th>
                  <th style={{ textAlign: "left", padding: "6px 8px", fontWeight: 600 }}>Status</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>Success Rate</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>p50</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>p95</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>p99</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>Max</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>Samples</th>
                  <th style={{ textAlign: "right", padding: "6px 8px", fontWeight: 600 }}>Investigate</th>
                </tr>
              </thead>
              <tbody>
                {visibleServices.map(row => {
                  const st = statusMeta(row.status);
                  const host = extractServiceHost(row.svc);
                  const threatsHref = host ? `#threats?q=${encodeURIComponent(host)}` : "#threats";
                  return (
                    <tr
                      key={row.svc}
                      style={{
                        borderBottom: "1px solid var(--border-default)",
                        background: st.isDown ? "var(--red-bg)" : st.isWarn ? "var(--amber-bg)" : undefined,
                        boxShadow: st.isDown ? "inset 3px 0 0 var(--status-drop)" : st.isWarn ? "inset 3px 0 0 var(--status-warn)" : undefined,
                      }}
                    >
                      <td class="mono" style={{ padding: "6px 8px", fontWeight: 500, whiteSpace: "nowrap" }}>
                        {st.isDown ? (
                          <a
                            href={threatsHref}
                            class="header-link mono"
                            title={`Investigate blocks affecting ${row.svc}`}
                            style={{ color: "var(--status-drop)", fontWeight: 600 }}
                          >
                            {row.svc}
                          </a>
                        ) : (
                          row.svc
                        )}
                      </td>
                      <td style={{ padding: "6px 8px", whiteSpace: "nowrap" }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontWeight: 600, fontSize: "11px" }}>
                          <span
                            aria-hidden="true"
                            style={{
                              width: "7px",
                              height: "7px",
                              borderRadius: "50%",
                              background: st.colorVar,
                              display: "inline-block",
                            }}
                          />
                          <span style={{ color: st.colorVar }}>{st.label}</span>
                        </span>
                      </td>
                      <td
                        class="mono"
                        style={{
                          padding: "6px 8px",
                          textAlign: "right",
                          whiteSpace: "nowrap",
                          color: st.isUnverified
                            ? "var(--text-muted)"
                            : row.sr_pct != null && row.sr_pct < 99
                              ? (row.sr_pct < 90 ? "var(--status-drop)" : "var(--status-warn)")
                              : undefined,
                        }}
                      >
                        {st.isUnverified ? "—" : formatPct(row.sr_pct)}
                      </td>
                      <td class="mono" style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap", color: st.isUnverified ? "var(--text-muted)" : latencyColor(row.p50_ms), fontWeight: 600 }}>
                        {st.isUnverified ? "—" : formatMs(row.p50_ms)}
                      </td>
                      <td class="mono" style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap", color: st.isUnverified ? "var(--text-muted)" : latencyColor(row.p95_ms), fontWeight: 600 }}>
                        {st.isUnverified ? "—" : formatMs(row.p95_ms)}
                      </td>
                      <td class="mono" style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap", color: st.isUnverified ? "var(--text-muted)" : latencyColor(row.p99_ms), fontWeight: 600 }}>
                        {st.isUnverified ? "—" : formatMs(row.p99_ms)}
                      </td>
                      <td class="mono" style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap", color: st.isUnverified ? "var(--text-muted)" : latencyColor(row.max_ms), fontWeight: 600 }}>
                        {st.isUnverified ? "—" : formatMs(row.max_ms)}
                      </td>
                      <td class="mono" style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap" }}>
                        {formatCount(row.samples)}
                      </td>
                      <td style={{ padding: "6px 8px", textAlign: "right", whiteSpace: "nowrap" }}>
                        {st.isDown || st.isWarn ? (
                          <span style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontSize: "11px" }}>
                            <a
                              href={threatsHref}
                              class="header-link"
                              title={`Inspect Threats for ${row.svc}`}
                              style={{ color: st.isDown ? "var(--status-drop)" : "var(--status-warn)", fontWeight: 600 }}
                            >
                              Blocks
                            </a>
                            <a
                              href="#network/probes"
                              class="header-link"
                              title="Open active probe configuration"
                            >
                              Probes
                            </a>
                          </span>
                        ) : (
                          <a
                            href="#network/probes"
                            class="header-link"
                            style={{ fontSize: "11px", color: "var(--text-muted)" }}
                            title="Open active probe configuration"
                          >
                            Probes
                          </a>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      </>}
    </div>
  );
}
