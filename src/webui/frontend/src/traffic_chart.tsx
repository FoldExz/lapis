import { AreaChart, LineChart, Palette, Pause, Play } from "lucide-preact";
import type { JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import uPlot from "uplot";
import { format, shortTime } from "./api";
import type { Point } from "./dashboard";
import { tr } from "./language";

export const rates = [
  { key: "rx", label: "Ingress" },
  { key: "pass", label: "Clean passed" },
  { key: "drop", label: "Mitigated drop" },
] as const;

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

export function relativeTime(seconds: number) {
  const value = Math.max(0, -seconds);
  if (value < 1) return "Latest";
  const units = value >= 3600 ? [3600, "h"] as const : value >= 60 ? [60, "m"] as const : [1, "s"] as const;
  return `−${Number((value / units[0]).toFixed(1))}${units[1]}`;
}

type Series = { key: keyof Omit<Point, "t">; label: string; fill?: boolean; color?: string };
type Annotation = { t: number; tone: "blue" | "amber" | "red"; selected: boolean };
const noAnnotations: readonly Annotation[] = [];

type ChartProps = {
  points: Point[];
  start: number;
  end: number;
  theme: string;
  height?: number;
  relative?: boolean;
  series?: readonly Series[];
  empty?: string;
  annotations?: readonly Annotation[];
  dragZoom?: boolean;
};

function aligned(points: Point[], series: readonly Series[]): uPlot.AlignedData {
  return [
    points.map(point => point.t / 1000),
    ...series.map(({ key }) => points.map(point => point[key] ?? null)),
  ] as uPlot.AlignedData;
}

function paintAnnotations(
  plot: uPlot,
  annotations: readonly Annotation[],
  colors: Record<Annotation["tone"], string>,
) {
  const { ctx, bbox } = plot;
  const ratio = uPlot.pxRatio || 1;
  ctx.save();
  for (const { t, tone, selected } of annotations) {
    const position = plot.valToPos(t / 1000, "x", true);
    const right = bbox.left + bbox.width;
    if (!Number.isFinite(position) || position < bbox.left || position > right) continue;
    const x = Math.min(Math.round(position) + 0.5, right - 0.5);
    ctx.strokeStyle = colors[tone];
    ctx.fillStyle = colors[tone];
    ctx.globalAlpha = selected ? 0.92 : 0.72;
    ctx.lineWidth = (selected ? 1.5 : 1) * ratio;
    ctx.beginPath();
    ctx.moveTo(x, bbox.top);
    ctx.lineTo(x, bbox.top + (selected ? bbox.height : 10 * ratio));
    ctx.stroke();
    if (selected) {
      ctx.beginPath();
      ctx.arc(x, bbox.top + 4 * ratio, 3 * ratio, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  ctx.restore();
}

function mutedAccent(key: Series["key"], isLight: boolean): string | undefined {
  if (key === "tx") return isLight ? "#4C6A92" : "#7A95BA";
  if (key === "redirect") return isLight ? "#6B788A" : "#8B98AB";
  return undefined;
}

function resolveSeriesStroke(
  key: Series["key"],
  explicit: string | undefined,
  css: (name: string) => string,
  isLight: boolean,
): string {
  if (explicit) return explicit;
  switch (key) {
    case "rx":
      return css("--series-rx") || css("--status-info") || (isLight ? "#0072C3" : "#38BDF8");
    case "pass":
      return css("--series-pass") || css("--status-pass") || (isLight ? "#198038" : "#2EA043");
    case "drop":
      return css("--series-drop") || css("--status-drop") || (isLight ? "#DA1E28" : "#F85149");
    case "shadow":
      return css("--series-shadow") || css("--status-warn") || (isLight ? "#B28600" : "#D29922");
    case "tx":
      return mutedAccent("tx", isLight)!;
    case "redirect":
      return mutedAccent("redirect", isLight)!;
    case "aborted":
      return css("--status-warn") || css("--amber") || (isLight ? "#B28600" : "#D29922");
    default:
      return css(`--series-${key}`) || css("--accent-primary") || (isLight ? "#0F62FE" : "#2F81F7");
  }
}

export function TrafficChart({
  points,
  start,
  end,
  theme,
  relative = false,
  height = 300,
  series = rates,
  empty = "Waiting for traffic samples",
  annotations = noAnnotations,
  dragZoom = false,
}: ChartProps) {
  const container = useRef<HTMLDivElement>(null);
  const chart = useRef<uPlot | null>(null);
  const tooltipRef = useRef<HTMLDivElement>(null);
  const tooltipTimeRef = useRef<HTMLSpanElement>(null);
  const tooltipValueRefs = useRef<(HTMLElement | null)[]>([]);
  tooltipValueRefs.current.length = series.length;

  const [enabled, setEnabled] = useState<Partial<Record<Series["key"], boolean>>>({});
  const [zoomed, setZoomed] = useState(false);
  const visibilityRef = useRef(enabled);
  visibilityRef.current = enabled;

  const pointsRef = useRef(points);
  pointsRef.current = points;
  const startRef = useRef(start);
  startRef.current = start;
  const endRef = useRef(end);
  endRef.current = end;
  const seriesRef = useRef(series);
  seriesRef.current = series;
  const relativeRef = useRef(relative);
  relativeRef.current = relative;
  const annotationsRef = useRef(annotations);
  annotationsRef.current = annotations;
  const justCreatedRef = useRef(false);

  const isLight = theme === "light";
  const seriesKey = series.map(s => `${s.key}:${s.color ?? ""}:${s.fill === false ? "0" : "1"}`).join("|");

  function resetZoom() {
    const plot = chart.current;
    if (!plot) return;
    plot.setScale("x", { min: startRef.current / 1000, max: endRef.current / 1000 });
    setZoomed(false);
  }

  useEffect(() => {
    const target = container.current;
    if (!target) return;
    const themeStyles = getComputedStyle(target);
    const css = (name: string) => themeStyles.getPropertyValue(name).trim();
    const gridStroke = isLight ? "rgba(82, 96, 114, 0.14)" : "rgba(154, 167, 184, 0.12)";
    const tickStroke = isLight ? "rgba(82, 96, 114, 0.24)" : "rgba(154, 167, 184, 0.22)";
    const grid = { stroke: gridStroke, width: 1 };
    const ticks = { stroke: tickStroke, width: 1, size: 4 };
    const axisColor = css("--text-secondary") || css("--muted") || (isLight ? "#526072" : "#9AA7B8");
    const colors: Record<Annotation["tone"], string> = {
      blue: css("--status-info") || css("--blue-text") || (isLight ? "#0072C3" : "#38BDF8"),
      amber: css("--status-warn") || css("--amber") || (isLight ? "#B28600" : "#D29922"),
      red: css("--status-drop") || css("--red") || (isLight ? "#DA1E28" : "#F85149"),
    };
    const font = '11px "IBM Plex Sans", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
    const timeLabel = (tick: number) => relative ? relativeTime(tick) : shortTime.format(tick * 1000);
    const currentSeries = seriesRef.current;

    const hideTooltip = () => {
      const tip = tooltipRef.current;
      if (tip) tip.hidden = true;
    };

    const options: uPlot.Options = {
      width: Math.max(160, target.clientWidth),
      height,
      legend: { show: false },
      padding: [8, 16, 0, 3],
      cursor: {
        x: true,
        y: true,
        drag: dragZoom
          ? { x: true, y: false, setScale: true, uni: 50 }
          : { x: false, y: false },
      },
      scales: {
        x: { time: !relative },
        y: { range: (_chart, _min, max) => [0, max > 0 ? uPlot.rangeNum(0, max, 0.1, false)[1] : 1] },
      },
      axes: [
        {
          stroke: axisColor,
          font,
          grid,
          ticks,
          size: 30,
          space: 72,
          values: (_chart, tickValues) => tickValues.map(timeLabel),
        },
        {
          stroke: axisColor,
          font,
          grid,
          ticks,
          size: 48,
          values: (_chart, tickValues) => tickValues.map(tick => compact.format(tick)),
        },
      ],
      series: [
        {},
        ...currentSeries.map(({ key, fill, color }) => ({
          stroke: resolveSeriesStroke(key, color, css, isLight),
          fill: key === "shadow" || key === "tx" || key === "redirect" || fill === false
            ? undefined
            : css(`--fill-${key}`) || undefined,
          dash: key === "shadow" ? [4, 3] : undefined,
          width: 1.75,
          points: { show: (plot: uPlot) => plot.data[0].length === 1 },
          show: visibilityRef.current[key] !== false,
        })),
      ],
      hooks: {
        draw: [plot => {
          if (annotationsRef.current.length) paintAnnotations(plot, annotationsRef.current, colors);
        }],
        setScale: [
          (plot, scaleKey) => {
            if (!dragZoom || scaleKey !== "x") return;
            const xScale = plot.scales.x;
            const fullMin = startRef.current / 1000;
            const fullMax = endRef.current / 1000;
            const span = Math.max(1, fullMax - fullMin);
            const curMin = xScale.min ?? fullMin;
            const curMax = xScale.max ?? fullMax;
            const isSubRange = (curMin - fullMin) > span * 0.01 || (fullMax - curMax) > span * 0.01;
            setZoomed(isSubRange);
          },
        ],
        setCursor: [plot => {
          const tip = tooltipRef.current;
          if (!tip) return;
          const { idx, left } = plot.cursor;
          const point = idx != null ? pointsRef.current[idx] : undefined;
          const at = idx != null ? plot.data[0][idx] : undefined;
          const activeSeries = seriesRef.current;
          const hasValue = point != null && activeSeries.some(({ key }) => point[key] != null);
          if (idx == null || left == null || left < 0 || at == null || !point || !hasValue) {
            tip.hidden = true;
            return;
          }
          tip.hidden = false;
          tip.classList.toggle("chart-tooltip-right", left < plot.over.clientWidth / 2);
          if (tooltipTimeRef.current) {
            tooltipTimeRef.current.textContent = relativeRef.current
              ? relativeTime(at)
              : shortTime.format(point.t);
          }
          const valueNodes = tooltipValueRefs.current;
          for (let i = 0; i < activeSeries.length; i++) {
            const node = valueNodes[i];
            if (node) node.textContent = format(point[activeSeries[i].key]);
          }
        }],
      },
    };

    const plot = new uPlot(options, aligned(pointsRef.current, currentSeries), target);
    plot.setScale("x", { min: startRef.current / 1000, max: endRef.current / 1000 });
    chart.current = plot;
    justCreatedRef.current = true;
    setZoomed(false);
    hideTooltip();

    const handleDblClick = () => {
      if (!dragZoom) return;
      plot.setScale("x", { min: startRef.current / 1000, max: endRef.current / 1000 });
      setZoomed(false);
    };
    if (dragZoom) {
      plot.over.addEventListener("dblclick", handleDblClick);
    }

    let rafId = 0;
    const observer = new ResizeObserver(() => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        const width = Math.max(160, target.clientWidth);
        if (width !== plot.width) plot.setSize({ width, height });
      });
    });
    observer.observe(target);
    return () => {
      if (rafId) cancelAnimationFrame(rafId);
      if (dragZoom) plot.over.removeEventListener("dblclick", handleDblClick);
      observer.disconnect();
      hideTooltip();
      plot.destroy();
      chart.current = null;
    };
  }, [theme, relative, height, seriesKey, dragZoom, isLight]);

  useEffect(() => {
    const plot = chart.current;
    if (!plot) return;
    if (justCreatedRef.current) {
      justCreatedRef.current = false;
      return;
    }
    plot.batch(() => {
      plot.setData(aligned(points, seriesRef.current), false);
      if (!zoomed) {
        plot.setScale("x", { min: start / 1000, max: end / 1000 });
      }
    });
  }, [points, start, end, theme, height, relative, seriesKey]);

  useEffect(() => {
    chart.current?.redraw(false, false);
  }, [annotations]);

  const hasSamples = points.some(point => series.some(({ key }) => point[key] != null));
  const selected = annotations.find(annotation => annotation.selected);
  const chartLabel = selected
    ? `Time series of packet verdicts. Event selected at ${relative ? relativeTime(selected.t / 1000) : shortTime.format(selected.t)}.`
    : "Time series of packet verdicts";

  const swatchProps = (key: Series["key"], color?: string) => {
    const custom = color ?? mutedAccent(key, isLight);
    if (custom) {
      return {
        className: "series-dot",
        style: { "--series-color": custom } as JSX.CSSProperties,
      };
    }
    return {
      className: `series-dot series-${key}`,
      style: undefined,
    };
  };

  return <>
    <div class="legend" aria-label={tr("Traffic series")}>
      {series.map(({ key, label, color }, index) => {
        const swatch = swatchProps(key, color);
        return (
          <button
            key={key}
            type="button"
            class="mono"
            aria-pressed={enabled[key] !== false}
            onClick={() => {
              const show = enabled[key] === false;
              chart.current?.setSeries(index + 1, { show });
              setEnabled(previous => ({ ...previous, [key]: show }));
            }}
          >
            <span class={swatch.className} style={swatch.style} aria-hidden="true" />
            <span>{tr(label)}</span>
          </button>
        );
      })}
      {dragZoom && zoomed && (
        <button type="button" class="button sm" onClick={resetZoom}>
          {tr("Reset zoom")}
        </button>
      )}
    </div>
    <div class="chart-frame">
      <div class="chart" ref={container} role="img" aria-label={chartLabel} />
      {!hasSamples && <p class="chart-empty">{tr(empty)}</p>}
      <div ref={tooltipRef} class="chart-tooltip" role="tooltip" hidden>
        <span ref={tooltipTimeRef} class="mono" />
        {series.map(({ key, label, color }, index) => {
          const swatch = swatchProps(key, color);
          return (
            <div key={key}>
              <i class={swatch.className} style={swatch.style} aria-hidden="true" />
              <span>{tr(label)}</span>
              <strong class="mono" ref={el => { tooltipValueRefs.current[index] = el; }} />
            </div>
          );
        })}
      </div>
    </div>
  </>;
}

/* ==========================================================================
   MultiModeTrafficPanel — CLI TUI `inspect traffic` 3-Mode Parity
   Mode 1: Protocols (Stacked Total Area + Drop Overlay + Live Protocol Table)
   Mode 2: PASS / DROP (High-precision Throughput via TrafficChart)
   Mode 3: Directional (WAN/Outside vs Protected/Inside + Rolling 10s History)
   ========================================================================== */

export type TrafficPanelMode = "protocols" | "pass_drop" | "directional";
export type TrafficUnit = "PPS" | "bps";

export interface ClassHistoryPoint {
  ts: number;
  arp: number;
  icmp: number;
  tcp: number;
  udp: number;
  dns: number;
  other: number;
  arpDrop: number;
  icmpDrop: number;
  tcpDrop: number;
  udpDrop: number;
  dnsDrop: number;
  otherDrop: number;
}

export interface MultiModeTrafficPanelProps {
  points: any[];
  classHistory?: ClassHistoryPoint[];
  classTotals?: Record<string, { pass: number; drop: number }>;
  outIfName?: string;
  inIfName?: string;
  trafficHistorySamples?: Array<Record<string, string>>;
  defaultMode?: TrafficPanelMode;
  unit?: TrafficUnit;
  bitsPerPacket?: number;
}

type ProtoKey = "tcp" | "dns" | "arp" | "icmp" | "udp" | "other";

interface ProtoMeta {
  key: ProtoKey;
  dropKey: "tcpDrop" | "dnsDrop" | "arpDrop" | "icmpDrop" | "udpDrop" | "otherDrop";
  label: string;
  lightColor: string;
  darkColor: string;
}

interface PalettePair {
  top: string;
  fill: string;
  lightTop: string;
  lightFill: string;
}

interface TrafficPalette {
  name: string;
  proto: Record<ProtoKey, PalettePair>;
  rx: { dark: string; light: string };
  pass: { dark: string; light: string };
  drop: { dark: string; light: string };
}

// 1:1 parity with native lapisctl_tui.h TUI_PALETTES (Lapis / Neon / Soft)
const TRAFFIC_PALETTES: readonly TrafficPalette[] = [
  {
    name: "Lapis",
    proto: {
      tcp:   { top: "rgb(249,115,22)",  fill: "rgb(194,65,12)",  lightTop: "#C2410C", lightFill: "#FB923C" },
      dns:   { top: "rgb(74,222,128)",  fill: "rgb(21,128,61)",  lightTop: "#15803D", lightFill: "#4ADE80" },
      arp:   { top: "rgb(192,132,252)", fill: "rgb(126,58,186)", lightTop: "#7E22CE", lightFill: "#C084FC" },
      icmp:  { top: "rgb(148,163,184)", fill: "rgb(100,116,139)", lightTop: "#475569", lightFill: "#94A3B8" },
      udp:   { top: "rgb(250,204,21)",  fill: "rgb(185,125,14)", lightTop: "#A16207", lightFill: "#FACC15" },
      other: { top: "rgb(161,161,170)", fill: "rgb(82,82,91)",   lightTop: "#52525B", lightFill: "#A1A1AA" },
    },
    rx:   { dark: "rgb(249,115,22)",  light: "#C2410C" },
    pass: { dark: "rgb(74,222,128)",  light: "#15803D" },
    drop: { dark: "#F85149",          light: "#DA1E28" },
  },
  {
    name: "Neon",
    proto: {
      tcp:   { top: "rgb(56,189,248)",  fill: "rgb(14,116,180)", lightTop: "#0284C7", lightFill: "#38BDF8" },
      dns:   { top: "rgb(34,197,94)",   fill: "rgb(21,148,68)",  lightTop: "#16A34A", lightFill: "#4ADE80" },
      arp:   { top: "rgb(232,121,249)", fill: "rgb(162,28,175)", lightTop: "#A21CAF", lightFill: "#E879F9" },
      icmp:  { top: "rgb(244,63,94)",   fill: "rgb(190,18,60)",  lightTop: "#E11D48", lightFill: "#FB7185" },
      udp:   { top: "rgb(253,224,71)",  fill: "rgb(202,138,4)",  lightTop: "#CA8A04", lightFill: "#FDE047" },
      other: { top: "rgb(148,163,184)", fill: "rgb(71,85,105)",  lightTop: "#475569", lightFill: "#94A3B8" },
    },
    rx:   { dark: "rgb(56,189,248)",  light: "#0284C7" },
    pass: { dark: "rgb(34,197,94)",   light: "#16A34A" },
    drop: { dark: "rgb(244,63,94)",   light: "#E11D48" },
  },
  {
    name: "Soft",
    proto: {
      tcp:   { top: "rgb(136,192,208)", fill: "rgb(76,106,138)", lightTop: "#3B6E8C", lightFill: "#88C0D0" },
      dns:   { top: "rgb(163,190,140)", fill: "rgb(84,112,76)",  lightTop: "#4F7A3E", lightFill: "#A3BE8C" },
      arp:   { top: "rgb(180,142,173)", fill: "rgb(104,76,102)", lightTop: "#7B4B75", lightFill: "#B48EAD" },
      icmp:  { top: "rgb(208,135,112)", fill: "rgb(128,74,60)",  lightTop: "#A8563E", lightFill: "#D08770" },
      udp:   { top: "rgb(235,203,139)", fill: "rgb(148,122,74)", lightTop: "#9B7B2E", lightFill: "#EBCB8B" },
      other: { top: "rgb(148,163,184)", fill: "rgb(71,85,105)",  lightTop: "#475569", lightFill: "#94A3B8" },
    },
    rx:   { dark: "rgb(136,192,208)", light: "#3B6E8C" },
    pass: { dark: "rgb(163,190,140)", light: "#4F7A3E" },
    drop: { dark: "rgb(208,135,112)", light: "#B84A39" },
  },
] as const;

const PROTO_SPECS: readonly ProtoMeta[] = [
  { key: "tcp",   dropKey: "tcpDrop",   label: "TCP",   lightColor: "#2563EB", darkColor: "rgb(96,165,250)" },
  { key: "dns",   dropKey: "dnsDrop",   label: "DNS",   lightColor: "#15803D", darkColor: "rgb(74,222,128)" },
  { key: "arp",   dropKey: "arpDrop",   label: "ARP",   lightColor: "#7E22CE", darkColor: "rgb(192,132,252)" },
  { key: "icmp",  dropKey: "icmpDrop",  label: "ICMP",  lightColor: "#C2410C", darkColor: "rgb(251,146,60)" },
  { key: "udp",   dropKey: "udpDrop",   label: "UDP",   lightColor: "#A16207", darkColor: "rgb(250,204,21)" },
  { key: "other", dropKey: "otherDrop", label: "Other", lightColor: "#475569", darkColor: "rgb(148,163,184)" },
] as const;

const intFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const ppsFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 });
const time24Fmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function usePanelTheme(): "light" | "dark" {
  const read = (): "light" | "dark" => {
    if (typeof document === "undefined") return "light";
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  };
  const [theme, setTheme] = useState<"light" | "dark">(read);
  useEffect(() => {
    if (typeof document === "undefined") return;
    setTheme(read());
    const obs = new MutationObserver(() => setTheme(read()));
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => obs.disconnect();
  }, []);
  return theme;
}

function useContainerWidth(ref: { current: HTMLElement | null }, fallback: number, dep?: string): number {
  const [width, setWidth] = useState<number>(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const measured = Math.floor(el.getBoundingClientRect().width || el.clientWidth);
      if (measured > 0) {
        const clamped = Math.max(240, measured);
        setWidth(prev => (prev === clamped ? prev : clamped));
      }
    };
    measure();
    let rafId = 0;
    const ro = new ResizeObserver(() => {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        measure();
      });
    });
    ro.observe(el);
    return () => {
      if (rafId) cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [ref, dep]);
  return width;
}

function toNum(v: unknown): number {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string") {
    const n = Number(v.trim());
    return Number.isFinite(n) ? n : 0;
  }
  return 0;
}

function toTsMs(v: unknown): number {
  const n = toNum(v);
  if (n <= 0) return 0;
  return n > 1e12 ? n : n * 1000;
}

function fmt24(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return "--:--:--";
  return time24Fmt.format(tsMs);
}

function fmtPps(v: number): string {
  if (!Number.isFinite(v) || v < 0) return "0";
  if (v >= 10000) return compact.format(v);
  return ppsFmt.format(v);
}

function fmtBps(v: number): string {
  if (!Number.isFinite(v) || v <= 0) return "0 bps";
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(2)} Mbps`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)} Kbps`;
  return `${Math.round(v)} bps`;
}

function fmtRate(v: number, unit: TrafficUnit): string {
  return unit === "bps" ? fmtBps(v) : fmtPps(v);
}

function fmtRateWithUnit(v: number, unit: TrafficUnit): string {
  return unit === "bps" ? fmtBps(v) : `${fmtPps(v)} pps`;
}

function fmtAxisRate(v: number, unit: TrafficUnit): string {
  if (!Number.isFinite(v) || v <= 0) return "0";
  if (unit === "bps") {
    if (v >= 1e9) return `${Number((v / 1e9).toFixed(1))}G`;
    if (v >= 1e6) return `${Number((v / 1e6).toFixed(1))}M`;
    if (v >= 1e3) return `${Number((v / 1e3).toFixed(1))}K`;
    return `${Math.round(v)}`;
  }
  return compact.format(v);
}

function fmtCount(v: number): string {
  if (!Number.isFinite(v) || v < 0) return "0";
  return intFmt.format(Math.round(v));
}

function niceCeil(maxVal: number): number {
  if (!Number.isFinite(maxVal) || maxVal <= 0) return 10;
  const exp = Math.pow(10, Math.floor(Math.log10(maxVal)));
  const frac = maxVal / exp;
  const mult = frac <= 1 ? 1 : frac <= 2 ? 2 : frac <= 5 ? 5 : 10;
  return mult * exp;
}

function normalizePoints(rawPoints: any[], scale = 1): Point[] {
  if (!Array.isArray(rawPoints)) return [];
  const mul = (v: unknown) => {
    if (v == null) return null;
    const n = Number(v);
    return Number.isFinite(n) ? n * scale : null;
  };
  const mulOpt = (v: unknown) => {
    if (v == null) return undefined;
    const n = Number(v);
    return Number.isFinite(n) ? n * scale : undefined;
  };
  const out: Point[] = [];
  for (const p of rawPoints) {
    if (!p || typeof p !== "object") continue;
    const t = toTsMs(p.t ?? p.ts);
    if (t <= 0) continue;
    out.push({
      t,
      rx: mul(p.rx),
      pass: mul(p.pass),
      drop: mul(p.drop),
      shadow: mulOpt(p.shadow),
      tx: mulOpt(p.tx),
      redirect: mulOpt(p.redirect),
      aborted: mulOpt(p.aborted),
    });
  }
  return out;
}

interface DirPoint {
  tsMs: number;
  pass: number;
  drop: number;
}

interface RollingWindowRow {
  windowLabel: string;
  rx: number;
  pass: number;
  drop: number;
  avgRate: number;
  dropRatio: number;
}

function MiniDirectionChart({
  title,
  data,
  isDark,
  unit,
  passColor: passColorProp,
  dropColor: dropColorProp,
  lineMode = false,
}: {
  title: string;
  data: DirPoint[];
  isDark: boolean;
  unit: TrafficUnit;
  passColor?: string;
  dropColor?: string;
  lineMode?: boolean;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const w = useContainerWidth(wrapRef, 420);
  const passColor = passColorProp ?? (isDark ? "rgb(74,222,128)" : "#15803D");
  const dropColor = dropColorProp ?? (isDark ? "#F85149" : "#DA1E28");
  const gridStroke = isDark ? "rgba(255, 255, 255, 0.07)" : "rgba(82, 91, 104, 0.14)";

  const latest = data.length > 0 ? data[data.length - 1] : null;
  const avgPass = data.length > 0 ? data.reduce((s, d) => s + d.pass, 0) / data.length : 0;
  const avgDrop = data.length > 0 ? data.reduce((s, d) => s + d.drop, 0) / data.length : 0;
  const curPass = latest?.pass ?? 0;
  const curDrop = latest?.drop ?? 0;
  const curTotal = curPass + curDrop;
  const dropPct = curTotal > 0 ? (curDrop / curTotal) * 100 : 0;

  const h = 136;
  const padL = 46;
  const padR = 10;
  const padT = 10;
  const padB = 22;
  const plotW = Math.max(10, w - padL - padR);
  const plotH = h - padT - padB;

  const maxY = niceCeil(data.reduce((m, d) => Math.max(m, d.pass + d.drop), 0));
  const yTicks = [0, maxY / 2, maxY];

  const xAt = (i: number) =>
    data.length <= 1 ? padL + plotW : padL + (i / (data.length - 1)) * plotW;
  const yAt = (v: number) => padT + plotH - (Math.max(0, v) / maxY) * plotH;

  const passPath = useMemo(() => {
    if (data.length < 2) return "";
    const top = data.map((d, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(d.pass).toFixed(1)}`).join(" ");
    return `${top} L${xAt(data.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
  }, [data, maxY, w]);

  const passLine = useMemo(() => {
    if (data.length < 2) return "";
    return data.map((d, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(d.pass).toFixed(1)}`).join(" ");
  }, [data, maxY, w]);

  const dropArea = useMemo(() => {
    if (data.length < 2) return "";
    const top = data.map((d, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(d.pass + d.drop).toFixed(1)}`).join(" ");
    const bot = [...data]
      .reverse()
      .map((d, ri) => {
        const i = data.length - 1 - ri;
        return `L${xAt(i).toFixed(1)},${yAt(d.pass).toFixed(1)}`;
      })
      .join(" ");
    return `${top} ${bot} Z`;
  }, [data, maxY, w]);

  const dropLine = useMemo(() => {
    if (data.length < 2) return "";
    return data.map((d, i) => `${i === 0 ? "M" : "L"}${xAt(i).toFixed(1)},${yAt(d.pass + d.drop).toFixed(1)}`).join(" ");
  }, [data, maxY, w]);

  const xLabels = useMemo(() => {
    if (data.length === 0) return [] as Array<{ x: number; text: string; anchor: "start" | "middle" | "end" }>;
    if (data.length === 1) return [{ x: padL + plotW / 2, text: fmt24(data[0].tsMs), anchor: "middle" as const }];
    const mid = Math.floor((data.length - 1) / 2);
    return [
      { x: xAt(0), text: fmt24(data[0].tsMs), anchor: "start" as const },
      { x: xAt(mid), text: fmt24(data[mid].tsMs), anchor: "middle" as const },
      { x: xAt(data.length - 1), text: fmt24(data[data.length - 1].tsMs), anchor: "end" as const },
    ];
  }, [data, w]);

  return (
    <div class="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-3 py-2.5 min-w-0">
      <div class="flex items-center justify-between gap-2 mb-1.5">
        <span class="text-[11px] font-bold tracking-[0.03em] text-[var(--text-primary)] truncate">
          {title}
        </span>
        <span class={`mono tabular-nums text-[11px] shrink-0 ${dropPct > 0 ? "text-[var(--status-drop)] font-semibold" : "text-[var(--text-muted)]"}`}>
          Drop {dropPct.toFixed(1)}%
        </span>
      </div>

      <div class="grid grid-cols-4 gap-1.5 mb-2 text-[11px]">
        <div>
          <div class="text-[10px] text-[var(--text-muted)]">CUR PASS</div>
          <div class="mono tabular-nums font-semibold" style={{ color: passColor }}>{fmtRate(curPass, unit)}</div>
        </div>
        <div>
          <div class="text-[10px] text-[var(--text-muted)]">CUR DROP</div>
          <div class="mono tabular-nums font-semibold" style={{ color: curDrop > 0 ? dropColor : "var(--text-primary)" }}>
            {fmtRate(curDrop, unit)}
          </div>
        </div>
        <div>
          <div class="text-[10px] text-[var(--text-muted)]">AVG PASS</div>
          <div class="mono tabular-nums font-medium">{fmtRate(avgPass, unit)}</div>
        </div>
        <div>
          <div class="text-[10px] text-[var(--text-muted)]">AVG DROP</div>
          <div class="mono tabular-nums font-medium">{fmtRate(avgDrop, unit)}</div>
        </div>
      </div>

      <div ref={wrapRef} class="w-full overflow-hidden">
        {data.length < 2 ? (
          <div
            class="flex items-center justify-center text-[11px] text-[var(--text-muted)] border border-dashed border-[var(--border-default)] rounded-sm"
            style={{ height: `${h}px` }}
          >
            {tr("Waiting for directional samples")}
          </div>
        ) : (
          <svg viewBox={`0 0 ${w} ${h}`} width={w} height={h} class="block w-full select-none">
            <rect
              x={padL}
              y={padT}
              width={plotW}
              height={plotH}
              rx={2}
              fill={isDark ? "#09090B" : "#F8FAFC"}
            />
            {yTicks.map((tick, idx) => {
              const y = yAt(tick);
              return (
                <g key={idx}>
                  <line x1={padL} x2={padL + plotW} y1={y} y2={y} stroke={gridStroke} strokeWidth="1" />
                  <text
                    x={padL - 5}
                    y={y + 3.5}
                    text-anchor="end"
                    fill="var(--text-muted)"
                    class="mono tabular-nums text-[10px]"
                  >
                    {fmtAxisRate(tick, unit)}
                  </text>
                </g>
              );
            })}
            {!lineMode && <path d={passPath} fill={passColor} fillOpacity={isDark ? 0.34 : 0.18} />}
            <path d={passLine} fill="none" stroke={passColor} strokeWidth={lineMode ? "2" : "1.75"} />
            {!lineMode && <path d={dropArea} fill={dropColor} fillOpacity={isDark ? 0.38 : 0.22} />}
            <path d={dropLine} fill="none" stroke={dropColor} strokeWidth={lineMode ? "2" : "1.75"} />
            {xLabels.map((lbl, idx) => (
              <text
                key={idx}
                x={lbl.x}
                y={padT + plotH + 15}
                text-anchor={lbl.anchor}
                fill="var(--text-muted)"
                class="mono tabular-nums text-[10px]"
              >
                {lbl.text}
              </text>
            ))}
          </svg>
        )}
      </div>
    </div>
  );
}

export function MultiModeTrafficPanel({
  points,
  classHistory,
  classTotals,
  outIfName,
  inIfName,
  trafficHistorySamples,
  defaultMode = "protocols",
  unit = "PPS",
  bitsPerPacket = 512,
}: MultiModeTrafficPanelProps) {
  const theme = usePanelTheme();
  const isDark = theme === "dark";
  const [mode, setMode] = useState<TrafficPanelMode>(defaultMode);
  const [paused, setPaused] = useState(false);
  const [lineMode, setLineMode] = useState(false);
  const [paletteIdx, setPaletteIdx] = useState(0);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const activePalette = TRAFFIC_PALETTES[paletteIdx] ?? TRAFFIC_PALETTES[0];
  const protoTopColor = (key: ProtoKey) =>
    isDark ? activePalette.proto[key].top : activePalette.proto[key].lightTop;
  const protoFillColor = (key: ProtoKey) =>
    isDark ? activePalette.proto[key].fill : activePalette.proto[key].lightFill;

  const protoWrapRef = useRef<HTMLDivElement>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const gChordUntilRef = useRef(0);
  const svgW = useContainerWidth(protoWrapRef, 860, mode);

  // Freeze incoming telemetry snapshot when user toggles [p] Pause
  const frozenRef = useRef({
    points,
    classHistory,
    classTotals,
    trafficHistorySamples,
  });
  if (!paused) {
    frozenRef.current = {
      points,
      classHistory,
      classTotals,
      trafficHistorySamples,
    };
  }
  const activePoints = frozenRef.current.points;
  const activeClassHistory = frozenRef.current.classHistory;
  const activeClassTotals = frozenRef.current.classTotals;
  const activeHistorySamples = frozenRef.current.trafficHistorySamples;

  // Chart keyboard shortcuts: 1/2/3 (Modes), v / Shift+G (Area/Line), c (Palette), p / Space (Pause)
  // Respects global `g <key>` navigation chord in main.tsx without intercepting it.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
      if (document.querySelector("dialog[open], .cli-tui-viewport")) return;
      const target = e.target as HTMLElement | null;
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
      if (e.key === "g" && !e.shiftKey) {
        gChordUntilRef.current = now + 800;
        return;
      }
      if (gChordUntilRef.current > now) {
        gChordUntilRef.current = 0;
        return;
      }
      gChordUntilRef.current = 0;

      if (e.key === "1") {
        setHoverIdx(null);
        setMode("protocols");
      } else if (e.key === "2") {
        setHoverIdx(null);
        setMode("pass_drop");
      } else if (e.key === "3") {
        setHoverIdx(null);
        setMode("directional");
      } else if (e.key === "v" || e.key === "V" || (e.key === "G" && e.shiftKey)) {
        setLineMode(prev => !prev);
      } else if (e.key === "c" || e.key === "C") {
        setPaletteIdx(prev => (prev + 1) % TRAFFIC_PALETTES.length);
      } else if (e.key === "p" || e.key === "P") {
        setPaused(prev => !prev);
      } else if (e.key === " ") {
        if (target && (target.tagName === "BUTTON" || target.tagName === "A")) return;
        e.preventDefault();
        setPaused(prev => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const unitScale = unit === "bps" ? (bitsPerPacket > 0 ? bitsPerPacket : 512) : 1;
  const unitSuffix = unit === "bps" ? "bps" : "PPS";
  const dropStrokeColor = isDark ? activePalette.drop.dark : activePalette.drop.light;
  const passPaletteColor = isDark ? activePalette.pass.dark : activePalette.pass.light;
  const rxPaletteColor = isDark ? activePalette.rx.dark : activePalette.rx.light;
  const mode2Series = useMemo(
    () => [
      { key: "rx" as const, label: "Ingress", color: rxPaletteColor, fill: !lineMode },
      { key: "pass" as const, label: "Clean passed", color: passPaletteColor, fill: !lineMode },
      { key: "drop" as const, label: "Mitigated drop", color: dropStrokeColor, fill: !lineMode },
    ],
    [rxPaletteColor, passPaletteColor, dropStrokeColor, lineMode],
  );

  const normalizedPoints = useMemo(() => {
    const live = normalizePoints(activePoints, unitScale);
    if (live.length >= 2) return live;
    if (Array.isArray(activeHistorySamples) && activeHistorySamples.length > 0) {
      const fromHist = normalizePoints(activeHistorySamples, unitScale);
      if (live.length === 1 && fromHist.length > 0) {
        const firstLiveTs = live[0].t;
        const prefix = fromHist.filter(p => p.t < firstLiveTs);
        return [...prefix, ...live];
      }
      if (fromHist.length > 0) return fromHist;
    }
    return live;
  }, [activePoints, activeHistorySamples, unitScale]);

  // Build effective protocol history from classHistory, backfilling from trafficHistorySamples when sparse
  const protoSeries = useMemo<ClassHistoryPoint[]>(() => {
    const fromHistory: ClassHistoryPoint[] = Array.isArray(activeHistorySamples)
      ? activeHistorySamples
          .map(s => ({
            ts: toTsMs(s.t),
            arp: Math.max(0, toNum(s.arp)) * unitScale,
            icmp: Math.max(0, toNum(s.icmp)) * unitScale,
            tcp: Math.max(0, toNum(s.tcp)) * unitScale,
            udp: Math.max(0, toNum(s.udp)) * unitScale,
            dns: Math.max(0, toNum(s.dns)) * unitScale,
            other: Math.max(0, toNum(s.other)) * unitScale,
            arpDrop: Math.max(0, toNum(s.arp_drop)) * unitScale,
            icmpDrop: Math.max(0, toNum(s.icmp_drop)) * unitScale,
            tcpDrop: Math.max(0, toNum(s.tcp_drop)) * unitScale,
            udpDrop: Math.max(0, toNum(s.udp_drop)) * unitScale,
            dnsDrop: Math.max(0, toNum(s.dns_drop)) * unitScale,
            otherDrop: Math.max(0, toNum(s.other_drop)) * unitScale,
          }))
          .filter(
            p =>
              p.ts > 0 &&
              p.arp + p.icmp + p.tcp + p.udp + p.dns + p.other +
                p.arpDrop + p.icmpDrop + p.tcpDrop + p.udpDrop + p.dnsDrop + p.otherDrop > 0,
          )
      : [];

    if (Array.isArray(activeClassHistory) && activeClassHistory.length > 0) {
      const mapped = activeClassHistory.map(item => ({
        ts: toTsMs(item.ts),
        arp: Math.max(0, toNum(item.arp)) * unitScale,
        icmp: Math.max(0, toNum(item.icmp)) * unitScale,
        tcp: Math.max(0, toNum(item.tcp)) * unitScale,
        udp: Math.max(0, toNum(item.udp)) * unitScale,
        dns: Math.max(0, toNum(item.dns)) * unitScale,
        other: Math.max(0, toNum(item.other)) * unitScale,
        arpDrop: Math.max(0, toNum(item.arpDrop)) * unitScale,
        icmpDrop: Math.max(0, toNum(item.icmpDrop)) * unitScale,
        tcpDrop: Math.max(0, toNum(item.tcpDrop)) * unitScale,
        udpDrop: Math.max(0, toNum(item.udpDrop)) * unitScale,
        dnsDrop: Math.max(0, toNum(item.dnsDrop)) * unitScale,
        otherDrop: Math.max(0, toNum(item.otherDrop)) * unitScale,
      }));
      if (mapped.length < 2 && fromHistory.length > 0) {
        const firstLiveTs = mapped[0].ts;
        const backfill = fromHistory.filter(p => p.ts < firstLiveTs).slice(-29);
        if (backfill.length > 0) return [...backfill, ...mapped];
      }
      return mapped;
    }

    return fromHistory;
  }, [activeClassHistory, activeHistorySamples, unitScale]);

  // Show Other only if > 0 in history or classTotals
  const activeProtos = useMemo(() => {
    const hasOther =
      protoSeries.some(p => p.other > 0 || p.otherDrop > 0) ||
      ((activeClassTotals?.other?.pass ?? 0) + (activeClassTotals?.other?.drop ?? 0) > 0);
    return hasOther ? PROTO_SPECS : PROTO_SPECS.filter(p => p.key !== "other");
  }, [protoSeries, activeClassTotals]);

  // Stacked SVG geometry for Mode 1 — responsive to container width (zero letterboxing)
  const svgH = 228;
  const padL = 54;
  const padR = 14;
  const padT = 12;
  const padB = 26;
  const plotW = Math.max(10, svgW - padL - padR);
  const plotH = svgH - padT - padB;

  // Stack TOTAL (Pass + Drop) per protocol + compute total Dropped overlay line
  const { maxStackY, stackedLayers, dropOverlay, hasDropOverlay } = useMemo(() => {
    const n = protoSeries.length;
    if (n === 0) {
      return {
        maxStackY: 10,
        stackedLayers: [] as Array<{ spec: ProtoMeta; y0: number[]; y1: number[] }>,
        dropOverlay: [] as number[],
        hasDropOverlay: false,
      };
    }
    const running = new Array<number>(n).fill(0);
    const dropSums = new Array<number>(n).fill(0);
    const layers: Array<{ spec: ProtoMeta; y0: number[]; y1: number[] }> = [];

    for (const spec of activeProtos) {
      const y0 = running.slice();
      const y1 = new Array<number>(n);
      for (let i = 0; i < n; i++) {
        const passVal = protoSeries[i][spec.key];
        const dropVal = protoSeries[i][spec.dropKey];
        const totalVal = passVal + dropVal;
        y1[i] = y0[i] + totalVal;
        running[i] = y1[i];
        dropSums[i] += dropVal;
      }
      layers.push({ spec, y0, y1 });
    }

    let peak = 0;
    let anyDrop = false;
    for (let i = 0; i < n; i++) {
      if (running[i] > peak) peak = running[i];
      if (dropSums[i] > 0) anyDrop = true;
    }
    return {
      maxStackY: niceCeil(peak),
      stackedLayers: layers,
      dropOverlay: dropSums,
      hasDropOverlay: anyDrop,
    };
  }, [protoSeries, activeProtos]);

  const xPos = (idx: number) =>
    protoSeries.length <= 1 ? padL + plotW : padL + (idx / (protoSeries.length - 1)) * plotW;
  const yPos = (val: number) => padT + plotH - (Math.max(0, val) / maxStackY) * plotH;

  const protoXTicks = useMemo(() => {
    const n = protoSeries.length;
    if (n === 0) return [] as Array<{ idx: number; label: string }>;
    const count = Math.min(6, n);
    if (count === 1) return [{ idx: 0, label: fmt24(protoSeries[0].ts) }];
    const ticks: Array<{ idx: number; label: string }> = [];
    for (let i = 0; i < count; i++) {
      const idx = Math.min(n - 1, Math.round((i * (n - 1)) / (count - 1)));
      ticks.push({ idx, label: fmt24(protoSeries[idx].ts) });
    }
    return ticks;
  }, [protoSeries]);

  // Honest live per-protocol metrics (all columns use consistent live PPS/bps units)
  const protoRows = useMemo(() => {
    const n = protoSeries.length;
    return activeProtos.map(spec => {
      let curPass = 0;
      let curDrop = 0;
      let totalSum = 0;
      let maxTotal = 0;

      for (let i = 0; i < n; i++) {
        const p = protoSeries[i][spec.key];
        const d = protoSeries[i][spec.dropKey];
        const tot = p + d;
        if (i === n - 1) {
          curPass = p;
          curDrop = d;
        }
        totalSum += tot;
        if (tot > maxTotal) maxTotal = tot;
      }

      const curTotal = curPass + curDrop;
      const liveDropPct = curTotal > 0 ? (curDrop / curTotal) * 100 : 0;
      const totalsEntry = activeClassTotals?.[spec.key];
      const cumulPassPkts = totalsEntry ? toNum(totalsEntry.pass) : null;
      const cumulDropPkts = totalsEntry ? toNum(totalsEntry.drop) : null;

      return {
        spec,
        curTotal,
        avgTotal: n > 0 ? totalSum / n : 0,
        maxTotal,
        curPass,
        curDrop,
        liveDropPct,
        cumulPassPkts,
        cumulDropPkts,
      };
    });
  }, [protoSeries, activeProtos, activeClassTotals]);

  const protoSummary = useMemo(() => {
    const livePass = protoRows.reduce((s, r) => s + r.curPass, 0);
    const liveDrop = protoRows.reduce((s, r) => s + r.curDrop, 0);
    const liveTotal = livePass + liveDrop;
    const liveDropPct = liveTotal > 0 ? (liveDrop / liveTotal) * 100 : 0;

    const hasCumul = protoRows.some(r => r.cumulPassPkts !== null || r.cumulDropPkts !== null);
    const cumulPass = protoRows.reduce((s, r) => s + (r.cumulPassPkts ?? 0), 0);
    const cumulDrop = protoRows.reduce((s, r) => s + (r.cumulDropPkts ?? 0), 0);

    return { liveTotal, livePass, liveDrop, liveDropPct, hasCumul, cumulPass, cumulDrop };
  }, [protoRows]);

  // Mode 2 (PASS / DROP) derived window & KPIs
  const { chartStart, chartEnd, latestPoint, avgRx } = useMemo(() => {
    const now = Date.now();
    if (normalizedPoints.length === 0) {
      return { chartStart: now - 60000, chartEnd: now, latestPoint: null as Point | null, avgRx: 0 };
    }
    const firstT = normalizedPoints[0].t;
    const lastT = normalizedPoints[normalizedPoints.length - 1].t;
    const startT = lastT > firstT ? firstT : lastT - 60000;
    let latest: Point | null = null;
    let rxSum = 0;
    let rxCnt = 0;
    for (let i = 0; i < normalizedPoints.length; i++) {
      const p = normalizedPoints[i];
      if (p.rx != null || p.pass != null || p.drop != null) latest = p;
      if (p.rx != null) {
        rxSum += p.rx;
        rxCnt++;
      }
    }
    return {
      chartStart: startT,
      chartEnd: lastT,
      latestPoint: latest,
      avgRx: rxCnt > 0 ? rxSum / rxCnt : 0,
    };
  }, [normalizedPoints]);

  const mode2Rx = latestPoint?.rx ?? 0;
  const mode2Pass = latestPoint?.pass ?? 0;
  const mode2Drop = latestPoint?.drop ?? 0;
  const mode2Total = mode2Pass + mode2Drop > 0 ? mode2Pass + mode2Drop : mode2Rx;
  const mode2DropPct = mode2Total > 0 ? (mode2Drop / mode2Total) * 100 : 0;

  // Mode 3 (Directional) split series + Rolling 10s vnStat History
  const { outSeries, inSeries, rollingWindows } = useMemo(() => {
    const samples = Array.isArray(activeHistorySamples) ? activeHistorySamples : [];
    const outPts: DirPoint[] = [];
    const inPts: DirPoint[] = [];

    if (samples.length > 0) {
      for (const s of samples) {
        const tsMs = toTsMs(s.t);
        if (tsMs <= 0) continue;
        const outPass = Math.max(0, toNum(s.out_pass ?? s.out)) * unitScale;
        const outDrop = Math.max(0, toNum(s.out_drop ?? 0)) * unitScale;
        const inPass = Math.max(0, toNum(s.in_pass ?? s.in)) * unitScale;
        const inDrop = Math.max(0, toNum(s.in_drop ?? 0)) * unitScale;
        outPts.push({ tsMs, pass: outPass, drop: outDrop });
        inPts.push({ tsMs, pass: inPass, drop: inDrop });
      }
    } else if (normalizedPoints.length > 0) {
      for (const p of normalizedPoints) {
        outPts.push({ tsMs: p.t, pass: Math.max(0, p.pass ?? 0), drop: Math.max(0, p.drop ?? 0) });
        inPts.push({ tsMs: p.t, pass: Math.max(0, p.tx ?? 0), drop: 0 });
      }
    }

    // Build 10s rolling windows from trafficHistorySamples (or unscaled points when sparse)
    const buckets = new Map<number, { rxSum: number; passSum: number; dropSum: number; count: number }>();

    const useSamples = samples.length >= 2;
    if (useSamples) {
      for (const s of samples) {
        const tsMs = toTsMs(s.t);
        if (tsMs <= 0) continue;
        const winStartSec = Math.floor(tsMs / 1000 / 10) * 10;
        const entry = buckets.get(winStartSec) ?? { rxSum: 0, passSum: 0, dropSum: 0, count: 0 };
        entry.rxSum += Math.max(0, toNum(s.rx));
        entry.passSum += Math.max(0, toNum(s.pass));
        entry.dropSum += Math.max(0, toNum(s.drop));
        entry.count += 1;
        buckets.set(winStartSec, entry);
      }
    } else {
      const rawPoints = normalizePoints(activePoints, 1);
      for (const p of rawPoints) {
        if (p.rx == null && p.pass == null && p.drop == null) continue;
        const winStartSec = Math.floor(p.t / 1000 / 10) * 10;
        const entry = buckets.get(winStartSec) ?? { rxSum: 0, passSum: 0, dropSum: 0, count: 0 };
        entry.rxSum += Math.max(0, p.rx ?? 0);
        entry.passSum += Math.max(0, p.pass ?? 0);
        entry.dropSum += Math.max(0, p.drop ?? 0);
        entry.count += 1;
        buckets.set(winStartSec, entry);
      }
    }

    const rows: RollingWindowRow[] = Array.from(buckets.entries())
      .sort((a, b) => b[0] - a[0])
      .slice(0, 12)
      .map(([winSec, agg]) => {
        const avgPps = agg.count > 0 ? agg.rxSum / agg.count : 0;
        const denom = agg.passSum + agg.dropSum > 0 ? agg.passSum + agg.dropSum : agg.rxSum;
        const dropRatio = denom > 0 ? (agg.dropSum / denom) * 100 : 0;
        return {
          windowLabel: `${fmt24(winSec * 1000)} – ${fmt24((winSec + 10) * 1000)}`,
          rx: agg.rxSum,
          pass: agg.passSum,
          drop: agg.dropSum,
          avgRate: avgPps * unitScale,
          dropRatio,
        };
      });

    return { outSeries: outPts, inSeries: inPts, rollingWindows: rows };
  }, [activeHistorySamples, normalizedPoints, activePoints, unitScale]);

  const hoveredPoint = hoverIdx != null && hoverIdx >= 0 && hoverIdx < protoSeries.length ? protoSeries[hoverIdx] : null;
  const hoveredTotal = hoveredPoint
    ? activeProtos.reduce((s, spec) => s + hoveredPoint[spec.key] + hoveredPoint[spec.dropKey], 0)
    : 0;
  const hoveredDrop = hoveredPoint
    ? activeProtos.reduce((s, spec) => s + hoveredPoint[spec.dropKey], 0)
    : 0;

  const outLabel = outIfName ? `WAN / Outside (${outIfName})` : "WAN / Outside";
  const inLabel = inIfName ? `Protected / Inside (${inIfName})` : "Protected / Inside";

  const modeTabs = [
    { id: "protocols", label: "Protocols", shortcut: "1", title: "Protocols (Shortcut: 1)" },
    { id: "pass_drop", label: "Pass / Drop", shortcut: "2", title: "Pass / Drop (Shortcut: 2)" },
    { id: "directional", label: "Directional", shortcut: "3", title: "Directional (Shortcut: 3)" },
  ] as const;

  const handleTabListKeyDown = (e: KeyboardEvent) => {
    const currentIdx = modeTabs.findIndex(t => t.id === mode);
    if (currentIdx < 0) return;
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (currentIdx + 1) % modeTabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (currentIdx - 1 + modeTabs.length) % modeTabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = modeTabs.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      setHoverIdx(null);
      setMode(modeTabs[nextIdx].id);
      tabRefs.current[nextIdx]?.focus();
    }
  };

  return (
    <div class="flex flex-col gap-2.5 min-w-0">
      {/* Header + Mode Switcher + Clean Web Controls */}
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-2">
          <div
            role="tablist"
            aria-label={tr("Traffic inspection mode")}
            onKeyDown={handleTabListKeyDown}
            class="inline-flex flex-wrap items-center gap-0.5 p-0.5 rounded-sm bg-[var(--bg-subtle)] border border-[var(--border-default)]"
          >
            {modeTabs.map((tab, idx) => {
              const isSelected = mode === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={el => {
                    tabRefs.current[idx] = el;
                  }}
                  id={`traffic-tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={`traffic-panel-${tab.id}`}
                  aria-keyshortcuts={tab.shortcut}
                  tabIndex={isSelected ? 0 : -1}
                  title={tr(tab.title)}
                  class={`px-2.5 py-1 rounded-sm text-[11px] leading-tight whitespace-nowrap border-0 transition-colors ${
                    isSelected
                      ? "bg-[var(--accent-primary)] text-white font-semibold"
                      : "bg-transparent text-[var(--text-secondary)] font-medium hover:text-[var(--text-primary)]"
                  }`}
                  onClick={() => {
                    setHoverIdx(null);
                    setMode(tab.id);
                  }}
                >
                  {tr(tab.label)}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            aria-pressed={lineMode}
            aria-keyshortcuts="v"
            title={tr("Toggle Area / Line chart (Shortcut: v)")}
            class={`inline-flex items-center gap-1.5 px-2 py-1 rounded-sm text-[11px] leading-tight border transition-colors ${
              lineMode
                ? "bg-[var(--bg-hover)] border-[var(--border-strong)] text-[var(--text-primary)] font-semibold"
                : "bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
            onClick={() => setLineMode(prev => !prev)}
          >
            {lineMode ? <LineChart size={13} aria-hidden="true" /> : <AreaChart size={13} aria-hidden="true" />}
            <span>{lineMode ? tr("Line") : tr("Area")}</span>
          </button>

          <button
            type="button"
            aria-label={`${tr("Color palette")}: ${activePalette.name}`}
            aria-keyshortcuts="c"
            title={tr("Cycle color palette (Shortcut: c)")}
            class="inline-flex items-center gap-1.5 px-2 py-1 rounded-sm text-[11px] leading-tight border bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
            onClick={() => setPaletteIdx(prev => (prev + 1) % TRAFFIC_PALETTES.length)}
          >
            <Palette size={13} aria-hidden="true" />
            <span>{activePalette.name}</span>
          </button>

          <button
            type="button"
            aria-pressed={paused}
            aria-keyshortcuts="p"
            title={tr("Pause or resume live chart (Shortcut: p)")}
            class={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] leading-tight border transition-colors ${
              paused
                ? "bg-[var(--amber-bg,rgba(210,153,34,0.16))] border-[var(--amber)] text-[var(--amber)] font-semibold"
                : "bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
            onClick={() => setPaused(p => !p)}
          >
            <span
              aria-hidden="true"
              class={`inline-block w-1.5 h-1.5 rounded-full ${paused ? "bg-[var(--amber)]" : "bg-[var(--status-pass)]"}`}
            />
            {paused ? <Play size={12} aria-hidden="true" /> : <Pause size={12} aria-hidden="true" />}
            <span>{paused ? tr("Paused") : tr("Live")}</span>
          </button>
        </div>

        <span class="mono text-[11px] text-[var(--text-muted)] whitespace-nowrap">
          {outLabel} ⇄ {inLabel}
        </span>
      </div>

      {/* MODE 1: PROTOCOLS */}
      {mode === "protocols" && (
        <div
          id="traffic-panel-protocols"
          role="tabpanel"
          aria-labelledby="traffic-tab-protocols"
          class="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-3.5 py-3 text-[var(--text-primary)] min-w-0 flex flex-col gap-2.5"
        >
          {/* Legend */}
          <div class="flex flex-wrap items-center gap-3 text-[11px]">
            {activeProtos.map(spec => (
              <span key={spec.key} class="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                <span
                  aria-hidden="true"
                  class="inline-block w-2.5 h-2.5 rounded-[2px]"
                  style={{ background: protoTopColor(spec.key) }}
                />
                <span class="font-semibold text-[var(--text-primary)]">{spec.label}</span>
              </span>
            ))}
            {hasDropOverlay && (
              <span class="inline-flex items-center gap-1.5 text-[var(--status-drop)]">
                <span
                  aria-hidden="true"
                  class="inline-block w-3.5 h-0 border-t-2 border-dashed"
                  style={{ borderColor: dropStrokeColor }}
                />
                <span class="font-semibold">{tr("Dropped")}</span>
              </span>
            )}
            <span class="mono ml-auto text-[var(--text-muted)]">
              {paused ? `${tr("PAUSED")} · ` : ""}
              {unit === "bps" ? tr("Stacked bps (Pass + Drop)") : tr("Stacked PPS (Pass + Drop)")}
            </span>
          </div>

          {/* Stacked SVG Area Chart */}
          <div ref={protoWrapRef} class="relative w-full overflow-hidden">
            {protoSeries.length < 1 ? (
              <div class="relative w-full overflow-hidden rounded-[2px] border border-[var(--border-default)]" style={{ height: "148px" }}>
                <svg viewBox={`0 0 ${svgW} 148`} width={svgW} height={148} class="block w-full h-full" aria-hidden="true">
                  <rect x="0" y="0" width={svgW} height={svgH} fill={theme === "dark" ? "#09090B" : "#FFFFFF"} />
                  {[0.2, 0.45, 0.7].map(f => (
                    <line
                      key={f}
                      x1="0"
                      x2={svgW}
                      y1={Math.round(148 * f)}
                      y2={Math.round(148 * f)}
                      stroke={theme === "dark" ? "rgba(148, 163, 184, 0.08)" : "rgba(15, 23, 42, 0.07)"}
                      stroke-dasharray="3 3"
                    />
                  ))}
                  <line
                    x1="0"
                    x2={svgW}
                    y1={126}
                    y2={126}
                    stroke={theme === "dark" ? "rgba(59, 130, 246, 0.35)" : "rgba(37, 99, 235, 0.28)"}
                    stroke-width="1.25"
                  />
                </svg>
                <div class="absolute inset-0 flex items-center justify-center pointer-events-none">
                  <span class="px-2.5 py-1 rounded-[2px] border border-[var(--border-default)] bg-[var(--bg-surface)] text-[11px] font-mono text-[var(--text-muted)]">
                    0 {unit} · {tr("Waiting for per-protocol traffic samples...")}
                  </span>
                </div>
              </div>
            ) : (
              <svg
                viewBox={`0 0 ${svgW} ${svgH}`}
                width={svgW}
                height={svgH}
                role="img"
                aria-label={tr("Stacked protocol traffic rate chart")}
                class="block w-full select-none"
                onMouseLeave={() => setHoverIdx(null)}
                onMouseMove={e => {
                  const rect = e.currentTarget.getBoundingClientRect();
                  if (rect.width <= 0 || protoSeries.length === 0) return;
                  if (protoSeries.length === 1) {
                    setHoverIdx(0);
                    return;
                  }
                  const svgX = ((e.clientX - rect.left) / rect.width) * svgW;
                  const clamped = Math.max(padL, Math.min(padL + plotW, svgX));
                  const ratio = (clamped - padL) / Math.max(1, plotW);
                  const idx = Math.round(ratio * (protoSeries.length - 1));
                  setHoverIdx(Math.max(0, Math.min(protoSeries.length - 1, idx)));
                }}
              >
                {/* Grafana-style deep dark plot backdrop (#111217) */}
                <rect
                  x={padL}
                  y={padT}
                  width={plotW}
                  height={plotH}
                  rx={2}
                  fill={isDark ? "#09090B" : "#F8FAFC"}
                />

                {/* Horizontal gridlines + Y-axis labels */}
                {[0, 0.25, 0.5, 0.75, 1].map((f, i) => {
                  const val = maxStackY * f;
                  const y = yPos(val);
                  return (
                    <g key={i}>
                      <line
                        x1={padL}
                        x2={padL + plotW}
                        y1={y}
                        y2={y}
                        stroke={isDark ? "rgba(148, 163, 184, 0.08)" : "rgba(82, 91, 104, 0.14)"}
                        strokeWidth="1"
                      />
                      <text
                        x={padL - 6}
                        y={y + 3.5}
                        text-anchor="end"
                        fill="var(--text-secondary)"
                        class="mono tabular-nums text-[10px]"
                      >
                        {fmtAxisRate(val, unit)}
                      </text>
                    </g>
                  );
                })}

                {/* Stacked layers: clean short ramp for 1 sample, full area for >= 2 samples */}
                {protoSeries.length === 1 ? (
                  <>
                    <text
                      x={padL + 10}
                      y={padT + 16}
                      fill="var(--text-muted)"
                      class="mono text-[10px]"
                    >
                      {tr("Collecting live timeline (1 sample)…")}
                    </text>
                    {stackedLayers.map(({ spec, y0, y1 }) => {
                      const topColor = protoTopColor(spec.key);
                      const fillColor = protoFillColor(spec.key);
                      const x0 = padL + plotW * 0.88;
                      const x1 = padL + plotW;
                      const baseY = yPos(0);
                      const topY = yPos(y1[0]);
                      const botY = yPos(y0[0]);
                      return (
                        <g key={spec.key}>
                          {!lineMode && (
                            <path
                              d={`M${x0.toFixed(1)},${baseY.toFixed(1)} L${x1.toFixed(1)},${topY.toFixed(1)} L${x1.toFixed(1)},${botY.toFixed(1)} Z`}
                              fill={fillColor}
                              fillOpacity={isDark ? 0.62 : 0.28}
                            />
                          )}
                          <line x1={x0} y1={baseY} x2={x1} y2={topY} stroke={topColor} strokeWidth={lineMode ? "2" : "1.75"} />
                          {y1[0] > y0[0] && (
                            <circle cx={x1} cy={topY} r={3} fill={topColor} />
                          )}
                        </g>
                      );
                    })}
                    {hasDropOverlay && (
                      <circle cx={padL + plotW} cy={yPos(dropOverlay[0])} r={3.5} fill={dropStrokeColor} />
                    )}
                  </>
                ) : (
                  <>
                    {stackedLayers.map(({ spec, y0, y1 }) => {
                      const topColor = protoTopColor(spec.key);
                      const fillColor = protoFillColor(spec.key);
                      const topPts = y1
                        .map((v, i) => `${i === 0 ? "M" : "L"}${xPos(i).toFixed(1)},${yPos(v).toFixed(1)}`)
                        .join(" ");
                      const botPts = [...y0]
                        .reverse()
                        .map((v, ri) => {
                          const i = y0.length - 1 - ri;
                          return `L${xPos(i).toFixed(1)},${yPos(v).toFixed(1)}`;
                        })
                        .join(" ");
                      return (
                        <g key={spec.key}>
                          {!lineMode && (
                            <path d={`${topPts} ${botPts} Z`} fill={fillColor} fillOpacity={isDark ? 0.62 : 0.28} />
                          )}
                          <path d={topPts} fill="none" stroke={topColor} strokeWidth={lineMode ? "2" : "1.75"} />
                        </g>
                      );
                    })}

                    {/* Total Dropped overlay line */}
                    {hasDropOverlay && (
                      <path
                        d={dropOverlay
                          .map((v, i) => `${i === 0 ? "M" : "L"}${xPos(i).toFixed(1)},${yPos(v).toFixed(1)}`)
                          .join(" ")}
                        fill="none"
                        stroke={dropStrokeColor}
                        strokeWidth="1.75"
                        strokeDasharray="5 3"
                      />
                    )}
                  </>
                )}

                {/* Hover Crosshair + Top Marker */}
                {hoverIdx != null && (
                  <g>
                    <line
                      x1={xPos(hoverIdx)}
                      x2={xPos(hoverIdx)}
                      y1={padT}
                      y2={padT + plotH}
                      stroke="var(--text-primary)"
                      strokeOpacity={0.55}
                      strokeDasharray="3 3"
                      strokeWidth="1"
                    />
                    {stackedLayers.length > 0 && (
                      <circle
                        cx={xPos(hoverIdx)}
                        cy={yPos(stackedLayers[stackedLayers.length - 1].y1[hoverIdx] ?? 0)}
                        r={3}
                        fill="var(--text-primary)"
                      />
                    )}
                    {hasDropOverlay && (dropOverlay[hoverIdx] ?? 0) > 0 && (
                      <circle
                        cx={xPos(hoverIdx)}
                        cy={yPos(dropOverlay[hoverIdx])}
                        r={3}
                        fill={dropStrokeColor}
                      />
                    )}
                  </g>
                )}

                {/* X-axis 24h ticks */}
                {protoXTicks.map((tick, i) => {
                  const x = xPos(tick.idx);
                  const anchor =
                    protoXTicks.length === 1
                      ? "end"
                      : i === 0
                        ? "start"
                        : i === protoXTicks.length - 1
                          ? "end"
                          : "middle";
                  return (
                    <g key={`${tick.idx}-${i}`}>
                      <line
                        x1={x}
                        x2={x}
                        y1={padT + plotH}
                        y2={padT + plotH + 4}
                        stroke="var(--border-strong)"
                        strokeWidth="1"
                      />
                      <text
                        x={x}
                        y={padT + plotH + 17}
                        text-anchor={anchor}
                        fill="var(--text-secondary)"
                        class="mono tabular-nums text-[10px]"
                      >
                        {tick.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            )}

            {/* Interactive Hover Tooltip — anchored cleanly beside crosshair */}
            {hoveredPoint && hoverIdx != null && (
              <div
                role="tooltip"
                class="absolute top-2.5 bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded px-2.5 py-1.5 text-[11px] pointer-events-none z-10 min-w-[168px] shadow-sm"
                style={
                  xPos(hoverIdx) < padL + plotW / 2
                    ? { left: `${Math.min(Math.max(padL + 8, Math.round(xPos(hoverIdx) + 12)), Math.max(padL + 8, svgW - 190))}px` }
                    : { right: `${Math.min(Math.max(padR + 8, Math.round(svgW - xPos(hoverIdx) + 12)), Math.max(padR + 8, svgW - 190))}px` }
                }
              >
                <div class="mono font-semibold mb-1 text-[var(--text-primary)]">
                  {fmt24(hoveredPoint.ts)}
                </div>
                {activeProtos.map(spec => {
                  const passVal = hoveredPoint[spec.key];
                  const dropVal = hoveredPoint[spec.dropKey];
                  const totVal = passVal + dropVal;
                  return (
                    <div key={spec.key} class="flex items-center justify-between gap-2.5 leading-snug">
                      <span class="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
                        <span
                          aria-hidden="true"
                          class="inline-block w-2 h-2 rounded-full"
                          style={{ background: protoTopColor(spec.key) }}
                        />
                        {spec.label}
                      </span>
                      <span class="mono tabular-nums text-[var(--text-primary)] font-semibold">
                        {fmtRateWithUnit(totVal, unit)}
                        {dropVal > 0 && (
                          <span class="text-[var(--status-drop)] font-normal ml-1">
                            ({fmtRate(dropVal, unit)} drop)
                          </span>
                        )}
                      </span>
                    </div>
                  );
                })}
                <div class="flex justify-between gap-2.5 mt-1 pt-1 border-t border-[var(--border-default)] font-semibold">
                  <span class="text-[var(--text-secondary)]">{tr("Total")}</span>
                  <span class="mono tabular-nums">{fmtRateWithUnit(hoveredTotal, unit)}</span>
                </div>
                {hoveredDrop > 0 && (
                  <div class="flex justify-between gap-2.5 font-semibold text-[var(--status-drop)]">
                    <span>{tr("Dropped")}</span>
                    <span class="mono tabular-nums">{fmtRateWithUnit(hoveredDrop, unit)}</span>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Protocol Breakdown Table — 100% honest live rate units */}
          <div class="w-full overflow-x-auto" role="region" aria-label={tr("Protocol breakdown")} tabIndex={0}>
            <table class="w-full border-collapse text-[12px] tabular-nums">
              <thead>
                <tr class="border-b border-[var(--border-strong)] text-[var(--text-secondary)] text-[11px] uppercase tracking-[0.03em]">
                  <th class="text-left py-1.5 px-2 font-semibold">{tr("Protocol")}</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Cur ({unitSuffix})</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Avg ({unitSuffix})</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Max ({unitSuffix})</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Pass ({unitSuffix})</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Drop ({unitSuffix})</th>
                  <th class="text-right py-1.5 px-2 font-semibold">Live Drop%</th>
                </tr>
              </thead>
              <tbody>
                {protoRows.map(row => (
                  <tr key={row.spec.key} class="border-b border-[var(--border-default)]">
                    <td class="py-1.5 px-2 font-semibold whitespace-nowrap">
                      <span class="inline-flex items-center gap-1.5">
                        <span
                          aria-hidden="true"
                          class="inline-block w-2 h-2 rounded-[2px]"
                          style={{ background: protoTopColor(row.spec.key) }}
                        />
                        {row.spec.label}
                      </span>
                    </td>
                    <td class="mono py-1.5 px-2 text-right">{fmtRate(row.curTotal, unit)}</td>
                    <td class="mono py-1.5 px-2 text-right">{fmtRate(row.avgTotal, unit)}</td>
                    <td class="mono py-1.5 px-2 text-right">{fmtRate(row.maxTotal, unit)}</td>
                    <td class="mono py-1.5 px-2 text-right text-[var(--status-pass)]">{fmtRate(row.curPass, unit)}</td>
                    <td
                      class={`mono py-1.5 px-2 text-right ${
                        row.curDrop > 0 ? "text-[var(--status-drop)] font-semibold" : "text-[var(--text-muted)]"
                      }`}
                    >
                      {fmtRate(row.curDrop, unit)}
                    </td>
                    <td
                      class={`mono py-1.5 px-2 text-right ${
                        row.liveDropPct > 0 ? "text-[var(--status-drop)] font-semibold" : "text-[var(--text-muted)]"
                      }`}
                    >
                      {row.liveDropPct.toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Summary Strip — Live rates + clearly labeled cumulative packet totals */}
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 px-2.5 py-2 bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-sm">
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">LIVE TOTAL ({unitSuffix})</div>
              <div class="mono tabular-nums text-[13px] font-semibold mt-0.5">
                {fmtRateWithUnit(protoSummary.liveTotal, unit)}
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">LIVE PASS ({unitSuffix})</div>
              <div class="mono tabular-nums text-[13px] font-semibold mt-0.5 text-[var(--status-pass)]">
                {fmtRateWithUnit(protoSummary.livePass, unit)}
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">LIVE DROP ({unitSuffix})</div>
              <div
                class={`mono tabular-nums text-[13px] font-semibold mt-0.5 ${
                  protoSummary.liveDrop > 0 ? "text-[var(--status-drop)]" : "text-[var(--text-primary)]"
                }`}
              >
                {fmtRateWithUnit(protoSummary.liveDrop, unit)}
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">LIVE DROP%</div>
              <div
                class={`mono tabular-nums text-[13px] font-semibold mt-0.5 ${
                  protoSummary.liveDropPct > 0 ? "text-[var(--status-drop)]" : "text-[var(--text-primary)]"
                }`}
              >
                {protoSummary.liveDropPct.toFixed(2)}%
              </div>
            </div>
            {protoSummary.hasCumul && (protoSummary.cumulPass > 0 || protoSummary.cumulDrop > 0) && (
              <div class="col-span-2 sm:col-span-4 pt-1 border-t border-[var(--border-default)] flex flex-wrap items-center justify-between gap-2 text-[10px] text-[var(--text-muted)] mono tabular-nums">
                <span>
                  {tr("Cumulative class counters")}: {fmtCount(protoSummary.cumulPass)} pass pkts · {fmtCount(protoSummary.cumulDrop)} drop pkts
                </span>
                <span>
                  Cumul. Drop%{" "}
                  {protoSummary.cumulPass + protoSummary.cumulDrop > 0
                    ? `${((protoSummary.cumulDrop / (protoSummary.cumulPass + protoSummary.cumulDrop)) * 100).toFixed(2)}%`
                    : "0.00%"}
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* MODE 2: PASS / DROP */}
      {mode === "pass_drop" && (
        <div
          id="traffic-panel-pass_drop"
          role="tabpanel"
          aria-labelledby="traffic-tab-pass_drop"
          class="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-3.5 py-3 text-[var(--text-primary)] min-w-0 flex flex-col gap-2.5"
        >
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 px-2.5 py-2 bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-sm">
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">RX (CUR / AVG)</div>
              <div class="mono tabular-nums text-[13px] font-semibold mt-0.5 text-[var(--status-info)]">
                {fmtRate(mode2Rx, unit)}{" "}
                <span class="text-[11px] text-[var(--text-muted)]">/ {fmtRateWithUnit(avgRx, unit)}</span>
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">PASS</div>
              <div class="mono tabular-nums text-[13px] font-semibold mt-0.5 text-[var(--status-pass)]">
                {fmtRateWithUnit(mode2Pass, unit)}
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">DROP</div>
              <div
                class={`mono tabular-nums text-[13px] font-semibold mt-0.5 ${
                  mode2Drop > 0 ? "text-[var(--status-drop)]" : "text-[var(--text-primary)]"
                }`}
              >
                {fmtRateWithUnit(mode2Drop, unit)}
              </div>
            </div>
            <div>
              <div class="text-[10px] text-[var(--text-muted)] font-semibold">LIVE DROP%</div>
              <div
                class={`mono tabular-nums text-[13px] font-semibold mt-0.5 ${
                  mode2DropPct > 0 ? "text-[var(--status-drop)]" : "text-[var(--text-primary)]"
                }`}
              >
                {mode2DropPct.toFixed(2)}%
              </div>
            </div>
          </div>

          <div class="rounded-sm overflow-hidden" style={{ background: isDark ? "#111217" : "#F8FAFC" }}>
            <TrafficChart
              points={normalizedPoints}
              start={chartStart}
              end={chartEnd}
              theme={theme}
              height={272}
              series={mode2Series}
              empty="Waiting for PASS / DROP traffic samples"
            />
          </div>
        </div>
      )}

      {/* MODE 3: DIRECTIONAL */}
      {mode === "directional" && (
        <div
          id="traffic-panel-directional"
          role="tabpanel"
          aria-labelledby="traffic-tab-directional"
          class="flex flex-col gap-2.5 min-w-0"
        >
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            <MiniDirectionChart
              title={`${outLabel} · PASS / DROP (${unitSuffix})`}
              data={outSeries}
              isDark={isDark}
              unit={unit}
              passColor={passPaletteColor}
              dropColor={dropStrokeColor}
              lineMode={lineMode}
            />
            <MiniDirectionChart
              title={`${inLabel} · PASS / DROP (${unitSuffix})`}
              data={inSeries}
              isDark={isDark}
              unit={unit}
              passColor={passPaletteColor}
              dropColor={dropStrokeColor}
              lineMode={lineMode}
            />
          </div>

          {/* Rolling 10s History (vnStat style with PASS/DROP ratio bar) */}
          <div class="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-3.5 py-3 text-[var(--text-primary)] min-w-0">
            <div class="flex items-center justify-between gap-2 mb-2">
              <span class="text-[12px] font-semibold text-[var(--text-primary)]">
                {tr("Rolling 10s History")}
              </span>
              <span class="mono text-[11px] text-[var(--text-muted)]">
                {rollingWindows.length} window{rollingWindows.length === 1 ? "" : "s"}
              </span>
            </div>

            {rollingWindows.length === 0 ? (
              <div class="py-3.5 px-2.5 text-center text-[12px] text-[var(--text-muted)] bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-sm">
                {tr("No 10-second traffic history windows recorded yet")}
              </div>
            ) : (
              <div class="w-full overflow-x-auto" role="region" aria-label={tr("Recent traffic windows")} tabIndex={0}>
                <table class="w-full border-collapse text-[12px] tabular-nums">
                  <thead>
                    <tr class="border-b border-[var(--border-strong)] text-[var(--text-secondary)] text-[11px] uppercase tracking-[0.03em]">
                      <th class="text-left py-1.5 px-2 font-semibold">{tr("Window")}</th>
                      <th class="text-right py-1.5 px-2 font-semibold">RX (PKTS)</th>
                      <th class="text-right py-1.5 px-2 font-semibold">PASS (PKTS)</th>
                      <th class="text-right py-1.5 px-2 font-semibold">DROP (PKTS)</th>
                      <th class="text-right py-1.5 px-2 font-semibold">AVG ({unitSuffix})</th>
                      <th class="text-right py-1.5 px-2 font-semibold">PASS / DROP</th>
                      <th class="text-right py-1.5 px-2 font-semibold">DROP %</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rollingWindows.map(row => {
                      const dropWidth = Math.max(0, Math.min(100, row.dropRatio));
                      const passWidth = Math.max(0, 100 - dropWidth);
                      return (
                        <tr key={row.windowLabel} class="border-b border-[var(--border-default)]">
                          <td class="mono py-1.5 px-2 whitespace-nowrap text-[var(--text-secondary)]">
                            {row.windowLabel}
                          </td>
                          <td class="mono py-1.5 px-2 text-right whitespace-nowrap">
                            {fmtCount(row.rx)}
                          </td>
                          <td class="mono py-1.5 px-2 text-right whitespace-nowrap text-[var(--status-pass)]">
                            {fmtCount(row.pass)}
                          </td>
                          <td
                            class={`mono py-1.5 px-2 text-right whitespace-nowrap ${
                              row.drop > 0 ? "text-[var(--status-drop)] font-semibold" : "text-[var(--text-muted)]"
                            }`}
                          >
                            {fmtCount(row.drop)}
                          </td>
                          <td class="mono py-1.5 px-2 text-right whitespace-nowrap">
                            {fmtRate(row.avgRate, unit)}
                          </td>
                          <td class="py-1.5 px-2 whitespace-nowrap">
                            <div
                              class="ml-auto w-16 h-2 rounded-sm overflow-hidden flex bg-[var(--bg-subtle)] border border-[var(--border-default)]"
                              title={`Pass ${passWidth.toFixed(1)}% · Drop ${dropWidth.toFixed(1)}%`}
                              aria-label={`Pass ${passWidth.toFixed(1)} percent, Drop ${dropWidth.toFixed(1)} percent`}
                            >
                              {passWidth > 0 && (
                                <div
                                  class="h-full bg-[var(--status-pass)]"
                                  style={{ width: `${passWidth}%` }}
                                />
                              )}
                              {dropWidth > 0 && (
                                <div
                                  class="h-full bg-[var(--status-drop)]"
                                  style={{ width: `${dropWidth}%` }}
                                />
                              )}
                            </div>
                          </td>
                          <td
                            class={`mono py-1.5 px-2 text-right whitespace-nowrap ${
                              row.dropRatio >= 1
                                ? "font-semibold text-[var(--status-drop)]"
                                : row.dropRatio > 0
                                  ? "text-[var(--status-drop)]"
                                  : "text-[var(--text-muted)]"
                            }`}
                          >
                            {row.dropRatio.toFixed(2)}%
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
