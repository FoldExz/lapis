import { tr } from "./language";
import { useEffect, useRef, useState } from "preact/hooks";
import uPlot from "uplot";
import { format, shortTime } from "./api";
import type { Point } from "./dashboard";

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

type Series = { key: keyof Omit<Point, "t">; label: string; fill?: boolean };
type Annotation = { t: number; tone: "blue" | "amber" | "red"; selected: boolean };
const noAnnotations: readonly Annotation[] = [];
type ChartProps = {
  points: Point[]; start: number; end: number; theme: string; height?: number;
  relative?: boolean; series?: readonly Series[]; empty?: string;
  annotations?: readonly Annotation[];
};

function aligned(points: Point[], series: readonly Series[]): uPlot.AlignedData {
  return [points.map(point => point.t / 1000), ...series.map(({ key }) => points.map(point => point[key] ?? null))] as uPlot.AlignedData;
}

function paintAnnotations(plot: uPlot, annotations: readonly Annotation[], colors: Record<Annotation["tone"], string>) {
  const { ctx, bbox } = plot;
  const ratio = uPlot.pxRatio || 1;
  ctx.save();
  for (const { t, tone, selected } of annotations) {
    const position = plot.valToPos(t / 1000, "x", true);
    const right = bbox.left + bbox.width;
    if (!Number.isFinite(position) || position < bbox.left || position > right) continue;
    const x = Math.min(Math.round(position) + .5, right - .5);
    ctx.strokeStyle = colors[tone];
    ctx.fillStyle = colors[tone];
    ctx.globalAlpha = selected ? .9 : .7;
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

export function TrafficChart({ points, start, end, theme, relative = false, height = 300, series = rates,
  empty = "Waiting for traffic samples", annotations = noAnnotations }: ChartProps) {
  const container = useRef<HTMLDivElement>(null);
  const chart = useRef<uPlot | null>(null);
  const [enabled, setEnabled] = useState<Partial<Record<Series["key"], boolean>>>({});
  const visibilityRef = useRef(enabled);
  visibilityRef.current = enabled;
  const annotationsRef = useRef(annotations);
  annotationsRef.current = annotations;
  const [hover, setHover] = useState<{ at: number; right: boolean } | null>(null);

  useEffect(() => {
    const target = container.current;
    if (!target) return;
    const themeStyles = getComputedStyle(target);
    const css = (name: string) => themeStyles.getPropertyValue(name).trim();
    const grid = { stroke: css("--border"), width: 1 };
    const axisColor = css("--muted");
    const colors = { blue: css("--blue-text"), amber: css("--amber"), red: css("--red") };
    const font = "11px ui-monospace, Consolas, monospace";
    const timeLabel = (tick: number) => relative ? relativeTime(tick) : shortTime.format(tick * 1000);
    const options: uPlot.Options = {
      width: Math.max(160, target.clientWidth),
      height,
      legend: { show: false },
      padding: [8, 16, 0, 3],
      cursor: { x: true, y: true, drag: { x: false, y: false } },
      scales: {
        x: { time: !relative },
        y: { range: (_chart, _min, max) => [0, max > 0 ? uPlot.rangeNum(0, max, 0.1, false)[1] : 1] },
      },
      axes: [
        { stroke: axisColor, font, grid, ticks: grid, size: 30, space: 70,
          values: (_chart, ticks) => ticks.map(timeLabel) },
        { stroke: axisColor, font, grid, ticks: grid, size: 48,
          values: (_chart, ticks) => ticks.map(tick => compact.format(tick)) },
      ],
      series: [{}, ...series.map(({ key, fill }) => ({
        stroke: css(`--series-${key}`) || css("--series-drop"),
        fill: key === "shadow" || fill === false ? undefined : css(`--fill-${key}`),
        dash: key === "shadow" ? [4, 3] : undefined, width: 1.6,
        points: { show: (plot: uPlot) => plot.data[0].length === 1 },
        show: visibilityRef.current[key] !== false,
      }))],
      hooks: {
        draw: [plot => { if (annotationsRef.current.length) paintAnnotations(plot, annotationsRef.current, colors); }],
        setCursor: [plot => {
          const { idx, left } = plot.cursor;
          if (idx == null || left == null || left < 0 || plot.data[0][idx] == null) {
            setHover(null);
            return;
          }
          setHover({ at: plot.data[0][idx], right: left < plot.over.clientWidth / 2 });
        }],
      },
    };
    const plot = new uPlot(options, aligned([], series), target);
    chart.current = plot;
    setHover(null);
    const observer = new ResizeObserver(() => {
      const width = Math.max(160, target.clientWidth);
      if (width !== plot.width) plot.setSize({ width, height });
    });
    observer.observe(target);
    return () => { observer.disconnect(); plot.destroy(); chart.current = null; };
  }, [theme, relative, height, series]);

  useEffect(() => {
    const plot = chart.current;
    if (!plot) return;
    plot.batch(() => {
      plot.setData(aligned(points, series), false);
      plot.setScale("x", { min: start / 1000, max: end / 1000 });
    });
  }, [points, start, end, theme, height, relative, series]);

  useEffect(() => { chart.current?.redraw(false, false); }, [annotations]);

  const point = hover && points.find(({ t }) => t / 1000 === hover.at);
  const selected = annotations.find(annotation => annotation.selected);
  const chartLabel = selected ? `Time series of packet verdicts. Event selected at ${relative ? relativeTime(selected.t / 1000) : shortTime.format(selected.t)}.`
    : "Time series of packet verdicts";
  return <>
    <div class="legend" aria-label={tr("Traffic series")}>
      {series.map(({ key, label }, index) => (
        <button key={key} type="button" aria-pressed={enabled[key] !== false} onClick={() => {
          const show = enabled[key] === false;
          chart.current?.setSeries(index + 1, { show });
          setEnabled(previous => ({ ...previous, [key]: show }));
        }}><span class={`series-dot series-${key}`} aria-hidden="true" />{tr(label)}</button>
      ))}
    </div>
    <div class="chart-frame">
      <div class="chart" ref={container} role="img" aria-label={chartLabel} />
      {!points.some(({ pass }) => pass !== null) && <p class="chart-empty">{tr(empty)}</p>}
      {hover && point && point.pass !== null &&
        <div class={`chart-tooltip ${hover.right ? "chart-tooltip-right" : ""}`}>
          <span class="mono">{relative ? relativeTime(hover.at) : shortTime.format(point.t)}</span>
          {series.map(({ key, label }) => <div key={key}>
            <i class={`series-dot series-${key}`} /><span>{tr(label)}</span><strong class="mono">{format(point[key])}</strong>
          </div>)}
        </div>}
    </div>
  </>;
}
