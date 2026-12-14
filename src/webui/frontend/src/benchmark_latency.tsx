import { useState } from "preact/hooks";
import { format, useQuery } from "./api";
import { TrafficChart } from "./traffic_chart";
import { Panel } from "./ui";

type Sample = {
  attempted: number;
  completed: number;
  samples: number;
  timeouts?: number;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
};
type Interval = {
  time_ms: number;
  phase?: "wave_overlap" | "between_waves" | "before_first_wave" | null;
  services: Record<string, Sample>;
  oob_time_ms?: number;
  oob?: Sample;
};
type Run = { key: string; run_id: string; engine: string; start_ms: number; end_ms: number };
type Replay = {
  intervals: Interval[];
  oob_summary?: { p95_ms: number | null; p99_ms: number | null; timeout_pct: number | null };
};

const phases = {
  wave_overlap: "Wave overlap",
  between_waves: "Between waves",
  before_first_wave: "Before first wave",
} as const;

const percentiles = [
  { key: "rx", label: "p50 (ms)", fill: false },
  { key: "pass", label: "p95 (ms)", fill: false },
  { key: "drop", label: "p99 (ms)", fill: false },
] as const;

export function BenchmarkLatency({ theme, revision }: { theme: string; revision: number }) {
  const entry = useQuery<{ runs: Run[] }>("history/benchmark-latency", { revision, interval: 15000 });
  const [selected, selectRun] = useState("");
  const runs = entry.data?.runs ?? [];
  const active = runs.find(run => run.key === selected) ?? runs[0];
  if (!active && !entry.error) return null;

  return (
    <Panel title="Benchmark latency">
      {entry.error && <p class="notice" role="alert">{entry.error}</p>}
      {active && (
        <div class="panel-form">
          <label>
            Run{" "}
            <select value={active.key} onChange={event => selectRun(event.currentTarget.value)}>
              {runs.map(run => (
                <option key={run.key} value={run.key}>
                  {run.engine} · {new Date(run.start_ms).toLocaleString()} · {run.run_id}
                </option>
              ))}
            </select>
          </label>
          <RunLatency key={active.key} run={active} theme={theme} revision={revision} />
        </div>
      )}
    </Panel>
  );
}

function RunLatency({ run, theme, revision }: { run: Run; theme: string; revision: number }) {
  const entry = useQuery<{ replay: Replay }>(`history/benchmark-latency?run=${encodeURIComponent(run.key)}`,
    { revision, interval: 15000 });
  const [selected, selectService] = useState("");
  const replay = entry.data?.replay;
  if (entry.error) return <p class="notice" role="alert">{entry.error}</p>;
  if (!replay) return <p class="muted">Loading recorded probes…</p>;

  const intervals = replay.intervals;
  const services = [...new Set(intervals.flatMap(interval => Object.keys(interval.services)))].sort();
  if (intervals.some(interval => interval.oob)) services.push("oob");
  const service = services.includes(selected) ? selected : services.includes("https") ? "https" : services[0];
  const points = intervals.flatMap(interval => {
    const sample = service === "oob" ? interval.oob : interval.services[service];
    return sample ? [{ time: service === "oob" ? interval.oob_time_ms ?? interval.time_ms : interval.time_ms,
      phase: interval.phase, sample }] : [];
  }).sort((a, b) => a.time - b.time);
  const attempted = points.reduce((sum, point) => sum + point.sample.attempted, 0);
  const timeouts = points.every(point => point.sample.timeouts != null)
    ? points.reduce((sum, point) => sum + (point.sample.timeouts ?? 0), 0) : null;
  const completed = points.reduce((sum, point) => sum + point.sample.completed, 0);
  const chartPoints = points.map(({ time, sample }) => ({ t: time, rx: sample.p50_ms,
    pass: sample.p95_ms, drop: sample.p99_ms }));
  const start = chartPoints[0]?.t ?? run.start_ms;
  const end = Math.max(start + 1000, chartPoints.at(-1)?.t ?? run.end_ms);
  const oob = replay.oob_summary;

  return (
    <>
      <label>
        Probe{" "}
        <select value={service} onChange={event => selectService(event.currentTarget.value)}>
          {services.map(item => <option key={item} value={item}>{item === "oob" ? "Management OOB" : item.replace("_ttfb", " TTFB").replace("_transfer", " transfer time")}</option>)}
        </select>
      </label>
      <p class="muted">{format(completed)} / {format(attempted)} completed · {format(attempted - completed)} unsuccessful{timeouts == null ? "" : ` · ${format(timeouts)} detected timeouts`}</p>
      <TrafficChart points={chartPoints} start={start} end={end} theme={theme} height={240}
        series={percentiles} empty="No successful latency samples" />
      <details>
        <summary>Probe intervals and outcomes</summary>
        <div style={{ overflowX: "auto" }}>
          <table>
            <thead><tr><th>Recorded time</th><th>Phase</th><th>Completed</th><th>Attempted</th><th>Samples</th><th>p95 (ms)</th></tr></thead>
            <tbody>{points.map(({ time, phase, sample }, index) => (
              <tr key={`${time}-${index}`}><td>{new Date(time).toLocaleTimeString()}</td>
                <td>{phase ? phases[phase] : "—"}</td>
                <td>{sample.completed}</td><td>{sample.attempted}</td><td>{sample.samples}</td>
                <td>{sample.p95_ms == null ? "—" : format(sample.p95_ms)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </details>
      {oob && <p class="muted">Management OOB over this run · p95 {format(oob.p95_ms)} ms · p99 {format(oob.p99_ms)} ms · timeout {format(oob.timeout_pct)}%</p>}
    </>
  );
}
