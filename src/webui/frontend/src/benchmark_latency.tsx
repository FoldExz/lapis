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
type TrafficSummary = {
  offered_pps?: number | null;
  rx_pps?: number | null;
  forwarded_pps?: number | null;
  dropped_pps?: number | null;
  bsr_pct?: number | null;
  adr_pct?: number | null;
  cpu_pct?: number | null;
};
type TrafficPoint = {
  time_ms: number;
  pass?: number | null;
  drop?: number | null;
  tx?: number | null;
  redirect?: number | null;
  aborted?: number | null;
};
type Run = {
  key: string;
  run_id: string;
  engine: string;
  scenario?: string | null;
  variant?: string | null;
  status?: string | null;
  start_ms: number;
  end_ms: number;
  traffic_summary?: TrafficSummary | null;
};
type Replay = {
  run_id: string;
  engine: string;
  scenario?: string | null;
  variant?: string | null;
  status?: string | null;
  traffic_summary?: TrafficSummary | null;
  intervals: Interval[];
  oob_summary?: { p95_ms: number | null; p99_ms: number | null; timeout_pct: number | null };
};
type DetailResponse = {
  replay: Replay;
  traffic_series?: TrafficPoint[];
  scenario_runs?: Run[];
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

const verdictSeries = [
  { key: "pass", label: "Passed" },
  { key: "drop", label: "Dropped" },
  { key: "tx", label: "XDP TX" },
  { key: "redirect", label: "Redirected" },
  { key: "aborted", label: "Aborted" },
] as const;

function formatRunLabel(run: Run): string {
  const scen = run.scenario || run.run_id.split("-")[0] || "Run";
  const variant = run.variant && run.variant !== "default" ? ` (${run.variant})` : "";
  const ts = new Date(run.start_ms).toLocaleString([], {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
  return `${scen}${variant} · ${run.engine} · ${ts}`;
}

function fmtNum(value?: number | null, suffix = ""): string {
  if (value == null || !Number.isFinite(value)) return "—";
  return `${format(Math.round(value * 10) / 10)}${suffix}`;
}

export function BenchmarkLatency({ theme, revision }: { theme: string; revision: number }) {
  const entry = useQuery<{ runs: Run[] }>("history/benchmark-latency", { revision, interval: 15000 });
  const [scenarioFilter, setScenarioFilter] = useState("ALL");
  const [selected, selectRun] = useState("");
  const allRuns = entry.data?.runs ?? [];
  const scenarios = [...new Set(allRuns.map(r => r.scenario || r.run_id.split("-")[0]).filter(Boolean))].sort();
  const runs = scenarioFilter === "ALL"
    ? allRuns
    : allRuns.filter(r => (r.scenario || r.run_id.split("-")[0]) === scenarioFilter);
  const active = runs.find(run => run.key === selected) ?? runs[0];
  if (!allRuns.length && !entry.error) return null;

  return (
    <Panel title="Benchmark runs, traffic & latency">
      {entry.error && <p class="notice" role="alert">{entry.error}</p>}
      {allRuns.length > 0 && (
        <div class="panel-form">
          <div style={{ display: "flex", flexWrap: "wrap", gap: "12px", alignItems: "center" }}>
            <label>
              Scenario{" "}
              <select
                value={scenarioFilter}
                onChange={event => {
                  setScenarioFilter(event.currentTarget.value);
                  selectRun("");
                }}
              >
                <option value="ALL">All scenarios ({allRuns.length})</option>
                {scenarios.map(sc => (
                  <option key={sc} value={sc}>
                    {sc}
                  </option>
                ))}
              </select>
            </label>
            {active && (
              <label>
                Run{" "}
                <select value={active.key} onChange={event => selectRun(event.currentTarget.value)}>
                  {runs.map(run => (
                    <option key={run.key} value={run.key}>
                      {formatRunLabel(run)}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          {active && <RunDetails key={active.key} run={active} theme={theme} revision={revision} />}
        </div>
      )}
    </Panel>
  );
}

function RunDetails({ run, theme, revision }: { run: Run; theme: string; revision: number }) {
  const entry = useQuery<DetailResponse>(`history/benchmark-latency?run=${encodeURIComponent(run.key)}`,
    { revision, interval: 15000 });
  const [selected, selectService] = useState("");
  const replay = entry.data?.replay;
  if (entry.error) return <p class="notice" role="alert">{entry.error}</p>;
  if (!replay) return <p class="muted">Loading recorded probes…</p>;

  const summary = replay.traffic_summary ?? run.traffic_summary;
  const trafficSeries = entry.data?.traffic_series ?? [];
  const trafficPoints = trafficSeries.map(p => ({
    t: p.time_ms,
    rx: null,
    pass: p.pass ?? null,
    drop: p.drop ?? null,
    tx: p.tx ?? null,
    redirect: p.redirect ?? null,
    aborted: p.aborted ?? null,
  }));
  const tStart = trafficPoints[0]?.t ?? run.start_ms;
  const tEnd = Math.max(tStart + 1000, trafficPoints.at(-1)?.t ?? run.end_ms);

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
  const scenarioRuns = entry.data?.scenario_runs ?? [];

  return (
    <>
      {summary && (
        <section class="kpi-strip" aria-label="Benchmark traffic summary">
          <div class="kpi-cell">
            <span class="kpi-label">Offered</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.offered_pps)}</strong>
            <span class="kpi-sub">pps</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">RX (node2)</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.rx_pps)}</strong>
            <span class="kpi-sub">pps</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">Forwarded</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.forwarded_pps)}</strong>
            <span class="kpi-sub">pps</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">Dropped</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.dropped_pps)}</strong>
            <span class="kpi-sub">pps</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">Benign BSR</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.bsr_pct, "%")}</strong>
            <span class="kpi-sub">survival</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">Attack ADR</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.adr_pct, "%")}</strong>
            <span class="kpi-sub">dropped</span>
          </div>
          <div class="kpi-cell">
            <span class="kpi-label">CPU (node2)</span>
            <strong class="kpi-value tabular-nums">{fmtNum(summary.cpu_pct, "%")}</strong>
            <span class="kpi-sub">total</span>
          </div>
        </section>
      )}

      {trafficPoints.length > 0 ? (
        <>
          <p class="muted">Traffic verdicts during this run ({format(trafficPoints.length)} samples · PPS)</p>
          <TrafficChart points={trafficPoints} start={tStart} end={tEnd} theme={theme} height={220}
            series={verdictSeries} empty="No verdict samples recorded for this run" />
        </>
      ) : (
        <p class="muted">Per-second verdict time-series is recorded for LAPIS engines only; aggregate traffic &amp; security metrics for this comparator are shown above and below.</p>
      )}

      <label>
        Probe{" "}
        <select value={service} onChange={event => selectService(event.currentTarget.value)}>
          {services.map(item => <option key={item} value={item}>{item === "oob" ? "Management OOB" : item.replace("_ttfb", " TTFB").replace("_transfer", " transfer time")}</option>)}
        </select>
      </label>
      <p class="muted">{format(completed)} / {format(attempted)} completed · {format(attempted - completed)} unsuccessful{timeouts == null ? "" : ` · ${format(timeouts)} detected timeouts`}</p>
      <TrafficChart points={chartPoints} start={start} end={end} theme={theme} height={220}
        series={percentiles} empty="No successful latency samples" />

      {scenarioRuns.length > 1 && (
        <details open>
          <summary>Scenario comparison ({replay.scenario || run.scenario}{replay.variant && replay.variant !== "default" ? ` · ${replay.variant}` : ""}) — {scenarioRuns.length} engines</summary>
          <div style={{ overflowX: "auto" }}>
            <table>
              <thead>
                <tr>
                  <th>Engine</th><th>Offered (pps)</th><th>RX (pps)</th><th>Forwarded (pps)</th>
                  <th>Dropped (pps)</th><th>BSR</th><th>ADR</th><th>CPU node2</th>
                </tr>
              </thead>
              <tbody>
                {scenarioRuns.map(item => {
                  const s = item.traffic_summary;
                  const isCurrent = item.key === run.key;
                  return (
                    <tr key={item.key} style={isCurrent ? { fontWeight: 600 } : undefined}>
                      <td>{item.engine}{isCurrent ? " (selected)" : ""}</td>
                      <td>{fmtNum(s?.offered_pps)}</td>
                      <td>{fmtNum(s?.rx_pps)}</td>
                      <td>{fmtNum(s?.forwarded_pps)}</td>
                      <td>{fmtNum(s?.dropped_pps)}</td>
                      <td>{fmtNum(s?.bsr_pct, "%")}</td>
                      <td>{fmtNum(s?.adr_pct, "%")}</td>
                      <td>{fmtNum(s?.cpu_pct, "%")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </details>
      )}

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
    </>
  );
}
