import { useState } from "preact/hooks";
import { useQuery } from "./api";
import { TrafficChart } from "./traffic_chart";
import { Panel } from "./ui";

const series = [
  { key: "rx", label: "p50 (ms)", fill: false },
  { key: "pass", label: "p95 (ms)", fill: false },
  { key: "drop", label: "p99 (ms)", fill: false },
] as const;
type Archive = {
  start_ms: number;
  end_ms: number;
  step_s: number;
  series: { time_ms: number; samples: number; p50_ms: number | null; p95_ms: number | null; p99_ms: number | null }[];
};

export function ArchivedLatency({ theme, range, end, revision }: {
  theme: string; range: string; end: string; revision: number;
}) {
  const [source, select] = useState("passive");
  const query = new URLSearchParams({ source, range, end });
  const entry = useQuery<Archive>(`history/latency?${query}`, { revision, interval: 30000 });
  const data = entry.data;
  const points = data?.series.map(row => ({ t: row.time_ms, rx: row.p50_ms, pass: row.p95_ms, drop: row.p99_ms })) ?? [];
  return (
    <Panel title="Recorded service latency">
      <div class="panel-form">
        <label>
          Source{" "}
          <select value={source} onChange={event => select(event.currentTarget.value)}>
            <option value="passive">Passive TCP observations</option>
            <option value="active">Active daemon probes</option>
          </select>
        </label>
        <p class="muted">{data ? `${data.step_s}s intervals · histogram estimates for observed samples` : "Histogram estimates for observed samples"}</p>
        {entry.error ? <p role="alert" class="notice">{entry.error}</p>
          : data && points.some(point => point.rx != null || point.pass != null || point.drop != null)
            ? <TrafficChart points={points} start={data.start_ms} end={data.end_ms}
                theme={theme} height={215} series={series} />
            : <p class="muted">{data ? "No finite latency percentiles in this time range." : "Loading recorded latency…"}</p>}
      </div>
    </Panel>
  );
}
