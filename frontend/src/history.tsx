import { tr } from "./language";
import { ChartNoAxesCombined, Clock3, FileClock, ShieldAlert } from "lucide-preact";
import { useMemo } from "preact/hooks";
import { currentSearch, format, useQuery, vectors } from "./api";
import type { Point } from "./dashboard";
import { TrafficChart, relativeTime } from "./traffic-chart";
import { Badge, Empty, Panel, Tabs } from "./ui";

const ranges = ["15m", "1h", "6h", "24h", "7d"] as const;
const series = [
  { key: "pass", label: "Passed" },
  { key: "drop", label: "Dropped" },
  { key: "tx", label: "XDP TX" },
  { key: "redirect", label: "Redirected" },
  { key: "aborted", label: "Aborted" },
] as const;
const kinds = ["window", "mode", "block", "v5_src", "operation", "start"] as const;
const filterLabels = { window: "Detection window", mode: "State change", block: "Block", v5_src: "Source decision",
  operation: "Operation", start: "Daemon start" };

type ReplayPoint = Omit<Point, "t" | "rx"> & { time_ms: number };
type Evidence = {
  id: string; kind: typeof kinds[number]; time_ms: number; vector: string | null;
  source?: string; action?: string; result?: string; operation_id?: string; operation_in_journal?: boolean; mode?: number;
  enforce?: number; off_pkts?: number; would_drop?: number; decision?: string;
  out?: string; in?: string;
};
type Replay = {
  available: boolean; indexing: boolean; source_errors: number; skipped_records?: number; limited: boolean; relative: boolean;
  active_session?: string; utc_available?: boolean; legacy_sessions?: { session: string; start_ms: number; end_ms: number }[];
  legacy_sessions_limited?: boolean;
  start_ms: number; end_ms: number; coverage_start_ms: number; coverage_end_ms: number;
  series: ReplayPoint[]; events: Evidence[]; event_count: number;
};

function setFilters(patch: Record<string, string>) {
  const search = currentSearch();
  for (const [key, value] of Object.entries(patch)) {
    if (value) search.set(key, value);
    else search.delete(key);
  }
  location.hash = "history?" + search.toString();
}

export function HistoryPage({ theme, revision }: { theme: string; revision: number }) {
  const search = currentSearch();
  const range = ranges.find(item => item === search.get("range")) ?? "15m";
  const filter = search.get("vector") ?? "";
  const kind = search.get("kind") ?? "";
  const side = search.get("side") ?? "";
  const selectedId = search.get("event") ?? "";
  const session = search.get("session") ?? "";
  const query = new URLSearchParams({ range, vector: filter, event: selectedId, kind, side, session, end: search.get("end") ?? "" });
  const entry = useQuery<Replay>(`v2/history?${query}`, { revision });
  const data = entry.data;
  const visible = data?.events ?? [];
  const selected = data?.events?.find(item => item.id === selectedId);
  const end = data?.end_ms ?? 0;
  const offset = data?.relative ? data.coverage_end_ms : 0;
  const activeSession = data?.active_session ?? session;
  const legacySessions = data?.legacy_sessions ?? [];
  const navigation = (patch: Record<string, string>) => setFilters({ session: activeSession, ...patch });
  const points = useMemo(() => (data?.series ?? []).map(({ time_ms, ...rates }) => ({
    t: time_ms - offset, rx: null, ...rates,
  })), [data, offset]);
  const annotations = useMemo(() => (data?.events ?? []).filter(event => event.kind === "operation" || event.id === selectedId)
    .map(event => ({ t: event.time_ms - offset, tone: event.mode === 2 ? "red" as const : "blue" as const,
      selected: event.id === selectedId })), [data, selectedId, offset]);
  const grafana = document.body.dataset.grafanaUrl;
  const viewStart = data?.available && !search.has("end") && data.coverage_start_ms < end
    ? Math.max(data.start_ms, data.coverage_start_ms) : data?.start_ms ?? 0;
  const stamp = (value: number) => data?.relative ? relativeTime((value - offset) / 1000)
    : new Date(value).toLocaleString(document.documentElement.lang, { dateStyle: "short", timeStyle: "medium" });

  return <div class="operational-page replay-page">
    <div class="page-summary">
      <div><h2>{tr("Incident replay")}</h2><p>{tr("Inspect recorded verdicts and the events that occurred around them.")}</p></div>
      <div class="inline-actions">
        <Badge tone={data?.available ? "blue" : "gray"} dot>{data?.indexing ? tr("Indexing history") : data?.available ? tr("Local history") : tr("No indexed data")}</Badge>
        {grafana && <a class="button" href={grafana} target="_blank" rel="noopener noreferrer">{tr("Open Grafana")}</a>}
      </div>
    </div>
    <div class="replay-filters">
      <Tabs options={ranges} active={range} onChange={next => navigation({ range: next, event: "" })} label={tr("History range")} />
      <div class="inline-actions">
        {legacySessions.length > 0 && <label>{tr("Timeline")} <select aria-label={tr("Timeline")} value={activeSession}
          onChange={event => navigation({ session: event.currentTarget.value, end: "", event: "" })}>
          {data?.utc_available && <option value="utc">{tr("Recorded time")}</option>}
          {legacySessions.map((item, index) => <option key={item.session} value={item.session}>
            {tr("Relative session")} {index + 1} · {item.session.slice(0, 8)}
          </option>)}
        </select></label>}
        <label>{tr("Verdict scope")} <select aria-label={tr("Verdict scope")} value={side} onChange={event => navigation({ side: event.currentTarget.value })}>
          <option value="">{tr("All XDP hooks")}</option>
          <option value="outside">Outside</option><option value="inside">Inside</option>
        </select></label>
        <button type="button" class="button" disabled={!data?.available || data.start_ms <= data.coverage_start_ms}
          onClick={() => navigation({ end: String(data!.start_ms), event: "" })}>{tr("Earlier")}</button>
        <button type="button" class="button" disabled={!search.has("end") && !selectedId}
          onClick={() => navigation({ end: "", event: "" })}>{tr("Latest")}</button>
      </div>
    </div>
    {entry.error && <p class="notice" data-tone="red" role="alert">{entry.error}</p>}
    {!!(data?.source_errors || data?.skipped_records) && <p class="notice" data-tone="amber" role="status">
      {tr("Some history records could not be indexed.")}
    </p>}
    {data?.legacy_sessions_limited && <p class="muted">{tr("Only recent relative sessions are listed.")}</p>}
    <div class="replay-workspace">
      <Panel title={tr("Packet verdicts over time")} icon={<ChartNoAxesCombined size={17} />}>
        <div class="panel-form history-chart">
          <p class="muted">{data?.relative ? tr("Packets per second · relative to the latest recorded event")
            : tr("Packets per second · recorded time")}</p>
          {data?.available ? <TrafficChart points={points} start={viewStart - offset} end={end - offset}
            height={320} theme={theme} relative={data.relative} series={series} annotations={annotations}
            empty={side ? tr("No recorded verdicts for this direction") : tr("No recorded verdict samples")} />
            : <Empty>{entry.loading ? tr("Reading history…") : tr("No recorded verdict samples")}</Empty>}
        </div>
        {data?.available && <div class="replay-coverage">
          <FileClock size={15} /><span>{tr("Available coverage")}</span>
          <span class="mono">{stamp(data.coverage_start_ms)} · {stamp(data.coverage_end_ms)}</span>
          {data.limited && <Badge tone="amber">{tr("Recent samples only")}</Badge>}
        </div>}
      </Panel>
      <Panel title={tr("Selected evidence")} icon={<Clock3 size={17} />}>
        {selected ? <div class="form-stack panel-form">
          <Badge tone={selected.mode === 2 ? "red" : "blue"}>{tr(filterLabels[selected.kind])}</Badge>
          <dl class="review-facts">
            <div><dt>{tr("Time")}</dt><dd class="mono">{stamp(selected.time_ms)}</dd></div>
            {selected.vector && <div><dt>{tr("Vector")}</dt><dd>{selected.vector.toUpperCase()}</dd></div>}
            {selected.mode != null && <div><dt>{tr("State")}</dt><dd>{["Normal", "Suspect", "Attack"][selected.mode]}</dd></div>}
            {selected.enforce != null && <div><dt>{tr("Mode")}</dt><dd>{selected.enforce ? tr("Enforce") : tr("Observe")}</dd></div>}
            {selected.off_pkts != null && <div><dt>{tr("Offered")}</dt><dd class="mono">{format(selected.off_pkts)}</dd></div>}
            {selected.would_drop != null && <div><dt>{tr("Window rejects")}</dt><dd class="mono">{format(selected.would_drop)}</dd></div>}
            {selected.source && <div><dt>{tr("Source")}</dt><dd class="mono">{selected.source}</dd></div>}
            {(selected.out || selected.in) && <div><dt>{tr("Interfaces")}</dt><dd class="mono">{[selected.out, selected.in].filter(Boolean).join(" · ")}</dd></div>}
            {selected.action && <div><dt>{tr("Action")}</dt><dd>{selected.action}</dd></div>}
            {selected.result && <div><dt>{tr("Result")}</dt><dd>{selected.result}</dd></div>}
          </dl>
          <div class="inline-actions">
            {selected.vector && <a class="button" href={`#threats?vector=${selected.vector}`}>{tr("Investigate vector")}</a>}
            {selected.operation_id && selected.operation_in_journal !== false && <a class="button" href={`#commit/operations?operation=${selected.operation_id}`}>{tr("View operation")}</a>}
            <button class="button" type="button" onClick={() => navigation({ event: "", end: String(end) })}>{tr("Clear marker")}</button>
          </div>
        </div> : <Empty>{tr("Select an event to mark it on the chart and inspect its evidence.")}</Empty>}
      </Panel>
    </div>
    <Panel title={tr("Recorded events")} icon={<ShieldAlert size={17} />}
      action={<span class="panel-count mono">{format(visible.length)} / {format(data?.event_count)}</span>}>
      <div class="table-toolbar">
        <label>{tr("Class") + " "}<select aria-label={tr("Class")} value={filter} onChange={event => navigation({ vector: event.currentTarget.value, event: "" })}>
          <option value="">{tr("All classes")}</option>
          {vectors.map(name => <option key={name} value={name}>{name.toUpperCase()}</option>)}
        </select></label>
        <label>{tr("Event type") + " "}<select aria-label={tr("Event type")} value={kind} onChange={event => navigation({ kind: event.currentTarget.value })}>
          <option value="">{tr("All types")}</option>
          {kinds.map(name => <option key={name} value={name}>{tr(filterLabels[name])}</option>)}
        </select></label>
      </div>
      {visible.length ? <div class="table-scroll"><table>
        <thead><tr><th>{tr("Time")}</th><th>{tr("Event")}</th><th>{tr("Vector / source")}</th><th>{tr("State / result")}</th></tr></thead>
        <tbody>{visible.map(event => <tr key={event.id} data-selected={event.id === selectedId}>
          <td><button type="button" class="button mono" aria-pressed={event.id === selectedId}
            onClick={() => navigation({ event: event.id, end: String(end) })}>{stamp(event.time_ms)}</button></td>
          <th scope="row">{tr(filterLabels[event.kind])}</th>
          <td class="mono">{event.source || event.vector?.toUpperCase() || "—"}</td>
          <td>{event.result || event.decision || (event.mode != null ? ["Normal", "Suspect", "Attack"][event.mode] : "—")}</td>
        </tr>)}</tbody>
      </table></div> : <Empty>{tr("No events in the selected view.")}</Empty>}
    </Panel>
  </div>;
}
