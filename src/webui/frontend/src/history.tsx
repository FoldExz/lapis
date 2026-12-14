import { ChartNoAxesCombined, Clock3, Download, ExternalLink, FileClock, ShieldAlert } from "lucide-preact";
import { useMemo } from "preact/hooks";
import { currentSearch, format, useQuery, vectors } from "./api";
import type { Point } from "./dashboard";
import { BenchmarkLatency } from "./benchmark_latency";
import { ArchivedLatency } from "./archived_latency";
import { DataTable, type DataTableColumn } from "./data_table";
import { ErrorBoundary } from "./error_boundary";
import { tr } from "./language";
import { TrafficChart, relativeTime } from "./traffic_chart";
import { Badge, EmptyState, PageHeader, Panel, Tabs } from "./ui";

const ranges = ["15m", "1h", "6h", "24h", "7d"] as const;
const series = [
  { key: "pass", label: "Passed" },
  { key: "drop", label: "Dropped" },
  { key: "tx", label: "XDP TX" },
  { key: "redirect", label: "Redirected" },
  { key: "aborted", label: "Aborted" },
] as const;
const kinds = ["window", "mode", "block", "v5_src", "operation", "start"] as const;
const filterLabels: Record<typeof kinds[number], string> = {
  window: "Detection window",
  mode: "State change",
  block: "Block",
  v5_src: "Source decision",
  operation: "Operation",
  start: "Daemon start",
};
const stateLabels = ["Normal", "Suspect", "Attack"] as const;

type ReplayPoint = Omit<Point, "t" | "rx"> & { time_ms: number };
type Evidence = {
  id: string;
  kind: typeof kinds[number];
  time_ms: number;
  vector: string | null;
  source?: string;
  action?: string;
  result?: string;
  operation_id?: string;
  operation_in_journal?: boolean;
  mode?: number;
  enforce?: number;
  off_pkts?: number | string;
  would_drop?: number | string;
  decision?: string;
  out?: string;
  in?: string;
};
type Replay = {
  available: boolean;
  indexing: boolean;
  source_errors: number;
  skipped_records?: number;
  limited: boolean;
  relative: boolean;
  active_session?: string;
  utc_available?: boolean;
  legacy_sessions?: { session: string; start_ms: number; end_ms: number }[];
  legacy_sessions_limited?: boolean;
  start_ms: number;
  end_ms: number;
  coverage_start_ms: number;
  coverage_end_ms: number;
  series: ReplayPoint[];
  events: Evidence[];
  event_count: number;
};

function toNum(value?: number | string | null): number | null {
  if (value == null || value === "") return null;
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

function formatNocTimestamp(value: number): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  const yyyy = date.getFullYear();
  const mm = pad2(date.getMonth() + 1);
  const dd = pad2(date.getDate());
  const hh = pad2(date.getHours());
  const min = pad2(date.getMinutes());
  const ss = pad2(date.getSeconds());
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${ss}`;
}

function eventSeverity(event: Evidence): number {
  if (event.mode === 2) return 4;
  if (event.mode === 1) return 3;
  if (event.kind === "block" || event.kind === "v5_src" || event.kind === "window") return 2;
  if (event.kind === "operation") return 1;
  return 0;
}

function pickDefaultEvent(events: Evidence[]): Evidence | undefined {
  if (events.length === 0) return undefined;
  let best = events[0];
  let bestSeverity = eventSeverity(best);
  for (let i = 1; i < events.length; i++) {
    const candidate = events[i];
    const severity = eventSeverity(candidate);
    if (severity > bestSeverity || (severity === bestSeverity && candidate.time_ms > best.time_ms)) {
      best = candidate;
      bestSeverity = severity;
    }
  }
  return best;
}

function setFilters(patch: Record<string, string>) {
  const search = currentSearch();
  for (const [key, value] of Object.entries(patch)) {
    if (value) search.set(key, value);
    else search.delete(key);
  }
  const qs = search.toString();
  location.hash = qs ? `history?${qs}` : "history";
}

export function HistoryPage({ theme, revision }: { theme: string; revision: number }) {
  const search = currentSearch();
  const range = ranges.find(item => item === search.get("range")) ?? "15m";
  const filter = search.get("vector") ?? "";
  const kind = search.get("kind") ?? "";
  const side = search.get("side") ?? "";
  const selectedId = search.get("event") ?? "";
  const session = search.get("session") ?? "";
  const query = new URLSearchParams({
    range,
    vector: filter,
    event: selectedId,
    kind,
    side,
    session,
    end: search.get("end") ?? "",
  });
  const entry = useQuery<Replay>(`history?${query}`, { revision });
  const data = entry.data;
  const visible = data?.events ?? [];
  const explicitSelected = selectedId ? visible.find(item => item.id === selectedId) : undefined;
  const effectiveSelected = useMemo(
    () => explicitSelected ?? pickDefaultEvent(visible),
    [explicitSelected, visible],
  );
  const activeSelectedId = effectiveSelected?.id ?? "";
  const end = data?.end_ms ?? 0;
  const offset = data?.relative ? data.coverage_end_ms : 0;
  const activeSession = data?.active_session ?? session;
  const legacySessions = data?.legacy_sessions ?? [];
  const navigation = (patch: Record<string, string>) => setFilters({ session: activeSession, ...patch });

  const points = useMemo(
    () => (data?.series ?? []).map(({ time_ms, ...rates }) => ({
      t: time_ms - offset,
      rx: null,
      ...rates,
    })),
    [data, offset],
  );

  const annotations = useMemo(
    () => (data?.events ?? [])
      .filter(event => event.kind === "operation" || event.mode === 2 || event.id === activeSelectedId)
      .map(event => ({
        t: event.time_ms - offset,
        tone: event.mode === 2 ? "red" as const : event.kind === "block" || event.kind === "v5_src" ? "amber" as const : "blue" as const,
        selected: event.id === activeSelectedId,
      })),
    [data, activeSelectedId, offset],
  );

  const summary = useMemo(() => {
    const samples = data?.series ?? [];
    const events = data?.events ?? [];
    let peakRx: number | null = null;
    let peakDrop: number | null = null;
    let mitigatedFromSeries = 0;

    for (let i = 0; i < samples.length; i++) {
      const sample = samples[i];
      const hasRate = sample.pass != null || sample.drop != null || sample.tx != null
        || sample.redirect != null || sample.aborted != null;
      if (hasRate) {
        const total = (sample.pass ?? 0) + (sample.drop ?? 0) + (sample.tx ?? 0)
          + (sample.redirect ?? 0) + (sample.aborted ?? 0);
        if (peakRx === null || total > peakRx) peakRx = total;
      }
      if (sample.drop != null) {
        if (peakDrop === null || sample.drop > peakDrop) peakDrop = sample.drop;
        if (i > 0) {
          const dt = (sample.time_ms - samples[i - 1].time_ms) / 1000;
          if (dt > 0 && dt <= 120) {
            mitigatedFromSeries += sample.drop * dt;
          }
        }
      }
    }

    let attackWindows = 0;
    let wouldDropTotal = 0;
    const vectorCounts = new Map<string, number>();

    for (const event of events) {
      if (event.kind === "window" || event.mode === 2) attackWindows += 1;
      const wouldDrop = toNum(event.would_drop);
      if (wouldDrop != null && wouldDrop > 0) wouldDropTotal += wouldDrop;
      if (event.vector) {
        vectorCounts.set(event.vector, (vectorCounts.get(event.vector) ?? 0) + 1);
      }
    }

    let dominantVector: string | null = null;
    let dominantCount = 0;
    for (const [vec, count] of vectorCounts.entries()) {
      if (count > dominantCount) {
        dominantVector = vec;
        dominantCount = count;
      }
    }

    const totalMitigated = mitigatedFromSeries > 0
      ? Math.round(mitigatedFromSeries)
      : wouldDropTotal > 0
        ? Math.round(wouldDropTotal)
        : samples.length > 0 ? 0 : null;

    return {
      peakRx,
      peakDrop,
      totalMitigated,
      mitigatedIsObserve: mitigatedFromSeries === 0 && wouldDropTotal > 0,
      attackWindows,
      dominantVector,
      dominantCount,
    };
  }, [data]);

  const rawGrafana = document.body.dataset.grafanaUrl?.trim();
  const grafana = (() => {
    if (!rawGrafana) return undefined;
    try {
      const parsed = new URL(rawGrafana, window.location.origin);
      return (parsed.protocol === "http:" || parsed.protocol === "https:") ? parsed.href : undefined;
    } catch {
      return undefined;
    }
  })();
  const viewStart = data?.available && !search.has("end") && data.coverage_start_ms < end
    ? Math.max(data.start_ms, data.coverage_start_ms)
    : data?.start_ms ?? 0;

  const stamp = (value: number) => data?.relative
    ? relativeTime((value - offset) / 1000)
    : formatNocTimestamp(value);

  function exportJson() {
    if (!data) return;
    const payload = {
      exported_at: new Date().toISOString(),
      filters: { range, vector: filter || null, kind: kind || null, side: side || null, session: activeSession || null },
      replay: data,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `lapis-history-${range}-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportCsv() {
    if (!data) return;
    const esc = (v: unknown) => {
      const raw = String(v ?? "");
      const s = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
    };
    const header = ["time", "kind", "vector", "source", "mode", "enforce", "would_drop", "decision", "operation_id"];
    const lines = [header.join(","), ...visible.map(ev => [
      stamp(ev.time_ms), ev.kind, ev.vector ?? "", ev.source ?? "", ev.mode ?? "",
      ev.enforce == null ? "" : (ev.enforce ? "enforce" : "observe"),
      ev.would_drop ?? "", ev.decision ?? "", ev.operation_id ?? "",
    ].map(esc).join(","))];
    const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `lapis-history-${range}-${Date.now()}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const eventColumns = useMemo<DataTableColumn<Evidence>[]>(() => [
    {
      key: "time_ms",
      label: "Time",
      align: "left",
      headerClassName: "text-left!",
      className: "mono tabular-nums text-left whitespace-nowrap",
      sortValue: event => event.time_ms,
      render: event => <span class="mono tabular-nums whitespace-nowrap">{stamp(event.time_ms)}</span>,
    },
    {
      key: "kind",
      label: "Event",
      align: "left",
      headerClassName: "text-left!",
      className: "text-left whitespace-nowrap",
      sortValue: event => tr(filterLabels[event.kind]),
      render: event => (
        <button
          type="button"
          class="header-link"
          title={tr("Filter by event type")}
          onClick={e => {
            e.stopPropagation();
            navigation({ kind: kind === event.kind ? "" : event.kind, event: "" });
          }}
        >
          {tr(filterLabels[event.kind])}
        </button>
      ),
    },
    {
      key: "source",
      label: "Vector / source",
      align: "left",
      headerClassName: "text-left!",
      className: "mono text-left",
      sortValue: event => event.source || event.vector?.toUpperCase() || "",
      copyValue: event => event.source || null,
      render: event => (
        event.vector ? (
          <span class="inline-actions">
            <button
              type="button"
              class="header-link mono"
              title={tr("Filter by vector")}
              onClick={e => {
                e.stopPropagation();
                navigation({ vector: filter === event.vector ? "" : event.vector!, event: "" });
              }}
            >
              {event.vector.toUpperCase()}
            </button>
            {event.source && <span class="mono muted">{event.source}</span>}
          </span>
        ) : (
          <span class={event.source ? "mono" : "mono muted"}>{event.source || "—"}</span>
        )
      ),
    },
    {
      key: "result",
      label: "State / result",
      align: "left",
      headerClassName: "text-left!",
      className: "text-left whitespace-nowrap",
      sortValue: event => event.result || event.decision || (event.mode != null ? stateLabels[event.mode] : ""),
      render: event => {
        if (event.mode != null) {
          const tone = event.mode === 2 ? "red" : event.mode === 1 ? "amber" : "green";
          return <Badge tone={tone}>{tr(stateLabels[event.mode] ?? "Normal")}</Badge>;
        }
        const summaryText = event.result || event.decision;
        return summaryText ? <span>{summaryText}</span> : <span class="muted">—</span>;
      },
    },
  ], [activeSelectedId, end, data?.relative, offset, filter, kind]);

  const selectedOffered = effectiveSelected ? toNum(effectiveSelected.off_pkts) : null;
  const selectedRejects = effectiveSelected ? toNum(effectiveSelected.would_drop) : null;
  const selectedRejectPct = selectedOffered != null && selectedOffered > 0 && selectedRejects != null
    ? Math.min(100, (selectedRejects / selectedOffered) * 100)
    : null;

  return (
    <div class="operational-page replay-page">
      <PageHeader
        title="History"
        subtitle="Forensic traffic replay, recorded events, and verdict evidence."
        badge={
          <Badge tone={data?.available ? "blue" : "gray"} dot>
            {data?.indexing ? tr("Indexing history") : data?.available ? tr("Local history") : tr("No indexed data")}
          </Badge>
        }
        actions={
          <>
            <a class="button sm" href="#latency">
              {tr("Open live Latency")}
            </a>
            <button type="button" class="button sm" disabled={!data?.available} onClick={exportJson}>
              <Download size={13} aria-hidden="true" />
              <span>{tr("Export JSON")}</span>
            </button>
            <button type="button" class="button sm" disabled={!data?.available || visible.length === 0} onClick={exportCsv}>
              <Download size={13} aria-hidden="true" />
              <span>{tr("Export CSV")}</span>
            </button>
          </>
        }
      />
          {/* Top Control Bar — 1 dense operational row */}
          <div class="replay-filters">
            <Tabs
              options={ranges}
              active={range}
              onChange={next => navigation({ range: next, event: "" })}
              label={tr("History range")}
            />
            <div class="inline-actions">
              <label>
                {tr("Vector")}{" "}
                <select
                  aria-label={tr("Vector")}
                  value={filter}
                  onChange={event => navigation({ vector: event.currentTarget.value, event: "" })}
                >
                  <option value="">{tr("All vectors")}</option>
                  {vectors.map(name => <option key={name} value={name}>{name.toUpperCase()}</option>)}
                </select>
              </label>
              <label>
                {tr("Event kind")}{" "}
                <select
                  aria-label={tr("Event kind")}
                  value={kind}
                  onChange={event => navigation({ kind: event.currentTarget.value, event: "" })}
                >
                  <option value="">{tr("All kinds")}</option>
                  {kinds.map(name => <option key={name} value={name}>{tr(filterLabels[name])}</option>)}
                </select>
              </label>
              <label>
                {tr("Side")}{" "}
                <select
                  aria-label={tr("Side")}
                  value={side}
                  onChange={event => navigation({ side: event.currentTarget.value })}
                >
                  <option value="">{tr("All XDP hooks")}</option>
                  <option value="outside">{tr("Outside")}</option>
                  <option value="inside">{tr("Inside")}</option>
                </select>
              </label>
              {legacySessions.length > 0 && (
                <label>
                  {tr("Timeline")}{" "}
                  <select
                    aria-label={tr("Timeline")}
                    value={activeSession}
                    onChange={event => navigation({ session: event.currentTarget.value, end: "", event: "" })}
                  >
                    {data?.utc_available && <option value="utc">{tr("Recorded time")}</option>}
                    {legacySessions.map((item, index) => (
                      <option key={item.session} value={item.session}>
                        {tr("Relative session")} {index + 1} · {item.session.slice(0, 8)}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <button
                type="button"
                class="button sm"
                disabled={!data?.available || data.start_ms <= data.coverage_start_ms}
                onClick={() => navigation({ end: String(data!.start_ms), event: "" })}
              >
                {tr("Earlier")}
              </button>
              <button
                type="button"
                class="button sm"
                disabled={!search.has("end") && !selectedId}
                onClick={() => navigation({ end: "", event: "" })}
              >
                {tr("Latest")}
              </button>
              {grafana && (
                <a class="button sm" href={grafana} target="_blank" rel="noopener noreferrer">
                  <ExternalLink size={13} aria-hidden="true" />
                  <span>{tr("Open Grafana")}</span>
                </a>
              )}
            </div>
          </div>

          {entry.error && <p class="notice" data-tone="red" role="alert">{entry.error}</p>}
          {!!(data?.source_errors || data?.skipped_records) && (
            <p class="notice" data-tone="amber" role="status">
              {tr("Some history records could not be indexed.")}
            </p>
          )}
          {data?.legacy_sessions_limited && <p class="muted">{tr("Only recent relative sessions are listed.")}</p>}

          {/* Summary Strip — 5 compact KPI columns */}
          <section class="kpi-strip" aria-label={tr("History summary")}>
            <div class="kpi-cell">
              <span class="kpi-label">{tr("Peak RX")}</span>
              <strong class="kpi-value tabular-nums">{format(summary.peakRx)}</strong>
              <span class="kpi-sub">{summary.peakRx != null ? "pps" : tr("No samples")}</span>
            </div>
            <div class="kpi-cell" data-tone={summary.peakDrop && summary.peakDrop > 0 ? "red" : undefined}>
              <span class="kpi-label">{tr("Peak Drop")}</span>
              <strong class="kpi-value tabular-nums">{format(summary.peakDrop)}</strong>
              <span class="kpi-sub">{summary.peakDrop != null ? "pps" : tr("No samples")}</span>
            </div>
            <div class="kpi-cell" data-tone={summary.totalMitigated && summary.totalMitigated > 0 ? (summary.mitigatedIsObserve ? "amber" : "red") : undefined}>
              <span class="kpi-label">{tr("Total Mitigated Packets")}</span>
              <strong class="kpi-value tabular-nums">{format(summary.totalMitigated)}</strong>
              <span class="kpi-sub">
                {summary.mitigatedIsObserve ? tr("Observe would-drop") : tr("Estimated pkts")}
              </span>
            </div>
            <div class="kpi-cell" data-tone={summary.attackWindows > 0 ? "amber" : undefined}>
              <span class="kpi-label">{tr("Attack Windows")}</span>
              <strong class="kpi-value tabular-nums">{data?.available ? format(summary.attackWindows) : "—"}</strong>
              <span class="kpi-sub tabular-nums">
                {data?.available ? `${format(data.event_count)} ${tr("events")}` : tr("No events")}
              </span>
            </div>
            <div class="kpi-cell">
              <span class="kpi-label">{tr("Dominant Vector")}</span>
              <strong class="kpi-value">{summary.dominantVector ? summary.dominantVector.toUpperCase() : "—"}</strong>
              <span class="kpi-sub tabular-nums">
                {summary.dominantVector ? `${format(summary.dominantCount)} ${tr("events")}` : tr("None recorded")}
              </span>
            </div>
          </section>

          <BenchmarkLatency theme={theme} revision={revision} />
          {!data?.relative && <ArchivedLatency theme={theme} range={range} end={search.get("end") ?? ""} revision={revision} />}

          {/* Main Panel — Full-width historical TrafficChart with drag-zoom & event cursor */}
          <Panel
            title={tr("Packet verdicts over time")}
            subtitle={data?.relative ? tr("Packets per second · relative to latest") : tr("Packets per second · drag to zoom")}
            icon={<ChartNoAxesCombined size={16} aria-hidden="true" />}
          >
            <div class="panel-form history-chart">
              {data?.available ? (
                <ErrorBoundary label="Packet verdicts over time">
                  <TrafficChart
                    points={points}
                    start={viewStart - offset}
                    end={end - offset}
                    height={300}
                    theme={theme}
                    relative={data.relative}
                    series={series}
                    annotations={annotations}
                    dragZoom
                    empty={side ? tr("No recorded verdicts for this direction") : tr("No recorded verdict samples")}
                  />
                </ErrorBoundary>
              ) : (
                <EmptyState
                  variant={entry.loading ? "neutral" : "unavailable"}
                  icon={<ChartNoAxesCombined size={18} />}
                  title={entry.loading ? "Reading history…" : "No recorded verdict samples"}
                  description={
                    entry.loading
                      ? "Loading indexed traffic replay from local storage."
                      : "Traffic samples will appear here once XDP verdicts are recorded."
                  }
                />
              )}
            </div>
            {data?.available && (
              <div class="replay-coverage">
                <FileClock size={14} aria-hidden="true" />
                <span>{tr("Available coverage")}</span>
                <span class="mono tabular-nums">{stamp(data.coverage_start_ms)} · {stamp(data.coverage_end_ms)}</span>
                {data.limited && <Badge tone="amber">{tr("Recent samples only")}</Badge>}
              </div>
            )}
          </Panel>

          {/* Bottom Split (60% / 40%) — Left: Recorded Events, Right: Selected Evidence Inspector */}
          <div class="replay-workspace">
            <Panel
              title={tr("Recorded events")}
              icon={<ShieldAlert size={16} aria-hidden="true" />}
              action={<span class="panel-count mono tabular-nums">{format(visible.length)} / {format(data?.event_count)}</span>}
            >
              <DataTable
                rows={visible}
                columns={eventColumns}
                rowKey={event => event.id}
                rowClassName={event => event.id === activeSelectedId ? "data-table-row-selected" : ""}
                searchable
                compact
                searchPlaceholder="Search source, vector, or event..."
                searchKeys={[
                  event => tr(filterLabels[event.kind]),
                  event => event.source ?? "",
                  event => event.vector ?? "",
                  event => event.action ?? "",
                  event => event.result ?? "",
                  event => event.decision ?? "",
                ]}
                defaultSortKey="time_ms"
                defaultSortDir="desc"
                pageSizeOptions={[25, 50, 100]}
                defaultPageSize={25}
                toolbar={(filter || kind) ? (
                  <div class="inline-actions">
                    {filter && (
                      <button
                        type="button"
                        class="button sm"
                        onClick={() => navigation({ vector: "", event: "" })}
                      >
                        {tr("Vector")}: {filter.toUpperCase()} ×
                      </button>
                    )}
                    {kind && (
                      <button
                        type="button"
                        class="button sm"
                        onClick={() => navigation({ kind: "", event: "" })}
                      >
                        {tr(filterLabels[kind as typeof kinds[number]] ?? kind)} ×
                      </button>
                    )}
                  </div>
                ) : undefined}
                onRowClick={event => navigation({ event: event.id, end: String(end) })}
                empty={
                  <EmptyState
                    compact
                    variant={filter || kind || side ? "filtered-empty" : "neutral"}
                    icon={<ShieldAlert size={16} />}
                    illustration="shield-rules"
            title="No events in the selected view"
                    description={
                      filter || kind || side
                        ? "Try widening the time range or clearing active vector or kind filters."
                        : "No mitigation or state-change events were recorded in this window."
                    }
                    primaryAction={
                      filter || kind || side
                        ? {
                            label: "Clear filters",
                            onClick: () => navigation({ vector: "", kind: "", side: "", event: "" }),
                          }
                        : undefined
                    }
                  />
                }
              />
            </Panel>

            <Panel
              title={tr("Selected evidence")}
              icon={<Clock3 size={16} aria-hidden="true" />}
              action={explicitSelected ? (
                <button
                  type="button"
                  class="button sm"
                  onClick={() => navigation({ event: "", end: String(end) })}
                >
                  {tr("Clear marker")}
                </button>
              ) : effectiveSelected ? (
                <span class="panel-count">{tr("Auto-selected")}</span>
              ) : undefined}
            >
              {effectiveSelected ? (
                <div class="form-stack panel-form">
                  <div class="inline-actions">
                    <Badge
                      tone={
                        effectiveSelected.mode === 2 || effectiveSelected.kind === "block"
                          ? "red"
                          : effectiveSelected.mode === 1 || effectiveSelected.kind === "v5_src" || effectiveSelected.kind === "window"
                            ? "amber"
                            : "blue"
                      }
                    >
                      {tr(filterLabels[effectiveSelected.kind])}
                    </Badge>
                    {effectiveSelected.vector && <Badge tone="gray">{effectiveSelected.vector.toUpperCase()}</Badge>}
                    {effectiveSelected.mode != null && (
                      <Badge tone={effectiveSelected.mode === 2 ? "red" : effectiveSelected.mode === 1 ? "amber" : "green"}>
                        {tr(stateLabels[effectiveSelected.mode] ?? "Normal")}
                      </Badge>
                    )}
                    {effectiveSelected.enforce != null && (
                      <Badge tone={effectiveSelected.enforce ? "green" : "amber"}>
                        {effectiveSelected.enforce ? tr("Enforce") : tr("Observe")}
                      </Badge>
                    )}
                  </div>
                  <dl class="review-facts">
                    <div>
                      <dt>{tr("Timestamp")}</dt>
                      <dd class="mono tabular-nums">{stamp(effectiveSelected.time_ms)}</dd>
                    </div>
                    {effectiveSelected.id && (
                      <div class="review-facts-stack">
                        <dt>{tr("Event ID")}</dt>
                        <dd class="mono" style={{ wordBreak: "break-all" }}>{effectiveSelected.id}</dd>
                      </div>
                    )}
                    {effectiveSelected.source && (
                      <div>
                        <dt>{tr("Source IP")}</dt>
                        <dd class="mono">
                          <a
                            class="header-link mono"
                            href={`#threats?q=${encodeURIComponent(effectiveSelected.source)}`}
                            title={tr("Open in Threats")}
                          >
                            {effectiveSelected.source}
                          </a>
                        </dd>
                      </div>
                    )}
                    {effectiveSelected.vector && (
                      <div>
                        <dt>{tr("Vector")}</dt>
                        <dd class="mono">{effectiveSelected.vector.toUpperCase()}</dd>
                      </div>
                    )}
                    {effectiveSelected.mode != null && (
                      <div>
                        <dt>{tr("State")}</dt>
                        <dd>{tr(stateLabels[effectiveSelected.mode] ?? "Normal")}</dd>
                      </div>
                    )}
                    {effectiveSelected.enforce != null && (
                      <div>
                        <dt>{tr("Enforcement")}</dt>
                        <dd>{effectiveSelected.enforce ? tr("Enforce (active drop)") : tr("Observe (dry-run)")}</dd>
                      </div>
                    )}
                    {selectedOffered != null && (
                      <div>
                        <dt>{tr("Offered")}</dt>
                        <dd class="mono tabular-nums">{format(selectedOffered)} pkts</dd>
                      </div>
                    )}
                    {selectedRejects != null && (
                      <div>
                        <dt>{tr("Window rejects")}</dt>
                        <dd class="mono tabular-nums">
                          {format(selectedRejects)} pkts
                          {selectedRejectPct != null && (
                            <span class="muted"> ({selectedRejectPct.toFixed(1)}%)</span>
                          )}
                        </dd>
                      </div>
                    )}
                    {(effectiveSelected.out || effectiveSelected.in) && (
                      <div>
                        <dt>{tr("Interfaces")}</dt>
                        <dd class="mono">{[effectiveSelected.out, effectiveSelected.in].filter(Boolean).join(" · ")}</dd>
                      </div>
                    )}
                    {effectiveSelected.action && (
                      <div>
                        <dt>{tr("Action")}</dt>
                        <dd class="mono">{effectiveSelected.action}</dd>
                      </div>
                    )}
                    {effectiveSelected.result && (
                      <div>
                        <dt>{tr("Result")}</dt>
                        <dd>{effectiveSelected.result}</dd>
                      </div>
                    )}
                    {effectiveSelected.decision && (
                      <div>
                        <dt>{tr("Decision")}</dt>
                        <dd class="mono">{effectiveSelected.decision}</dd>
                      </div>
                    )}
                    {effectiveSelected.operation_id && (
                      <div class="review-facts-stack">
                        <dt>{tr("Operation ID")}</dt>
                        <dd class="mono">{effectiveSelected.operation_id}</dd>
                      </div>
                    )}
                  </dl>
                  <div class="inline-actions" style={{ flexWrap: "wrap" }}>
                    {effectiveSelected.source && (
                      <a
                        class="button sm primary"
                        href={`#threats?q=${encodeURIComponent(effectiveSelected.source)}`}
                      >
                        {tr("Threats")}: {effectiveSelected.source}
                      </a>
                    )}
                    {effectiveSelected.vector && (
                      <a
                        class="button sm"
                        href={`#threats?vector=${encodeURIComponent(effectiveSelected.vector)}`}
                      >
                        {tr("Investigate vector")}
                      </a>
                    )}
                    {effectiveSelected.vector && filter !== effectiveSelected.vector && (
                      <button
                        type="button"
                        class="button sm"
                        onClick={() => navigation({ vector: effectiveSelected.vector!, event: effectiveSelected.id, end: String(end) })}
                      >
                        {tr("Filter by vector")}
                      </button>
                    )}
                    {effectiveSelected.operation_id && effectiveSelected.operation_in_journal !== false && (
                      <a
                        class="button sm"
                        href={`#commit/operations?operation=${encodeURIComponent(effectiveSelected.operation_id)}`}
                      >
                        {tr("View operation")}
                      </a>
                    )}
                    {(effectiveSelected.kind === "window" || effectiveSelected.mode === 2) && (
                      <a class="button sm" href="#latency">
                        {tr("Open live Latency")}
                      </a>
                    )}
                  </div>
                </div>
              ) : (
                <EmptyState
                  compact
                  variant={entry.loading ? "neutral" : filter || kind || side ? "filtered-empty" : "neutral"}
                  icon={<Clock3 size={16} />}
                  title={entry.loading ? "Loading events…" : "No evidence selected"}
                  description={
                    entry.loading
                      ? "Fetching recorded forensic events for this window."
                      : "Select a recorded event to inspect its verdict metadata and jump to related views."
                  }
                />
              )}
            </Panel>
          </div>
    </div>
  );
}
