import { tr } from "./language";
import {
  Activity, ChartNoAxesCombined, CircleAlert, Cpu, EthernetPort, Gauge, HardDrive, MemoryStick,
  Network, Radar, ScrollText, Server, ShieldAlert, ShieldCheck, ShieldX,
} from "lucide-preact";
import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { format, shortTime, vectors } from "./api";
import { WINDOW_SECONDS, type DashboardView, type Threat } from "./dashboard";
import { TrafficChart } from "./traffic-chart";
import { Badge, Empty, Panel } from "./ui";
import type { ThreatRow } from "./threat-data";

const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const stateNames = ["Normal", "Suspect", "Attack"] as const;
const stateTones = { Normal: "green", Suspect: "amber", Attack: "red" } as const;
const reasonLabels: Record<string, string> = {
  rate_budget: "Rate budget", blocklist: "Blocklist", udp_guard: "UDP guard", strict_invalid: "Strict / invalid",
  v5_block: "Auto v5 block", v5_probation: "v5 probation", syn_challenge: "SYN challenge",
};

export const strictFlags = ["challenge", "udp_default_drop", "unsupported_drop"] as const;
export const isStrict = (mode: string | undefined, flags: Record<string, boolean> | undefined) =>
  mode === "enforce" && strictFlags.every(flag => flags?.[flag]);

const dropLabel = (observe: boolean) => observe ? "Would drop (shadow)" : "Dropped";
const rateNumber = (value?: number | null) => value != null && value > 0 && value < 0.1 ? "<0.1" : format(value);
const packetRate = (value?: number | null) => value == null ? "—" : `${rateNumber(value)} pps`;
const mbps = (bps?: number | null) => bps == null ? "—" : bps > 0 && bps < 1e5 ? "<0.1" : format(bps / 1e6);
const bandwidthLabel = (bps?: number | null) => bps == null ? "—" : `${mbps(bps)} Mbps`;
const verdictSeries = [
  { key: "rx", label: "XDP processed" }, { key: "pass", label: "Passed", fill: false },
  { key: "drop", label: "Dropped", fill: false },
] as const;
const observeSeries = [...verdictSeries, { key: "shadow", label: "Would drop (shadow)" }] as const;

type Tone = "blue" | "green" | "amber" | "red" | "gray";
type MetricSample = { t: number; value: number | null };

function useMetricHistory(scope: string, t: number | null, value: number | null) {
  const [history, setHistory] = useState<{ scope: string; points: MetricSample[] }>({ scope, points: [] });
  useEffect(() => {
    if (t === null) return;
    setHistory(current => {
      const points = current.scope === scope ? current.points : [];
      if (points.at(-1)?.t === t && points.at(-1)?.value === value) return current;
      const recent = points.filter(point => point.t < t && point.t >= t - WINDOW_SECONDS * 1000);
      return { scope, points: [...recent.slice(-47), { t, value }] };
    });
  }, [scope, t, value]);
  return history.scope === scope ? history.points : [];
}

function Sparkline({ points }: { points: MetricSample[] }) {
  const samples = points.slice(-48);
  const values = samples.flatMap(({ value }) => value === null ? [] : [value]);
  if (!values.length) return null;
  const end = samples.at(-1)!.t;
  const span = end - samples[0].t || 1;
  const max = Math.max(...values) || 1;
  const marks = samples.map(({ t, value }) => value === null ? null : {
    x: samples.length === 1 ? 94 : 3 + (t - samples[0].t) / span * 91,
    y: 33 - value / max * 28,
  });
  const line = marks.map((point, i) => point ? `${marks[i - 1] ? "L" : "M"}${point.x} ${point.y}` : "").join(" ");
  return <svg class="cc-sparkline" viewBox="0 0 98 38" aria-hidden="true">
    <path class="cc-sparkline-guide" d="M3 33H94" />
    <path class="cc-sparkline-trace" d={line} />
    {marks.map((point, i) => point && !marks[i - 1] && !marks[i + 1] &&
      <circle key={i} cx={point.x} cy={point.y} r="2.2" />)}
  </svg>;
}

function Metrics({ data, active, observe }: { data: DashboardView; active: boolean; observe: boolean }) {
  const nic = data.status?.out_if;
  const ingress = active ? data.interfaceRates?.[nic ?? ""] : undefined;
  const bandwidth = ingress?.rx_bps ?? null;
  const rates = active ? data.rates : null;
  const rejected = active ? rates?.drop ?? null : null;
  const t = data.lastSample === null ? null : data.lastSample * 1000;
  const bandwidthHistory = useMetricHistory(active ? `rx:${nic}:${data.sample?.attachment}` : "detached", t, bandwidth);
  const underWatch = active && data.vectors.length
    ? data.vectors.filter(vector => ["ATTACK", "SUSPECT"].includes(vector.mode.toUpperCase())).length : null;
  const detectionHistory = useMetricHistory(active ? `detection:${data.sample?.attachment}` : "offline", t, underWatch);
  const trafficHistory = active ? data.points : [];
  const cards = [
    { label: "XDP processed", icon: Activity, tone: "blue", value: rateNumber(rates?.rx), unit: "pps",
      detail: data.status?.active_topology === "inline" ? "Both XDP hooks" : "All XDP verdicts", points: trafficHistory.map(({ t, rx }) => ({ t, value: rx })) },
    { label: "NIC bandwidth", icon: Gauge, tone: "blue", value: mbps(bandwidth), unit: "Mbps",
      detail: nic ? `${nic} · RX` : "NIC receive rate", points: bandwidth === null ? [] : bandwidthHistory },
    { label: "Dropped rate", icon: ShieldX, tone: "red",
      value: rateNumber(rejected), unit: "pps",
      detail: observe && data.shadowPps !== null ? `${tr("Would drop (shadow)")} · ${packetRate(data.shadowPps)}` : "Actual XDP verdicts",
      points: trafficHistory.map(point => ({ t: point.t, value: point.drop })) },
    { label: "Classes under watch", icon: ShieldAlert, tone: "amber", value: format(underWatch),
      detail: "Suspect or Attack", points: detectionHistory },
  ];
  return <section class="cc-metrics" aria-label={tr("Key metrics")}>
    {cards.map(({ label, icon: Icon, tone, value, unit, detail, points }) =>
      <div class="panel cc-metric" data-tone={value === "—" ? "gray" : tone} key={label}>
        <div class="cc-metric-label"><Icon size={15} aria-hidden="true" /><span>{tr(label)}</span></div>
        <div class="cc-metric-value"><strong class="mono">{value}</strong>{unit && value !== "—" && <span>{unit}</span>}</div>
        <small>{tr(detail)}</small>
        <Sparkline points={points} />
      </div>)}
  </section>;
}

const fabricPaths = {
  horizontal: { ingress: "M0 50H100", trunk: "M0 50H14", pass: "M14 50C52 50 48 25 100 25", reject: "M14 50C52 50 48 75 100 75" },
  vertical: { ingress: "M50 0V100", trunk: "M50 0V16", pass: "M50 16C50 50 25 46 25 100", reject: "M50 16C50 50 75 46 75 100" },
} as const;

function FabricLink({ path, tone, flowing }: { path: string; tone: Tone; flowing: boolean }) {
  return <g data-tone={tone} data-flowing={flowing}>
    <path class="cc-wire" d={path} vector-effect="non-scaling-stroke" />
    {flowing && <path class="cc-packet" d={path} vector-effect="non-scaling-stroke" />}
  </g>;
}

function FabricWires({ layout, ingress, pass, drop }: {
  layout: keyof typeof fabricPaths; ingress: boolean; pass?: number | null; drop?: number | null;
}) {
  const paths = fabricPaths[layout];
  const onPass = (pass ?? 0) > 0;
  const onReject = (drop ?? 0) > 0;
  return <>
    <svg class="cc-wiring cc-ingress-wire" data-layout={layout} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
      <FabricLink path={paths.ingress} tone="blue" flowing={ingress} />
    </svg>
    <svg class="cc-wiring cc-branch-wire" data-layout={layout} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
      <FabricLink path={paths.trunk} tone="blue" flowing={onPass || onReject} />
      <FabricLink path={paths.pass} tone="green" flowing={onPass} />
      <FabricLink path={paths.reject} tone="red" flowing={onReject} />
    </svg>
  </>;
}

function FabricNode({ slot, glyph, title, label, tone, children }: {
  slot: string; glyph: ComponentChildren; title: ComponentChildren; label: string; tone: Tone; children?: ComponentChildren;
}) {
  return <div class={`cc-node cc-node-${slot}`} data-tone={tone}>
    <div class="cc-node-head">
      <span class="cc-node-glyph" aria-hidden="true">{glyph}</span>
      <div><span class="cc-node-label">{tr(label)}</span><h3>{title}</h3></div>
    </div>
    {children && <div class="cc-node-body">{children}</div>}
  </div>;
}

function DataPlaneTopology({ data, active, observe }: { data: DashboardView; active: boolean; observe: boolean }) {
  const status = data.status;
  const topology = status?.active_topology ?? status?.topology;
  const host = topology === "host";
  const rates = active ? data.rates : null;
  const outside = status?.out_if;
  const inside = active && topology === "inline" ? status?.in_if : undefined;
  const outsideRate = active && outside ? data.interfaceRates?.[outside] : undefined;
  const insideRate = inside ? data.interfaceRates?.[inside] : undefined;
  const side = active ? data.directions.outside : undefined;
  const reverse = active ? data.directions.inside : undefined;
  const ingress = (side?.rx ?? 0) > 0;
  const linkDown = (state?: string | null) => state?.toLowerCase() === "down";
  const pass = side?.pass;
  const drop = side?.drop;
  const reasons = active && (rates?.rx ?? 0) > 0
    ? Object.entries(data.breakdown?.reasons ?? {}).filter(([id, count]) => reasonLabels[id] && count > 0)
      .sort(([, a], [, b]) => b - a).slice(0, 3)
    : [];
  const tx = side?.tx;

  return <section class="panel cc-fabric" aria-labelledby="cc-fabric-title">
    <div class="cc-fabric-heading">
      <span class="cc-fabric-icon"><Network size={19} aria-hidden="true" /></span>
      <div><h2 id="cc-fabric-title">{tr("Packet path")}</h2><p>{tr("Interface rates and XDP verdicts")}</p></div>
      <a class="header-link" href="#network">{tr("Interfaces")}</a>
    </div>
    <div class="cc-fabric-map" data-active={active}>
      <FabricNode slot="ingress" label={host ? tr("Host NIC") : tr("Outside NIC")}
        title={outside ? <span class="mono">{outside}</span> : tr("Ingress")}
        glyph={<EthernetPort size={18} />} tone={active ? "blue" : "gray"}>
        {outside ? <>
          {linkDown(outsideRate?.state) && <Badge tone="red">{tr("Link down")}</Badge>}
          {active && <dl class="cc-nic-rates">
            <div><dt>RX</dt><dd class="mono">{bandwidthLabel(outsideRate?.rx_bps)}</dd></div>
            <div><dt>TX</dt><dd class="mono">{bandwidthLabel(outsideRate?.tx_bps)}</dd></div>
          </dl>}
          {active && status?.xdp_out && status.xdp_out !== "none" && <small class="cc-nic-hook">XDP {status.xdp_out}</small>}
        </> : <small>{!data.error && status?.attached === false ? tr("No NICs attached") : tr("No interface telemetry")}</small>}
      </FabricNode>
      <FabricNode slot="core" label={active ? tr("Ingress hook") : tr("Packet processing")} title={tr("XDP core")}
        glyph={<Cpu size={20} />} tone={active ? "blue" : "gray"}>
        <span class="cc-core-count"><b class="mono">{packetRate(side?.rx)}</b>{" " + tr("processed")}</span>
        {(tx ?? 0) > 0 && <small>XDP_TX <b class="mono">{packetRate(tx)}</b></small>}
        {(side?.redirect ?? 0) > 0 && <small>{tr("Redirected") + " "}<b class="mono">{packetRate(side?.redirect)}</b></small>}
        {(side?.aborted ?? 0) > 0 && <small>{tr("Aborted") + " "}<b class="mono">{packetRate(side?.aborted)}</b></small>}
      </FabricNode>
      <FabricNode slot="pass" label={tr("Passed")} title={host ? tr("Local network stack") : tr("Kernel network stack")}
        glyph={<ShieldCheck size={19} />} tone={active ? "green" : "gray"}>
        <strong class="cc-node-rate mono">{packetRate(pass)}</strong>
        {active && observe && data.shadowPps !== null && <div class="cc-shadow-verdict" data-tone="amber"
          title={tr("Latest complete vector window. Observe passes packets matched by shadow decisions.")}>
          <span>{tr("Would drop (shadow)")}</span><b class="mono">{packetRate(data.shadowPps)}</b>
        </div>}
      </FabricNode>
      <FabricNode slot="reject" label={tr("Dropped")} title={tr("XDP drop sink")}
        glyph={<ShieldX size={19} />} tone={active ? "red" : "gray"}>
        <strong class="cc-node-rate mono">{packetRate(drop)}</strong>
      </FabricNode>
      <FabricWires layout="horizontal" ingress={ingress} pass={pass} drop={drop} />
      <FabricWires layout="vertical" ingress={ingress} pass={pass} drop={drop} />
    </div>
    {inside && <div class="cc-inside-link">
      <div class="cc-inside-name">
        <EthernetPort size={14} aria-hidden="true" />
        <span>{tr("Inside NIC")}</span><a class="header-link mono" href={`#network/interfaces?interface=${encodeURIComponent(inside)}`}>{inside}</a>
        <span class="cc-inside-context">{tr("Protected side · return traffic enters here")}</span>
        {linkDown(insideRate?.state) && <Badge tone="red">{tr("Link down")}</Badge>}
      </div>
      <dl class="cc-nic-rates">
        <div><dt>TX</dt><dd class="mono">{bandwidthLabel(insideRate?.tx_bps)}</dd></div>
        <div><dt>RX</dt><dd class="mono">{bandwidthLabel(insideRate?.rx_bps)}</dd></div>
        {reverse && <><div><dt>XDP pass</dt><dd class="mono">{packetRate(reverse.pass)}</dd></div>
        <div><dt>XDP drop</dt><dd class="mono">{packetRate(reverse.drop)}</dd></div></>}
      </dl>
    </div>}
    {active && rates && <div class="fabric-totals">
      <span>{side ? tr("Aggregate verdicts") : status?.directional_verdicts
        ? tr("Directional counters warming up") : tr("Aggregate verdicts only")}</span>
      <span><b class="mono">{packetRate(rates.pass)}</b>{" " + tr("passed")}</span>
      <span><b class="mono">{packetRate(rates.drop)}</b>{" " + tr("dropped")}</span>
      {data.directions.unknown && data.directions.unknown.rx > 0 &&
        <span><b class="mono">{packetRate(data.directions.unknown.rx)}</b>{" " + tr("unassigned")}</span>}
    </div>}
    {reasons.length > 0 && <div class="cc-policy-matches">
      <h3>{tr("Policy matches") + " "}<small>{tr("Last") + " "}{format(data.breakdown?.elapsed_s)} s</small></h3>
      <ul>{reasons.map(([id, count]) => <li key={id}>{reasonLabels[id]} <b class="mono">{format(count)}</b></li>)}</ul>
    </div>}
  </section>;
}

function describeEvent(event: Threat) {
  const vector = event.class?.toUpperCase() || "Vector";
  if (event.ev === "block") return {
    label: `${vector} block recorded`, context: event.source, tone: "red" as const, icon: ShieldAlert,
  };
  const state = stateNames[event.mode ?? -1] ?? "Unknown";
  const tone: "red" | "amber" | "blue" = state === "Attack" ? "red" : state === "Suspect" ? "amber" : "blue";
  return { label: `${vector} entered ${state}`, context: undefined, tone, icon: CircleAlert };
}

function ServiceProbe({ data }: { data: DashboardView }) {
  const probe = data.serviceProbe;
  const measurement = probe?.available && probe.total_requested > 0 ? probe : null;
  const status = measurement ? measurement.freshness === "fresh" ? "Fresh" : measurement.freshness === "stale" ? "Stale" : "Age unknown"
    : probe?.available ? "No requests" : "Unavailable";
  const tone = status === "Fresh" ? "green" : status === "Stale" ? "amber" : "gray";

  return <section class="cc-probe" aria-labelledby="cc-probe-heading">
    <div class="cc-probe-heading">
      <h3 id="cc-probe-heading">{tr("Protected service probe")}</h3>
      <Badge tone={tone} dot>{status}</Badge>
    </div>
    <div class="cc-probe-reading">
      <strong class="mono" data-tone={measurement && measurement.overall_sr_pct < 100 ? "amber" : undefined}>
        {measurement ? `${format(measurement.overall_sr_pct)}%` : "—"}
      </strong>
      {probe?.available && <span>{format(probe.total_requested)}{" " + tr("requests in report")}</span>}
      <a class="header-link" href="#policy/services">{tr("Services")}</a>
    </div>
  </section>;
}

function Timeline({ data, active, theme }: { data: DashboardView; active: boolean; theme: string }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const end = data.lastSample ? data.lastSample * 1000 : Date.now();
  const start = end - WINDOW_SECONDS * 1000;
  const events = useMemo(() => active ? data.timelineEvents : [], [active, data.timelineEvents]);
  const selected = events.find(event => event.id === selectedId);
  const newest = events.slice(-4).reverse();
  const listed = selected && !newest.includes(selected) ? [...newest.slice(0, 3), selected] : newest;
  const selection = selected && describeEvent(selected.event);

  useEffect(() => {
    if (selectedId && !selected) setSelectedId(null);
  }, [selectedId, selected]);

  const points = data.points;
  const series = points.some(point => point.shadow != null) ? observeSeries : verdictSeries;
  const annotations = useMemo(() => {
    const annotations = events.filter(event => event !== selected).map(({ t, event }) => ({
      t, tone: describeEvent(event).tone, selected: false,
    }));
    if (selected) annotations.push({ t: selected.t, tone: describeEvent(selected.event).tone, selected: true });
    return annotations;
  }, [events, selected]);

  return <div class="cc-timeline">
    <section class="panel cc-traffic" aria-labelledby="cc-traffic-heading">
      <div class="cc-traffic-heading">
        <span class="cc-fabric-icon"><ChartNoAxesCombined size={20} aria-hidden="true" /></span>
        <div><h2 id="cc-traffic-heading">{tr("Live traffic")}</h2><p>{tr("Packets per second · Last 5 minutes")}</p></div>
        <a class="header-link" href={selected ? `#history?end=${Math.round(selected.t + 300000)}${selected.event.class ? `&vector=${selected.event.class}` : ""}` : "#history"}>{tr("Replay history")}</a>
      </div>
      {active ? <div class="cc-traffic-body" id="cc-live-plot">
        <TrafficChart points={points} start={start} end={end} theme={theme} height={236}
          series={series} annotations={annotations} />
      </div> : <p class="cc-live-unavailable">{data.error ? tr("Live connection interrupted")
        : data.status ? tr("Packet samples appear when XDP is attached.") : tr("Waiting for telemetry…")}</p>}
      <div class="cc-chart-selection" aria-live="polite">
        {selected && selection && <>
          <span data-tone={selection.tone} class="cc-selection-dot" aria-hidden="true" />
          <strong>{selection.label}</strong>
          {selection.context && <span class="mono">{selection.context}</span>}
          <time class="mono" dateTime={new Date(selected.t).toISOString()}>{shortTime.format(selected.t)}</time>
          <button type="button" class="header-link" onClick={() => setSelectedId(null)}>{tr("Clear marker")}</button>
        </>}
      </div>
    </section>
    <Panel title={tr("Recent activity")} icon={<ScrollText size={17} />} className="cc-activity">
      <ServiceProbe data={data} />
      {listed.length ? <ul class="cc-events" aria-label={tr("Recent state changes and source blocks")}>
        {listed.map(({ id, event, t }) => {
          const { label, context, tone, icon: Icon } = describeEvent(event);
          return <li key={id}>
            <button type="button" aria-pressed={id === selected?.id} aria-controls="cc-live-plot" data-tone={tone}
              onFocus={() => setSelectedId(id)} onClick={() => setSelectedId(id)}>
              <Icon size={15} aria-hidden="true" />
              <span><strong>{label}</strong>{context && <small class="mono">{context}</small>}</span>
              <time class="mono" dateTime={new Date(t).toISOString()}>{shortTime.format(t)}</time>
            </button>
          </li>;
        })}
      </ul> : <p class="cc-no-events">{active ? tr("No recent vector state changes or source blocks in the available log.")
        : tr("Recent activity is unavailable.")}</p>}
      <ProtectionStatus data={data} active={active} />
    </Panel>
  </div>;
}

function Ring({ percent, tone }: { percent: number | null; tone: Tone }) {
  const arc = percent === null ? 0 : Math.max(0, Math.min(100, percent));
  return <svg viewBox="0 0 40 40" class="cc-ring" data-tone={tone} aria-hidden="true">
    <circle class="cc-ring-track" cx="20" cy="20" r="16" />
    {arc > 0 && <circle class="cc-ring-value" cx="20" cy="20" r="16" pathLength="100"
      stroke-dasharray={`${arc} 100`} transform="rotate(-90 20 20)" />}
  </svg>;
}

function usageLabel(used: number, total: number) {
  const index = total > 0 ? Math.min(4, Math.floor(Math.log2(total) / 10)) : 0;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const value = (bytes: number) => format(bytes / 1024 ** index);
  return `${value(used)} / ${value(total)} ${units[index]}`;
}

function uptimeLabel(seconds?: number | null) {
  if (seconds == null) return "—";
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m ${seconds % 60}s`;
}

function SystemResources({ data, active }: { data: DashboardView; active: boolean }) {
  const host = data.error ? undefined : data.host;
  const memory = host?.memory;
  const online = data.status?.running === true && !data.error;
  const storage = online ? data.storage?.event : undefined;
  const total = storage?.total_bytes;
  const used = total && storage?.available_bytes != null ? total - storage.available_bytes : null;
  const storageState = storage && data.storage?.state;
  const storageTone = storageState === "error" ? "red"
    : storageState === "warning" || (storage?.dropped_records ?? 0) > 0 ? "amber" : null;
  const rates = active ? data.rates : null;
  const totalVerdicts = rates ? rates.pass + rates.drop : 0;
  const pass = rates && totalVerdicts > 0 ? rates.pass / totalVerdicts * 100 : null;
  const drop = pass === null ? null : 100 - pass;
  const percentLabel = (value?: number | null) => value == null ? "—" : `${format(value)}%`;
  const measures = [
    { label: "CPU", icon: Cpu, percent: host?.cpu_percent, detail: host ? `Load ${host.load_1m.toFixed(2)}` : null },
    { label: "RAM", icon: MemoryStick, percent: memory?.used_percent, detail: memory && usageLabel(memory.used_bytes, memory.total_bytes) },
    { label: "Storage", icon: HardDrive, percent: used != null && total ? 100 * used / total : null,
      detail: used != null && total ? usageLabel(used, total) : null },
  ];
  return <Panel title={tr("System health")} icon={<Server size={18} />} className="cc-system">
    <div class="cc-resources">
      {measures.map(({ label, icon: Icon, percent, detail }) => {
        const tone = (label === "Storage" && storageTone) || (percent == null ? "gray" : percent >= 90 ? "red" : percent >= 75 ? "amber" : "blue");
        return <div class="cc-resource" key={label}>
          <span class="cc-resource-dial">
            <Ring percent={percent ?? null} tone={tone} />
            <Icon size={15} aria-hidden="true" />
          </span>
          <span>{label}{label === "Storage" && storageTone && <CircleAlert size={13} data-tone={storageTone}
            aria-label={storageTone === "red" ? tr("Log storage error") : tr("Log storage warning")}
            title={`${format(storage?.dropped_records)} dropped log records · ${format(storage?.write_errors)} write errors`} />}</span>
          <strong class="mono">{percentLabel(percent)}</strong>
          {detail && <small>{detail}</small>}
        </div>;
      })}
    </div>
    <section class="cc-ratio" aria-label={tr("XDP pass and drop ratio")} title={tr("Share of XDP_PASS and XDP_DROP verdicts")}>
      <svg viewBox="0 0 40 40" class="cc-ring cc-ratio-dial" aria-hidden="true">
        <circle class="cc-ring-track" cx="20" cy="20" r="16" />
        {pass !== null && <>
          <circle class="cc-ring-value" data-tone="red" cx="20" cy="20" r="16" />
          {pass > 0 && <circle class="cc-ring-value" data-tone="green" cx="20" cy="20" r="16" pathLength="100"
            stroke-dasharray={`${pass} 100`} transform="rotate(-90 20 20)" />}
        </>}
      </svg>
      <div><h3>{tr("XDP verdict ratio")}</h3>
        <dl>
          <div data-tone="green"><dt>{tr("Passed")}</dt><dd class="mono">{percentLabel(pass)}</dd></div>
          <div data-tone="red"><dt>{tr("Dropped")}</dt><dd class="mono">{percentLabel(drop)}</dd></div>
        </dl>
      </div>
    </section>
    <ProtectionGates data={data} />
    <div class="cc-appliance">
      <span title={host?.hostname}>{host?.hostname ?? "—"}</span>
      <span>{tr("Uptime") + " "}<b class="mono">{uptimeLabel(online ? host?.daemon?.uptime_s : null)}</b></span>
    </div>
  </Panel>;
}

function ProtectionStatus({ data, active }: { data: DashboardView; active: boolean }) {
  const status = data.status;
  const engine = active && data.engine?.available ? data.engine : null;
  const online = status?.running === true && !data.error;
  const logging = online ? data.storage?.event?.state : undefined;
  const logState = logging && logging !== "unknown" ? logging : online ? status.logging : undefined;
  return <dl class="cc-health" aria-label={tr("Protection status")}>
    <div><dt>{tr("Capacity guard")}</dt><dd><Badge tone={engine ? engine.override_triggered ? "amber" : "green" : "gray"}>
      {engine ? engine.override_triggered ? tr("Triggered") : tr("Normal") : tr("Unavailable")}</Badge></dd></div>
    <div><dt>{tr("Event logging")}</dt><dd><Badge tone={logState === "ok" ? "green" : logState ? "amber" : "gray"}>
      {logState === "ok" ? tr("Healthy") : logState || tr("Unavailable")}</Badge></dd></div>
    {engine?.v5_mode === "two-tier" && <>
      <div><dt>{tr("ML readiness")}</dt><dd><Badge tone={engine.ml_ready ? "green" : "amber"}>{engine.ml_ready ? tr("Ready") : tr("Warming")}</Badge></dd></div>
      <div><dt>v5 probation</dt><dd class="mono">{format(engine.micro_probation_cnt)}</dd></div>
    </>}
  </dl>;
}

function ProtectionGates({ data }: { data: DashboardView }) {
  const status = data.status;
  const flags = status?.running && !data.error ? status.flags_parsed : undefined;
  const gates = [
    { label: "TCP challenge", key: "challenge", on: flags?.challenge },
    { label: "UDP default drop", key: "udp_default_drop", on: flags?.udp_default_drop },
    { label: "Unsupported IPv4", key: "unsupported_drop", on: flags?.unsupported_drop },
    { label: "Strict preset", key: "strict", on: flags && isStrict(status?.running_mode, flags) },
  ];
  return <section class="cc-gates" aria-label={tr("Protection settings")}>
    {gates.map(({ label, key, on }) => <a key={key} href={`#policy/protection/${key}`}>
      <span>{tr(label)}</span><small data-tone={on ? "green" : "gray"}>{on == null ? tr("Unknown") : on ? tr("Enabled") : tr("Off")}</small>
    </a>)}
  </section>;
}

function VectorDetection({ data, observe }: { data: DashboardView; observe: boolean }) {
  const readings = vectors.map(name => {
    const vector = data.vectors.find(item => item.class.toLowerCase() === name);
    const window = data.vectorWindows.get(name);
    const state = stateNames.find(state => state.toUpperCase() === vector?.mode?.toUpperCase()) ?? stateNames[window?.mode ?? -1];
    const baseline = Number(vector?.baseline_pps);
    return { name, window, state, baseline: Number.isFinite(baseline) && baseline > 0 ? baseline : null };
  });
  const showBaseline = readings.some(({ baseline }) => baseline !== null);
  return <Panel title={tr("Vector detection")} icon={<Radar size={18} />} className="cc-vectors"
    action={<a class="header-link" href="#policy/budgets">{tr("Vector budgets")}</a>}>
    <table class="cc-vector-table" data-shadow={observe}>
      <thead><tr><th scope="col">{tr("Class")}</th><th scope="col">{tr("State")}</th><th scope="col">{tr("Offered")}</th>
        <th scope="col">{observe ? dropLabel(true) : tr("Window rejects")}</th>{showBaseline && <th scope="col">{tr("Baseline pps")}</th>}</tr></thead>
      <tbody>{readings.map(({ name, window, state, baseline }) => <tr key={name}>
        <th scope="row"><a class="header-link" href={`#threats?vector=${name}`}>{name.toUpperCase()}</a></th>
        <td><Badge tone={state ? stateTones[state] : "gray"} dot>{state ?? "Unknown"}</Badge></td>
        <td class="mono" title={window && `${format(window.offered)} packets in the latest window`}>{window ? compact.format(window.offered) : "—"}</td>
        <td class="mono cc-vector-reject" title={window && `${format(window.rejected)} reject decisions in the latest vector window`}>
          {window ? compact.format(window.rejected) : "—"}</td>
        {showBaseline && <td class="mono" title={baseline === null ? undefined : format(baseline)}>{baseline === null ? "—" : compact.format(baseline)}</td>}
      </tr>)}</tbody>
    </table>
  </Panel>;
}

export function threatTone(kind: ThreatRow["kind"]) {
  return kind === "probation" ? "amber" : "red";
}

export function CommandCenter({ data, theme }: { data: DashboardView; theme: string }) {
  const status = data.status;
  const active = !data.error && status?.running === true && status.attached === true && status.active_topology !== "standby";
  const observe = status?.running_mode === "observe";
  const attack = data.vectors.filter(vector => vector.mode.toUpperCase() === "ATTACK");
  const suspect = data.vectors.filter(vector => vector.mode.toUpperCase() === "SUSPECT");
  const focus = attack[0] ?? suspect[0];
  const heading = data.error ? "Live connection interrupted" : active ? attack.length ? "Attack activity detected"
    : suspect.length ? "Traffic under watch" : data.vectors.length ? "Protection overview" : "Waiting for telemetry…"
    : status?.running ? "Ready for attachment" : status ? "Daemon unavailable" : "Waiting for telemetry…";
  const detail = active ? focus ? "Inspect the active class and its recorded decisions."
    : "Monitor the packet path, decisions, and protected services."
    : "Open Network to inspect the daemon and interface attachment.";
  return <div class="dashboard-page">
    <section class="console-hero" data-tone={attack.length ? "red" : suspect.length ? "amber" : "blue"}>
      <div><h2>{tr(heading)}</h2><p>{tr(detail)}</p></div>
      {focus ? <a class="button primary" href={`#threats?vector=${focus.class}`}>{focus.class.toUpperCase()}{" " + tr("· Investigate")}</a>
        : <a class="button" href={active ? "#history" : "#network"}>{active ? tr("Replay history") : tr("Inspect Network")}</a>}
    </section>
    <Metrics data={data} active={active} observe={observe} />
    <Timeline data={data} active={active} theme={theme} />
    <div class="cc-diagnostics">
      <DataPlaneTopology data={data} active={active} observe={observe} />
      <SystemResources data={data} active={active} />
    </div>
    {active && <VectorDetection data={data} observe={observe} />}
  </div>;
}
