import { tr } from "./language";
import { EthernetPort, Link, Network, PlugZap } from "lucide-preact";
import { useState } from "preact/hooks";
import { currentSearch, format, request, useQuery, type Interface } from "./api";
import { DaemonControlPanel, DaemonFeedback, type useDaemonLifecycle } from "./daemon";
import type { InterfaceRate, Status } from "./dashboard";
import { TopologyFields, selectableInterfaces, topologyNames, topologyPath, validTopologySelection, type TopologySpec } from "./topology";
import { Badge, Empty, Notice, Panel, Tabs, useConfirm, useOperation } from "./ui";

const views = ["Interfaces", "XDP Attachment", "Daemon"] as const;

type NetworkProps = {
  route: string[]; interfaces: Interface[]; error: string; readAt: number | null; inventoryLoading: boolean; status?: Status;
  operator: boolean; locked: boolean; onChange: () => void; lifecycle: ReturnType<typeof useDaemonLifecycle>;
};

function AttachmentPanel({ interfaces, status, operator, locked, onChange, lifecycle, inventoryLoading }: Omit<NetworkProps, "route" | "error" | "readAt">) {
  const [draft, setDraft] = useState<TopologySpec | null>(null);
  const choices = selectableInterfaces(interfaces);
  const spec = draft ?? {
    topology: status?.active_topology ?? "standby",
    out_if: status?.out_if ?? "",
    in_if: status?.in_if ?? "",
    xdp_mode: status?.xdp_policy ?? "auto",
  };
  const { action, daemon, feedback, run, loading, error: daemonError } = lifecycle;
  const actions = useOperation(onChange);
  const instance = status?.instance_id;
  const { confirm, dialog } = useConfirm(instance);
  const active = status?.active_topology;
  const connected = status?.running === true;
  const attached = status?.attached === true || status?.health === "degraded";
  const stopped = status?.running === false || (daemon?.state === "stopped" && daemon.running_process === false);
  const writable = operator && !locked && !actions.busy && !action && !loading && !daemonError && !inventoryLoading &&
    (connected ? Boolean(instance) : stopped);
  const modeConflict = spec.xdp_mode !== "auto" && status?.xdp_policy &&
    status.xdp_policy !== "auto" && spec.xdp_mode !== status.xdp_policy;
  const restart = connected && spec.topology !== "standby" && (attached || spec.topology !== status?.topology || modeConflict);
  const modeMatches = spec.xdp_mode === status?.xdp_policy || (spec.xdp_mode === status?.xdp_out &&
    (spec.topology === "host" || spec.xdp_mode === status.xdp_in));
  const samePath = status?.attached === true && status.health !== "degraded" && active === spec.topology &&
    spec.out_if === status.out_if && spec.in_if === status.in_if && modeMatches;
  const needsLifecycle = !connected || restart;
  const canLifecycle = daemon?.can_manage && (connected ? daemon.managed_by_webui : !daemon.running_process);
  const canDetach = daemon?.can_manage && attached;
  const alreadyStandby = active === "standby" && !attached;
  const canApply = writable && validTopologySelection(spec, choices) && !samePath &&
    (needsLifecycle ? canLifecycle : spec.topology !== "standby" || canDetach);
  const label = !connected ? "Start Engine" : spec.topology === "standby" ? alreadyStandby ? "Standby active" : "Detach to Standby"
    : samePath ? "Topology active" : restart ? "Restart Daemon with New Topology" : "Attach XDP";

  function apply(event: SubmitEvent) {
    event.preventDefault();
    if (!canApply) return;
    const target = [topologyNames[spec.topology], topologyPath(spec)].filter(Boolean).join(" · ");
    if (!connected) {
      confirm({ title: `Start the daemon in ${target}?`, detail: `Requested XDP mode: ${spec.xdp_mode}.`,
        label, run: () => { void run("start", spec); } });
      return;
    }
    if (spec.topology === "standby") {
      confirm({ title: "Detach XDP and enter Standby?",
        detail: "Traffic inspection and policy enforcement stop on the current packet path. The daemon stays available for configuration.",
        label, run: () => { void actions.run(() => request("detach", { instance, body: {} }), "Detach accepted. Checking the effective path."); } });
    } else if (restart) {
      confirm({ title: `Restart the daemon in ${target}?`,
        detail: "The engine detaches XDP during shutdown. Inspection pauses during the switch. Restarting discards the uncommitted policy draft.",
        label, run: () => { void run("restart", spec, instance); } });
    } else {
      confirm({ title: `Attach XDP in ${target}?`, detail: `XDP mode: ${spec.xdp_mode}. LAPIS starts inspecting traffic on this path.`,
        label, run: () => {
          void actions.run(() => request<{ native_fallback?: boolean }>("attach", {
            instance, body: { out: spec.out_if, in: spec.in_if, mode: spec.xdp_mode, topology: spec.topology },
          }), result => result.native_fallback ? "Generic XDP fallback reported. Checking the effective path." : "Attach accepted. Checking the effective path.");
        } });
    }
  }

  return <>
    <Notice notice={actions.notice} />
    <DaemonFeedback feedback={feedback} />
    {action && <p class="notice" data-tone="amber" role="status">{tr("Applying daemon settings…")}</p>}
    <div class="two-panels">
      <Panel title={tr("Proposed packet path")} icon={<PlugZap size={17} />}>
        <form class="form-stack panel-form" onSubmit={apply}>
          <fieldset class="form-stack attachment-fields" disabled={!writable}>
            <TopologyFields spec={spec} interfaces={choices} onChange={next => { actions.clear(); setDraft(next); }} />
          </fieldset>
          <div class="inline-actions"><button type="submit" class="button primary" disabled={!canApply}>{tr(label)}</button></div>
          {operator && needsLifecycle && daemon && !canLifecycle && <p class="muted">
            {daemon.running_process && !daemon.managed_by_webui ? tr("Use the engine’s service or launch command to change startup topology.")
              : <>{tr("Check engine access in") + " "}<a href="#network/daemon">{tr("Daemon Settings")}</a>.</>}
          </p>}
          {operator && connected && !needsLifecycle && spec.topology === "standby" && attached && !canDetach &&
            <p class="muted">{tr("Detaching XDP requires root access on the LAPIS host.")}</p>}
          {!operator && <p class="muted">{tr("Observer access is read-only.")}</p>}
        </form>
      </Panel>
      <Panel title={tr("Current packet path")} icon={<Link size={17} />}>
        <dl class="review-facts panel-form">
          {active === "host" && <>
            <div><dt>{tr("Host interface")}</dt><dd class="mono">{status?.out_if || "—"}</dd></div>
            <div><dt>Host XDP</dt><dd>{status?.xdp_out || "—"}</dd></div>
          </>}
          {active === "inline" && <>
            <div><dt>{tr("Outside")}</dt><dd class="mono">{status?.out_if || "—"}</dd></div>
            <div><dt>{tr("Inside")}</dt><dd class="mono">{status?.in_if || "—"}</dd></div>
            <div><dt>Outside XDP</dt><dd>{status?.xdp_out || "—"}</dd></div>
            <div><dt>Inside XDP</dt><dd>{status?.xdp_in || "—"}</dd></div>
          </>}
          {active === "standby" && status?.topology &&
            <div><dt>{tr("Configured topology")}</dt><dd>{topologyNames[status.topology]}</dd></div>}
          <div><dt>{tr("Daemon process")}</dt><dd>{daemon?.running_process === true ? tr("Running") : daemon?.running_process === false ? tr("Stopped") : tr("Unknown")}</dd></div>
          <div><dt>{tr("Control socket")}</dt><dd>{daemon?.socket_ready ? tr("Responding") : daemon ? tr("Unavailable") : tr("Unknown")}</dd></div>
          <div><dt>{tr("XDP attachment")}</dt><dd>{status?.health === "degraded" ? tr("Degraded") :
            status?.attached === true ? tr("Attached") : status?.attached === false ? tr("Detached") : tr("Unknown")}</dd></div>
          {status?.health === "degraded" && status.health_reason && status.health_reason !== "none" &&
            <div><dt>{tr("Reason")}</dt><dd>{status.health_reason.replaceAll("_", " ")}</dd></div>}
        </dl>
      </Panel>
    </div>
    {dialog}
  </>;
}

export function NetworkPage({ route, error, readAt, ...props }: NetworkProps) {
  const { interfaces, status, operator, locked, lifecycle } = props;
  const selected = currentSearch().get("interface");
  const active = route[0] === "attachment" ? views[1] : route[0] === "daemon" ? views[2] : views[0];

  return <div class="operational-page">
    <div class="page-summary"><div><h2>{tr("Network inventory")}</h2><p>{tr("Inspect link state and manage the XDP attachment.")}</p></div></div>
    <Tabs options={views} active={active} onChange={value => {
      location.hash = value === views[0] ? "network/interfaces" : value === views[1] ? "network/attachment" : "network/daemon";
    }} label={tr("Network tabs")} />
    {active !== "Daemon" && <InterfacePath status={status} selected={selected} />}
    {active === "Daemon" ? <DaemonControlPanel interfaces={interfaces} status={status} operator={operator} locked={locked} lifecycle={lifecycle} showLogs={route[1] === "logs"} /> : active === "Interfaces" ? <Panel title={tr("Interfaces")} icon={<Network size={17} />}>
      {error && <p class="panel-note" role="status">
        {readAt ? `Last inventory read ${new Date(readAt).toLocaleTimeString()}. ` : ""}
        {interfaces.length ? tr("Interface inventory is limited. XDP state may be unavailable. ") : ""}{error}
      </p>}
      {interfaces.length ? <div class="table-scroll"><table>
        <thead><tr><th>{tr("Interface")}</th><th>{tr("Link")}</th><th>IPv4</th><th>MAC</th><th>MTU</th><th>Driver</th><th>XDP</th><th>{tr("Role")}</th></tr></thead>
        <tbody>{interfaces.map(item => {
          const up = item.state?.toUpperCase() === "UP";
          const outside = status?.attached === true && item.name === status.out_if;
          const inside = status?.attached === true && item.name === status.in_if;
          const attached = outside || inside ? true : item.xdp_attached;
          const mode = outside ? status?.xdp_out : inside ? status?.xdp_in : undefined;
          const role = outside ? status?.active_topology === "host" ? "Host interface" : "Outside"
            : inside ? "Inside" : item.role?.startsWith("attached_") ? "—" : item.role?.replaceAll("_", " ") || "—";
          return <tr key={item.name} data-selected={item.name === selected}>
            <th scope="row"><span class="interface-name"><EthernetPort size={16} /><a class="header-link mono" href={`#network/interfaces?interface=${encodeURIComponent(item.name)}`}>{item.name}</a></span></th>
            <td><Badge tone={up ? "green" : item.state === "DOWN" ? "red" : "gray"} dot>{item.state || tr("Unknown")}</Badge></td>
            <td class="mono">{item.ipv4 ? Number.isInteger(item.prefix) && (item.prefix ?? -1) >= 0 ? `${item.ipv4}/${item.prefix}` : item.ipv4 : "—"}</td><td class="mono">{item.mac || "—"}</td><td class="mono">{item.mtu || "—"}</td>
            <td>{item.driver || "—"}</td><td><Badge tone={attached ? "blue" : "gray"}>{attached ? mode || tr("Attached") : item.xdp_attached === false ? tr("Detached") : tr("Unknown")}</Badge></td>
            <td>{role}</td>
          </tr>;
        })}</tbody>
      </table></div> : <Empty>{tr("No interfaces reported")}</Empty>}
    </Panel> : <AttachmentPanel {...props} />}
  </div>;
}

function InterfacePath({ status, selected }: { status?: Status; selected: string | null }) {
  const read = useQuery<{ rates: Record<string, InterfaceRate> }>("v2/links", { enabled: status?.attached === true, interval: 6000 });
  if (status?.attached !== true || !status.out_if) return null;
  const ports = [{ label: "Outside", name: status.out_if, mode: status.xdp_out },
    ...(status.in_if ? [{ label: "Inside", name: status.in_if, mode: status.xdp_in }] : [])];
  const reading = (value?: number | null) => value == null ? "—" : `${format(value / 1000000)} Mbps`;
  return <div class="network-route-cards">
    {ports.map(port => {
      const rate = read.error ? undefined : read.data?.rates[port.name];
      return <Panel key={port.name} title={port.label} icon={<EthernetPort size={17} />}
        action={<a class="header-link mono" href={`#network/interfaces?interface=${encodeURIComponent(port.name)}`}>{port.name}</a>}>
        <dl class="review-facts">
          <div><dt>{tr("Role")}</dt><dd>{port.label === "Inside" ? tr("Protected side") : tr("Ingress side")}</dd></div>
          <div><dt>RX / TX</dt><dd class="mono">{reading(rate?.rx_bps)} / {reading(rate?.tx_bps)}</dd></div>
          <div><dt>{tr("XDP mode")}</dt><dd>{port.mode || tr("Unknown")}</dd></div>
          {selected === port.name && <div><dt>{tr("Interface")}</dt><dd>{rate?.state || tr("Unknown")}</dd></div>}
        </dl>
      </Panel>;
    })}
  </div>;
}
