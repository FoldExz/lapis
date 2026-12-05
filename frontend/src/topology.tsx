import { tr } from "./language";
import type { Interface } from "./api";
import type { Status } from "./dashboard";
import { Badge } from "./ui";

export type Topology = "standby" | "host" | "inline";
export type TopologySpec = { topology: Topology; out_if: string; in_if: string; xdp_mode: string };

export const topologyNames = { standby: "Standby", host: "Host", inline: "Inline" } as const;

export function topologyPath({ topology, out_if, in_if }: Pick<TopologySpec, "topology" | "out_if" | "in_if">) {
  if (topology === "standby") return "";
  if (topology === "host") return out_if;
  return out_if || in_if ? `${out_if || "—"} → ${in_if || "—"}` : "";
}

export function TopologyBadge({ status }: { status?: Status }) {
  const topology = status?.active_topology;
  const label = topology ? topologyNames[topology] : "Topology unknown";
  const path = topology && status ? topologyPath({ ...status, topology }) : "";
  return <span title={path ? `${label} · ${path}` : label}>
    <Badge tone={status?.health === "degraded" ? "amber" : topology && topology !== "standby" ? "blue" : "gray"}>
      {label}{path && <span> · {path}</span>}
    </Badge>
  </span>;
}

export function selectableInterfaces(interfaces: Interface[]) {
  return interfaces.filter(item => item.name !== "lo" && item.role !== "loopback");
}

export function validTopologySelection(spec: TopologySpec, interfaces: Interface[]) {
  const exists = (name: string) => interfaces.some(item => item.name === name);
  return spec.topology === "standby" || (exists(spec.out_if) && (spec.topology === "host" ||
    (spec.out_if !== spec.in_if && exists(spec.in_if))));
}

export function TopologyFields<T extends TopologySpec>({ spec, interfaces, onChange }: {
  spec: T; interfaces: Interface[]; onChange: (next: T) => void;
}) {
  const inline = spec.topology === "inline";
  return <>
    <label>{tr("Topology")}<select aria-label={tr("Topology")} value={spec.topology} onChange={event => {
      const topology = event.currentTarget.value as Topology;
      onChange({ ...spec, topology, in_if: topology === "inline" ? spec.in_if : "" });
    }}>
      <option value="standby">{tr("Standby · Control only")}</option>
      <option value="inline">{tr("Inline · Network-based")}</option>
      <option value="host">{tr("Host · Host-based")}</option>
    </select></label>
    {spec.topology !== "standby" && <label>{inline ? tr("Outside interface") : tr("Host interface")}
      <select aria-label={inline ? tr("Outside interface") : tr("Host interface")} value={spec.out_if} required onChange={event => {
        const out_if = event.currentTarget.value;
        onChange({ ...spec, out_if, in_if: spec.in_if === out_if ? "" : spec.in_if });
      }}>
        <option value="">{tr("Select interface")}</option>
        {interfaces.map(item => <option value={item.name} key={item.name}>{item.name} · {item.state || tr("Unknown")}</option>)}
      </select>
    </label>}
    {inline && <label>{tr("Inside interface")}<select aria-label={tr("Inside interface")} value={spec.in_if} required onChange={event => onChange({ ...spec, in_if: event.currentTarget.value })}>
        <option value="">{tr("Select interface")}</option>
        {interfaces.filter(item => item.name !== spec.out_if).map(item =>
          <option value={item.name} key={item.name}>{item.name} · {item.state || tr("Unknown")}</option>)}
      </select>
    </label>}
    {spec.topology !== "standby" && <label>{tr("XDP mode")}<select aria-label={tr("XDP mode")} value={spec.xdp_mode} onChange={event => onChange({ ...spec, xdp_mode: event.currentTarget.value })}>
        <option value="auto">{tr("Auto")}</option>
        <option value="native">{tr("Native")}</option>
        <option value="generic">{tr("Generic")}</option>
      </select>
    </label>}
  </>;
}
