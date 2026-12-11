import { ruleSelector, type Config, type FieldMap, type Source } from "./api";

export type ThreatKind = "block" | "probation" | "permanent";
export type ThreatRow = {
  id: string;
  source: string;
  kind: ThreatKind;
  origin: "v5" | "Manual" | "Dataplane";
  destination?: string;
  protocol?: string;
  ports?: string;
  score?: number;
  cusum?: number;
  hits?: number;
  pps?: number;
  ttl?: number;
  draft?: "Added" | "Removal";
  manual?: FieldMap;
};

const manualKinds = new Set(["manual", "permanent", "multi", "ingress", "ipv6"]);

const ruleId = (rule: FieldMap) =>
  [
    rule.ip || rule.ipv6 || rule.mac,
    rule.dst,
    rule.class,
    rule.ports || (rule.dport && rule.dport !== "0" ? rule.dport : "any"),
  ].join("|");

function optionalNumber(value?: string): number | undefined {
  if (value === undefined || value === "") return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function threatRows(
  sources: Source[],
  active: FieldMap[],
  running?: Config,
  candidate?: Config,
): ThreatRow[] {
  const rows: ThreatRow[] = sources.flatMap(row =>
    row.action === "block" || row.action === "probation"
      ? [{
          id: `v5|${row.ip}`,
          source: row.ip,
          kind: row.action,
          origin: "v5",
          score: row.loda_score,
          cusum: row.cusum,
          ttl: optionalNumber(row.ttl_rem_s),
        }]
      : [],
  );

  const manualId = (rule: FieldMap) => `${rule.kind}|${ruleId(rule)}`;
  const rules = new Map(active.filter(rule => manualKinds.has(rule.kind)).map(rule => [manualId(rule), rule]));
  for (const rule of running?.blocks ?? []) if (!rules.has(manualId(rule))) rules.set(manualId(rule), rule);
  const desired = candidate && new Set(candidate.blocks.map(manualId));
  const installed = new Set([...rules.values()].filter(rule => rule.kind === "permanent").map(manualId));
  for (const rule of candidate?.blocks ?? []) if (!rules.has(manualId(rule))) rules.set(manualId(rule), rule);

  for (const [id, rule] of rules) {
    const source = rule.ip || rule.ipv6 || rule.mac;
    if (!source) continue;
    const permanent = rule.kind === "permanent";
    const draft = permanent && desired
      ? !installed.has(id) ? "Added" : !desired.has(id) ? "Removal" : undefined
      : undefined;
    rows.push({
      id,
      source,
      kind: permanent ? "permanent" : "block",
      origin: "Manual",
      destination: rule.dst,
      protocol: rule.class,
      ports: rule.ports || (rule.dport === "0" ? "any" : rule.dport),
      hits: optionalNumber(rule.hits ?? rule.packets ?? rule.pkts),
      pps: optionalNumber(rule.pps ?? rule.rate_pps),
      ttl: !permanent ? optionalNumber(rule.ttl_rem_s) : undefined,
      manual: rule,
      draft,
    });
  }

  for (const rule of active) {
    const source = rule.ip || rule.ipv6 || rule.mac;
    if (manualKinds.has(rule.kind) || !source) continue;
    rows.push({
      id: `dataplane|${ruleId(rule)}`,
      source,
      kind: "block",
      origin: "Dataplane",
      protocol: rule.class,
      hits: optionalNumber(rule.hits ?? rule.packets ?? rule.pkts),
      pps: optionalNumber(rule.pps ?? rule.rate_pps),
      ttl: optionalNumber(rule.ttl_rem_s),
    });
  }

  return rows.sort((a, b) => Number(a.kind === "probation") - Number(b.kind === "probation"));
}

export function unblockBody(row: ThreatRow) {
  if (row.kind !== "block") return null;
  if (row.origin === "v5") return { ip: row.source, class: "all" };
  const rule = row.manual;
  if (rule?.ipv6) return { ipv6: rule.ipv6 };
  if (rule?.dst && rule.ip) {
    return {
      ip: rule.ip,
      dst: rule.dst,
      protocol: rule.class,
      ...(rule.kind === "multi" ? { ports: rule.ports } : { dport: Number(rule.dport) || null }),
    };
  }
  if (!/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(row.source) ||
      !row.protocol || !["all", "tcp", "udp", "dns", "icmp"].includes(row.protocol)) return null;
  return { ip: row.source, class: row.protocol };
}

export function buildAddBlockCli(params: {
  blockMode: "ingress" | "source-v4" | "ipv6";
  kind: string;
  ip: string;
  dst: string;
  protocol: string;
  ports: string;
  ttl: number | string;
  sourceClass: string;
  ipv6: string;
  permanentLive: boolean;
}): string {
  const ttl = Number(params.ttl) > 0 ? String(Number(params.ttl)) : "60";
  if (params.blockMode === "ingress") {
    const src = params.ip.trim() || "any";
    const dst = params.dst.trim() || "<dst-cidr>";
    const proto = params.protocol || "tcp";
    const ports = proto === "icmp-echo" ? "any" : (params.ports.trim() || "any");
    if (params.kind === "permanent") {
      return `acl static-block add ${src} ${proto} ${dst} ${ports}`;
    }
    return `block add ${src} ${proto} ${dst} ${ports} ${ttl}`;
  }
  if (params.blockMode === "source-v4") {
    const src = params.ip.trim() || "<src-ipv4>";
    const cls = params.sourceClass || "all";
    return params.permanentLive
      ? `block v4-add ${src} ${cls} --permanent`
      : `block v4-add ${src} ${cls} ${ttl}`;
  }
  const v6 = params.ipv6.trim() || "<src-ipv6>";
  return params.permanentLive
    ? `block v6-add ${v6} --permanent`
    : `block v6-add ${v6} ${ttl}`;
}

export function buildThreatRowCli(row: ThreatRow): string[] {
  const cmds: string[] = [];
  const rule = row.manual;
  if (row.kind === "permanent" && rule?.ip) {
    cmds.push(`acl static-block delete ${ruleSelector(rule)}`);
  } else if (rule?.ipv6) {
    cmds.push(`block v6-del ${rule.ipv6}`);
  } else if (rule?.dst && rule.ip) {
    const ports = rule.ports || (rule.dport && rule.dport !== "0" ? rule.dport : "any");
    cmds.push(`block del ${rule.ip} ${rule.class || "tcp"} ${rule.dst} ${ports}`);
  } else if (row.kind === "block") {
    const cls = row.origin === "v5" ? "all" : (row.protocol || "all");
    cmds.push(`block v4-del ${row.source} ${cls}`);
  }
  cmds.push(row.origin === "v5" ? "inspect v5 sources" : "inspect blocks");
  return cmds;
}
