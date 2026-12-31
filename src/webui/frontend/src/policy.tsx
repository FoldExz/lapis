import { tr } from "./language";
import {
  ArrowRight, CheckCircle2, Lock, ListChecks, Pencil, Plus, RefreshCw, Search, Settings, Shield, Trash2, X,
} from "lucide-preact";
import type { ComponentChildren, VNode } from "preact";
import { useEffect, useMemo, useState, type StateUpdater , useRef } from "preact/hooks";
import {
  ApiError, buildCandidateEtag, field, fieldAny, parseTcpCpsRules, patchCandidate, policyDiff, request, vectors,
  type Config, type Service, type TcpCpsRule,
} from "./api";
import { isStrict, strictFlags } from "./command_center";
import type { Engine, Review } from "./dashboard";
import { DataTable, type DataTableColumn } from "./data_table";
import {
  Badge, Empty, EmptyState, Modal, Notice, PageHeader, Panel, SummaryCard, Tabs, useConfirm, useOperation,
  type SummaryCardItem,
} from "./ui";

export type PolicyDraft = { generation: string; edits: Record<string, string[]> };

const tabs = [
  "Protection",
  "Budgets",
  "TCP CPS",
  "Services",
  "Detection",
] as const;
const tabPaths = ["protection", "budgets", "tcp-cps", "services", "limits"] as const;
const routeAliases: Record<string, typeof tabPaths[number]> = {
  overview: "protection",
  thresholds: "budgets",
  v5: "limits",
  ml: "limits",
  detection: "limits",
  overload: "protection",
  network: "services",
};

type Option = [value: string, label: string];
type Control = {
  key: string;
  label: string;
  before: string[];
  current: string[];
  command: (values: string[]) => string;
  options?: Option[];
  toggle?: boolean;
  numeric?: boolean;
  plainNumber?: boolean;
  min?: number;
  max?: number;
  ipv4?: boolean;
  parts?: string[];
  allowEmpty?: boolean;
  emptyLabel?: string;
  unit?: string;
  adminOnly?: boolean;
  validate?: (values: string[]) => boolean;
  formatValue?: (values: string[]) => string;
};
type SlotSummary = {
  total: number;
  emptyText: string;
  isEmpty: (values: string[]) => boolean;
};
type Group = { id: string; title: string; subtitle?: string; controls: Control[]; slotSummary?: SlotSummary };

const flags = [
  ["challenge", "TCP challenge", "challenge"],
  ["udp_default_drop", "UDP default drop", "udp-defdrop"],
  ["unsupported_drop", "Drop unsupported IPv4", "drop-unsup"],
  ["strict_sockets", "Strict socket admission", "strict-sockets"],
  ["host_dnat", "Host DNAT", "host-dnat"],
  ["ipv6_guard_l4", "IPv6 transport guard", "ipv6-guard"],
  ["ipv6_multicast", "IPv6 multicast", "ipv6-multicast"],
] as const;

const guardBuckets = [
  ["arp-known", "arp_known", "Guard · ARP known"],
  ["dns-unmatched", "dns_unmatched", "Guard · DNS unmatched"],
  ["icmp-error", "icmp_error", "Guard · ICMP error"],
  ["icmp-unpaired", "icmp_unpaired", "Guard · ICMP unpaired"],
  ["ipv4-frag", "ipv4_frag", "Guard · IPv4 fragment"],
  ["challenge", "challenge", "Guard · TCP challenge"],
  ["probation-rl", "probation_rl", "Guard · Probation rate-limit"],
] as const;

const modes: Option[] = [["observe", "Observe"], ["enforce", "Enforce"]];
const maxUint = 4294967295;
const ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const isValidIpv4 = (value: string) => {
  const trimmed = value.trim();
  return ipv4.test(trimmed) && trimmed.split(".").every(part => Number(part) <= 255);
};
const NBOGON_ALLOW = 4;

function wireToCli(wireCmd: string): string {
  const trimmed = wireCmd.trim();
  if (!trimmed.startsWith("SET ")) return trimmed;
  const rest = trimmed.slice(4).trim();
  if (rest.startsWith("service add ")) return `net ${rest}`;
  if (rest.startsWith("service delete ")) return `net service del ${rest.slice("service delete ".length)}`;
  if (rest.startsWith("v5-mode ")) return `ddos detection-mode ${rest.slice("v5-mode ".length)}`;
  if (rest === "v5-rebaseline") return "ddos rebaseline";
  if (rest.startsWith("ttl v5-probation ")) return `ddos ttl micro-probation ${rest.slice("ttl v5-probation ".length)}`;
  if (rest.startsWith("ttl v5-block ")) return `ddos ttl micro-block ${rest.slice("ttl v5-block ".length)}`;
  if (rest.startsWith("ttl v5-ver-host ")) return `ddos ttl micro-ver-host ${rest.slice("ttl v5-ver-host ".length)}`;
  return `ddos ${rest}`;
}

function labelize(value: string) {
  return value.charAt(0).toUpperCase() + value.slice(1).replaceAll("-", " ");
}

function isRedacted(val: string): boolean {
  return val.trim().toLowerCase() === "[redacted]";
}

function isOverloadOff(values: string[]): boolean {
  const limit = (values[0] ?? "").trim().toLowerCase();
  return !limit || limit === "0" || limit === "off";
}

function valid(control: Control, values: string[]) {
  if (control.validate) return control.validate(values);
  return values.every(value => {
    if (value === "" && control.allowEmpty) return true;
    return control.options ? control.options.some(([option]) => value === option)
      : control.toggle ? value === "0" || value === "1"
      : control.ipv4 ? ipv4.test(value) && value.split(".").every(part => Number(part) <= 255)
      : !control.numeric || (/^\d+$/.test(value) && Number(value) >= (control.min ?? 0) && Number(value) <= (control.max ?? maxUint));
  });
}

function scalar(
  review: Review,
  key: string,
  label: string,
  command: string,
  spec: Partial<Control> = {},
  altKeys: string[] = [],
): Control {
  return {
    key,
    label,
    before: [fieldAny(review.running, key, ...altKeys)],
    current: [fieldAny(review.candidate, key, ...altKeys)],
    command: ([value]) => `SET ${command} ${value}`,
    ...spec,
  };
}

function flagValue(config: Config, key: string) {
  if (config.flags_parsed?.[key] !== undefined) return config.flags_parsed[key] ? "1" : "0";
  const top = field(config, key);
  return top === "1" || top === "0" ? top : "";
}

function formatNumericString(value: string): string {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return value;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) ? num.toLocaleString("en-US") : value;
}

function formatGcraValue(values: string[]): string {
  const rate = (values[0] ?? "").trim();
  const burst = (values[1] ?? "").trim();
  if (!rate && !burst) return tr("Default");
  if (rate === "0" && (burst === "0" || !burst)) return tr("Disabled");
  return `${formatNumericString(rate || "0")} / ${formatNumericString(burst || "0")}`;
}

function formatControlValue(control: Control, input: string[]) {
  if (control.formatValue) return control.formatValue(input);
  const emptyText = tr(control.emptyLabel ?? "Default");
  if (control.toggle) return input[0] === "1" ? tr("On") : input[0] === "0" ? tr("Off") : emptyText;
  if (control.options) {
    const match = control.options.find(([value]) => value === input[0]);
    return match ? tr(match[1]) : (input[0] || emptyText);
  }
  const formatted = input
    .filter(value => value !== undefined && value.trim() !== "")
    .map(value => (control.numeric && !control.plainNumber ? formatNumericString(value) : value));
  if (!formatted.length) return emptyText;
  const joined = formatted.join(" / ");
  if (!control.unit) return joined;
  return control.unit === "‰" ? `${joined}‰` : `${joined} ${control.unit}`;
}

function bucket(raw: string | undefined, reported?: string) {
  if (!raw) return ["", ""];
  const [period, tolerance] = raw.split(",").map(Number);
  if (!period) return ["0", "0"];
  return [reported || String(Math.round(1e9 / period)), String(1 + Math.round(tolerance / period))];
}

function protectionThresholdGroups(review: Review): Group[] {
  const fastPath = flags.map(([key, label, command]) => scalar(review, key, label, `flag ${command}`, {
    before: [flagValue(review.running, key)],
    current: [flagValue(review.candidate, key)],
    toggle: true,
    emptyLabel: "Default",
  }));
  const guardControls: Control[] = guardBuckets.map(([wireName, snakeName, label]) => ({
    key: `guard-${wireName}`,
    label,
    before: bucket(fieldAny(review.running, wireName, snakeName)),
    current: bucket(fieldAny(review.candidate, wireName, snakeName)),
    parts: ["Rate (pps)", "Burst (packets)"],
    numeric: true,
    min: 0,
    emptyLabel: "Default",
    formatValue: formatGcraValue,
    command: values => `SET gcra ${wireName} ${values.join(" ")}`,
  }));
  const reflControls: Control[] = Array.from({ length: 8 }, (_, idx) => {
    const k = `refl_${idx}`;
    return scalar(review, k, `Reflection port slot ${idx}`, `refl-port ${idx}`, {
      numeric: true,
      plainNumber: true,
      min: 0,
      max: 65535,
      emptyLabel: "Unset",
      formatValue: ([port]) => (!port || !port.trim() || Number(port) === 0 ? tr("Unset") : port.trim()),
    });
  });
  const normOverload = (cfg: Config): string[] => {
    const pps = field(cfg, "overload_pps");
    const factor = field(cfg, "sketch_factor");
    return isOverloadOff([pps, factor]) ? ["0", "0"] : [pps, factor];
  };
  return [
    {
      id: "protection-gates",
      title: "Protection modules",
      subtitle: "Global packet mode and fast-path enforcement flags",
      controls: [
        scalar(review, "mode", "Packet policy", "mode", {
          options: modes,
          adminOnly: true,
          emptyLabel: "Default",
        }),
        ...fastPath,
      ],
    },
    {
      id: "global-rate-controls",
      title: "Global rate controls",
      subtitle: "L3 scaling factors (permille ‰) and CPU overload sampling",
      controls: [
        ...["normal", "suspect", "attack"].map(level =>
          scalar(review, `l3_${level}`, `L3 scale · ${level}`, `l3-scale ${level}`, {
            numeric: true,
            max: 65535,
            unit: "‰",
            parts: ["Scale (‰, 1000 = 100%)"],
            emptyLabel: "1,000‰ (default)",
          })),
        {
          key: "overload",
          label: "CPU overload sampling",
          before: normOverload(review.running),
          current: normOverload(review.candidate),
          parts: ["Threshold (pps)", "Sampling factor"],
          numeric: true,
          min: 1,
          emptyLabel: "Off",
          validate: (values: string[]) => {
            if (isOverloadOff(values)) return true;
            const limit = (values[0] ?? "").trim();
            const factor = (values[1] ?? "").trim();
            return /^\d+$/.test(limit) && Number(limit) >= 1 && Number(limit) <= maxUint
              && /^\d+$/.test(factor) && Number(factor) >= 1 && Number(factor) <= maxUint;
          },
          formatValue: (values: string[]) => isOverloadOff(values)
            ? tr("Off")
            : `${formatNumericString(values[0])} pps / ${formatNumericString(values[1] || "1")}×`,
          command: (values: string[]) => isOverloadOff(values)
            ? "SET overload off"
            : `SET overload ${Number(values[0])} ${Number(values[1])}`,
        },
      ],
    },
    {
      id: "guard-gcra-buckets",
      title: "Protocol rate limiters",
      subtitle: "Control-plane and protocol anomaly rate limiters",
      controls: guardControls,
    },
    {
      id: "reflection-ports",
      title: "Reflection ports",
      subtitle: "Amplification reflection UDP port slots",
      controls: reflControls,
      slotSummary: {
        total: 8,
        emptyText: "No reflection ports configured (0 / 8 slots used)",
        isEmpty: ([port]) => !port || !port.trim() || Number(port) === 0,
      },
    },
  ];
}

function budgets(review: Review, vector: typeof vectors[number]): Group[] {
  const id = String(vectors.indexOf(vector));
  const before = review.running.classes.find(row => row.class === id || row.class === vector);
  const current = review.candidate.classes.find(row => row.class === id || row.class === vector);
  const scalars = [
    ["floor", "Detection floor (pps)", `floor ${vector}`],
    ["reserve", "Verified reserve (pps)", `reserve ${vector}`],
    ["hh_min", "Heavy hitter minimum (packets per window)", `hh ${vector} min`],
  ].map(([key, label, command]): Control => ({
    key: `${vector}-${key}`,
    label,
    before: [before?.[key] ?? ""],
    current: [current?.[key] ?? ""],
    command: ([value]) => `SET ${command} ${value}`,
    numeric: true,
    emptyLabel: "Default",
  }));
  const buckets = [["l1v", "l1v"], ["l1u", "l1u"], ["l2", "l2"], ["l3", "l3g"], ["l4", "l4g"]].map(([name, key]): Control => ({
    key: `${vector}-${key}`,
    label: `${name.toUpperCase()} bucket`,
    before: bucket(before?.[key], name === key ? undefined : before?.[name]),
    current: bucket(current?.[key], name === key ? undefined : current?.[name]),
    parts: ["Rate (pps)", "Burst (packets)"],
    numeric: true,
    emptyLabel: "Default",
    formatValue: formatGcraValue,
    command: values => `SET gcra ${name} ${vector} ${values.join(" ")}`,
  }));
  return [{
    id: `vector-${vector}`,
    title: `${vector.toUpperCase()} vector settings`,
    subtitle: "Per-protocol detection floor, verified reserve, and rate limiters",
    controls: [...scalars, ...buckets],
  }];
}

function zones(review: Review): Group[] {
  const ipSpecs: [string, string, string[]][] = [
    ["protected", "protected", []],
    ["gateway", "gateway", []],
    ["outside-net", "outside-net", ["outside_net"]],
    ["outside-mask", "outside-mask", ["outside_mask"]],
    ["inside-net", "inside-net", ["inside_net"]],
    ["inside-mask", "inside-mask", ["inside_mask"]],
  ];
  const allowSlots = Array.from({ length: NBOGON_ALLOW }, (_, idx) => {
    const k = `allow_${idx}`;
    const parsePair = (cfg: Config) => {
      const raw = field(cfg, k);
      if (!raw) return ["0.0.0.0", "0.0.0.0"];
      const [net = "0.0.0.0", mask = "0.0.0.0"] = raw.split(",");
      return [net, mask];
    };
    return {
      key: k,
      label: `Bogon allow slot ${idx}`,
      before: parsePair(review.running),
      current: parsePair(review.candidate),
      parts: ["Network IPv4", "Mask IPv4"],
      ipv4: true,
      emptyLabel: "Unset",
      command: ([net, mask]: string[]) => `SET allow ${idx} ${net} ${mask}`,
    } satisfies Control;
  });
  return [
    {
      id: "zone-addressing",
      title: "Zone addressing",
      subtitle: "Protected host, gateway, and inside/outside network prefixes",
      controls: ipSpecs.map(([key, wire, alts]) => scalar(review, key, labelize(key), `ip ${wire}`, {
        ipv4: true,
        adminOnly: key === "protected" || key === "gateway",
        emptyLabel: "Unset",
      }, alts)),
    },
    {
      id: "bogon-allowlist",
      title: "Bogon allowlist",
      subtitle: "Permitted RFC1918/bogon prefixes bypassing bogon drop",
      controls: allowSlots,
      slotSummary: {
        total: NBOGON_ALLOW,
        emptyText: `No bogon allowlist entries configured (0 / ${NBOGON_ALLOW} slots used)`,
        isEmpty: ([net, mask]) => (!net || net === "0.0.0.0") && (!mask || mask === "0.0.0.0"),
      },
    },
  ];
}

function mlAndLimitGroups(review: Review, engine?: Engine): Group[] {
  const fallbackV5Mode = (engine?.available ? engine.v5_mode : "") || review.status?.v5_mode || "";
  const fallbackMacroEngine = (engine?.available ? engine.macro_engine : "") || review.status?.macro_engine || "";
  const runV5Mode = fieldAny(review.running, "v5_mode");
  const candV5Mode = fieldAny(review.candidate, "v5_mode");
  const runMacro = fieldAny(review.running, "macro_engine");
  const candMacro = fieldAny(review.candidate, "macro_engine");
  return [
    {
      id: "v5-decision-engine",
      title: "Anomaly detection engine",
      subtitle: "Two-tier anomaly detector mode and state lifetimes",
      controls: [
        scalar(review, "v5_mode", "Decision mode", "v5-mode", {
          before: [runV5Mode || (!candV5Mode ? fallbackV5Mode : "")],
          current: [candV5Mode || (!runV5Mode ? fallbackV5Mode : "")],
          options: [["macro-only", "Macro only"], ["two-tier", "Two-tier"], ["shadow", "Shadow"]],
          emptyLabel: "Default",
        }),
        scalar(review, "macro_engine", "Macro engine", "macro-engine", {
          before: [runMacro || (!candMacro ? fallbackMacroEngine : "")],
          current: [candMacro || (!runMacro ? fallbackMacroEngine : "")],
          options: [["r-plus", "LAPIS R+"], ["hst", "HST"], ["loda", "LODA"]],
          emptyLabel: "Default",
        }),
        scalar(review, "blind_egress", "Blind egress", "flag blind-egress", {
          before: [flagValue(review.running, "blind_egress")],
          current: [flagValue(review.candidate, "blind_egress")],
          toggle: true,
          emptyLabel: "Off",
        }),
        scalar(review, "v5_probation_ttl", "Micro probation (s)", "ttl v5-probation", { numeric: true, min: 1, max: 86400, emptyLabel: "Default" }),
        scalar(review, "v5_block_ttl", "Block lifetime (s)", "ttl v5-block", { numeric: true, min: 1, max: 86400, emptyLabel: "Default" }),
        scalar(review, "v5_ver_host_ttl", "Verified host (s)", "ttl v5-ver-host", { numeric: true, min: 1, max: 86400, emptyLabel: "Default" }),
      ],
    },
    {
      id: "windows-and-lifetimes",
      title: "Windows and lifetimes",
      subtitle: "Decision window, escalation cadence, and state TTL limits",
      controls: [
        scalar(review, "window_ms", "Decision window (ms)", "window-ms", { numeric: true, min: 100, max: 60000, emptyLabel: "Default" }),
        scalar(review, "settle_ms", "Settle time (ms)", "settle-ms", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "ttl_ver", "Verified lifetime (s)", "ttl verified", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "block0", "Minimum block (s)", "ttl block-min", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "blockmax", "Maximum block (s)", "ttl block-max", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "probation", "Macro probation (s)", "ttl probation", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "flow_idle", "Idle flow (s)", "flow-idle", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "escalate", "Escalation windows", "escalate", { numeric: true, emptyLabel: "Default" }),
        scalar(review, "hh_mult", "Heavy hitter multiplier", "hh mult", { numeric: true, emptyLabel: "Default" }),
      ],
    },
  ];
}

const same = (a: string[], b: string[]) => a.length === b.length && a.every((value, i) => value === b[i]);

function useDeterministicCols(maxLayoutCols: 2 | 3): 1 | 2 | 3 {
  const compute = (): 1 | 2 | 3 => {
    if (typeof window === "undefined") return maxLayoutCols;
    const ws = document.getElementById("workspace");
    const w = ws ? ws.clientWidth : window.innerWidth;
    if (w < 760) return 1;
    if (maxLayoutCols === 3 && (w >= 1320 || window.innerWidth >= 1440)) return 3;
    return 2;
  };
  const [cols, setCols] = useState<1 | 2 | 3>(compute);
  useEffect(() => {
    const sync = () => {
      const next = compute();
      setCols(prev => (prev === next ? prev : next));
    };
    sync();
    const ws = document.getElementById("workspace");
    let ro: ResizeObserver | null = null;
    if (ws && typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(sync);
      ro.observe(ws);
    }
    window.addEventListener("resize", sync);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", sync);
    };
  }, [maxLayoutCols]);
  return cols;
}

function GroupSummaryGrid({
  groups,
  edits,
  canEdit,
  showDisabledEdit = false,
  disabledReason,
  onEditGroup,
  layout = "2col",
  toolbarLead,
  canonicalId,
}: {
  groups: Group[];
  edits: Record<string, string[]>;
  canEdit: boolean;
  showDisabledEdit?: boolean;
  disabledReason?: string;
  onEditGroup: (group: Group) => void;
  layout?: "2col" | "3col";
  toolbarLead?: ComponentChildren;
  canonicalId?: (group: Group) => string;
}) {
  if (!groups.length) {
    return <Panel title="Settings"><Empty>{tr("Settings unavailable on this daemon.")}</Empty></Panel>;
  }
  const gridClass = [
    "policy-groups-grid",
    groups.length >= 4 ? "policy-groups-4col" : "",
    groups.length === 1 ? "policy-groups-single" : "",
  ].filter(Boolean).join(" ");
  const buildCard = (group: Group) => {
        const localCount = group.controls.filter(c => edits[c.key] && !same(edits[c.key], c.current)).length;
        const stagedCount = group.controls.filter(c => !same(c.current, c.before)).length;
        const slotSummary = group.slotSummary;
        const usedSlotCount = slotSummary
          ? group.controls.filter(c => !slotSummary.isEmpty(edits[c.key] ?? c.current)).length
          : 0;
        const displayControls = slotSummary
          ? group.controls.filter(c => {
            const values = edits[c.key] ?? c.current;
            const isLocal = !same(values, c.current);
            const isStaged = !same(c.current, c.before);
            return !slotSummary.isEmpty(values) || isLocal || isStaged;
          })
          : group.controls;
        const items: SummaryCardItem[] = slotSummary && displayControls.length === 0
          ? [{
            label: "Status",
            value: <span class="muted">{tr(slotSummary.emptyText)}</span>,
          }]
          : displayControls.map(control => {
            const values = edits[control.key] ?? control.current;
            const isLocal = !same(values, control.current);
            const isStaged = !same(control.current, control.before);
            const display = formatControlValue(control, values);
            const effective = formatControlValue(control, control.before);
            return {
              label: control.label,
              mono: !control.toggle && !control.options,
              value: (
                <span id={`setting-${control.key}`} tabIndex={-1} class={`inline-flex flex-wrap items-center gap-1.5${(isLocal || isStaged) ? " policy-row-modified" : ""}`} title={(isLocal || isStaged) && effective !== display ? `${tr("Effective")}: ${effective}` : undefined}>
                  {(isLocal || isStaged) && <span class="diff-dot" aria-hidden="true" />}
                  {control.toggle ? (
                    <Badge tone={values[0] === "1" ? "green" : "gray"} dot>{display}</Badge>
                  ) : control.key === "overload" && isOverloadOff(values) ? (
                    <Badge tone="gray" dot>{display}</Badge>
                  ) : values.every(v => !v || !v.trim()) ? (
                    <span class="muted">{display}</span>
                  ) : (
                    <span>{display}</span>
                  )}
                  {control.adminOnly && (
                    <span class="badge admin-role-badge" data-tone="gray">{tr("Admin")}</span>
                  )}
                  {isLocal ? (
                    <Badge tone="amber">{tr("Edited")}</Badge>
                  ) : isStaged ? (
                    <Badge tone="amber">{tr("Staged")}</Badge>
                  ) : null}
                  {(isLocal || isStaged) && effective !== display && (
                    <span class="muted mono">({tr("Effective")}: {effective})</span>
                  )}
                </span>
              ),
            };
          });
        const statusBadge = localCount > 0 ? (
          <Badge tone="amber">{localCount} {tr("edited")}</Badge>
        ) : stagedCount > 0 ? (
          <Badge tone="amber">{stagedCount} {tr("staged")}</Badge>
        ) : null;
        const slotBadge = slotSummary && displayControls.length > 0 ? (
          <Badge tone="gray">{`${usedSlotCount} / ${slotSummary.total} ${tr("slots used")}`}</Badge>
        ) : null;
        const disabledEditBtn = !canEdit && showDisabledEdit ? (
          <button
            type="button"
            class="button summary-edit-btn"
            disabled
            title={disabledReason || undefined}
            aria-label={`${tr("Edit")} ${tr(group.title)}`}
          >
            <Settings size={13} aria-hidden="true" />
            <span>{tr("Edit")}</span>
          </button>
        ) : null;
        const resolvedId = canonicalId ? canonicalId(group) : group.id;
        const cardAction = slotBadge || statusBadge || disabledEditBtn ? (
          <span class="inline-flex items-center gap-1.5">
            {slotBadge}
            {statusBadge}
            {disabledEditBtn}
          </span>
        ) : null;
        void resolvedId;
        return {
          weight: items.length + 2,
          node: (
            <SummaryCard
              key={group.id}
              title={group.title}
              className="policy-summary-card"
              items={items}
              action={cardAction}
              onEdit={canEdit ? () => onEditGroup(group) : undefined}
              editLabel="Edit"
            />
          ),
        };
      };
  const cols = useDeterministicCols(layout === "3col" ? 3 : 2);
  const effectiveCols = Math.max(1, Math.min(cols, groups.length));
  const built = groups.map(buildCard);
  const buckets: { weight: number; nodes: VNode[] }[] = Array.from(
    { length: effectiveCols },
    () => ({ weight: 0, nodes: [] }),
  );
  for (const entry of built) {
    let best = 0;
    for (let i = 1; i < buckets.length; i++) {
      if (buckets[i].weight < buckets[best].weight) best = i;
    }
    buckets[best].nodes.push(entry.node);
    buckets[best].weight += entry.weight;
  }
  void gridClass;
  return (
    <>
      {toolbarLead && <div class="policy-lead-row">{toolbarLead}</div>}
      <div class="policy-masonry-grid" data-cols={String(effectiveCols)}>
        {buckets.map((bucket, idx) => (
          <div key={idx} class="policy-masonry-col">
            {bucket.nodes}
          </div>
        ))}
      </div>
    </>
  );
}

function GroupEditorDrawer({
  group,
  edits,
  editable,
  isAdmin,
  editBlockedReason,
  exceedsBudget,
  onChange,
  onDiscardGroup,
  onStageGroup,
  onClose,
}: {
  group: Group;
  edits: Record<string, string[]>;
  editable: boolean;
  isAdmin: boolean;
  editBlockedReason?: string;
  exceedsBudget: string[];
  onChange: (control: Control, values: string[]) => void;
  onDiscardGroup: (group: Group) => void;
  onStageGroup: (group: Group) => void;
  onClose: () => void;
}) {
  const modifiedControls = group.controls.filter(c => edits[c.key] && !same(edits[c.key], c.current));
  const invalidControl = modifiedControls.some(c => !valid(c, edits[c.key]));
  const vectorBudgetError = group.id.startsWith("vector-") && exceedsBudget.includes(group.id.slice("vector-".length));
  const cliCommands = modifiedControls.map(c => wireToCli(c.command(edits[c.key])));
  const stagedGroupCli = group.controls
    .filter(c => !same(c.current, c.before))
    .map(c => wireToCli(c.command(c.current)));

  return (
    <Modal
      drawer
      title={`${tr("Edit")} · ${tr(group.title)}`}
      description={group.subtitle ? tr(group.subtitle) : undefined}
      onClose={onClose}
      footer={
        <>
          <button type="button" class="button" onClick={onClose}>{tr("Close")}</button>
          {modifiedControls.length > 0 && (
            <button type="button" class="button danger" onClick={() => onDiscardGroup(group)}>
              {tr("Discard group edits")}
            </button>
          )}
          <button
            type="button"
            class="button primary"
            disabled={!editable || modifiedControls.length === 0 || modifiedControls.length > 40 || invalidControl || vectorBudgetError}
            onClick={() => onStageGroup(group)}
          >
            {tr("Stage to Candidate")}
          </button>
        </>
      }
    >
      {!editable && editBlockedReason && (
        <p class="notice" data-tone="amber" role="status">{editBlockedReason}</p>
      )}
      {vectorBudgetError && (
        <p class="notice" data-tone="amber" role="alert">
          {tr("L3 rate plus reserve must fit within L4 for") + " "}{group.id.slice("vector-".length).toUpperCase()}.
        </p>
      )}
      {invalidControl && (
        <p class="notice" data-tone="red" role="alert">
          {tr("One or more fields contain an invalid value. Correct highlighted inputs before staging.")}
        </p>
      )}
      <div class="form-stack">
        {group.controls.map(control => {
          const values = edits[control.key] ?? control.current;
          const isLocal = !same(values, control.current);
          const isStaged = !same(control.current, control.before);
          const isInvalid = isLocal && !valid(control, values);
          const adminBlocked = Boolean(control.adminOnly && !isAdmin);
          const inputDisabled = !editable || adminBlocked;
          const disabledTip = adminBlocked
            ? tr("Admin role required to modify this setting.")
            : (!editable ? editBlockedReason || undefined : undefined);
          return (
            <div key={control.key} class="panel panel-compact">
              <div class="panel-body form-stack">
                <div class="flex items-center justify-between gap-2">
                  <span class="inline-flex items-center gap-1.5">
                    <strong>{tr(control.label)}</strong>
                    {control.adminOnly && (
                      <span class="badge admin-role-badge" data-tone="gray">{tr("Admin")}</span>
                    )}
                  </span>
                  <span class="inline-flex items-center gap-1.5">
                    <span class="muted mono">{tr("Effective")}: {formatControlValue(control, control.before)}</span>
                    {isLocal ? (
                      <Badge tone="amber">{tr("Edited")}</Badge>
                    ) : isStaged ? (
                      <Badge tone="amber">{tr("Staged")}</Badge>
                    ) : null}
                  </span>
                </div>
                {control.toggle ? (
                  <button
                    type="button"
                    class="switch"
                    role="switch"
                    aria-label={control.label}
                    aria-checked={values[0] === "1"}
                    disabled={inputDisabled}
                    title={disabledTip}
                    onClick={() => onChange(control, [values[0] === "1" ? "0" : "1"])}
                  >
                    <span aria-hidden="true" />
                    <b>{values[0] === "1" ? tr("On") : tr("Off")}</b>
                  </button>
                ) : control.options ? (
                  <select
                    aria-label={control.label}
                    value={values[0]}
                    disabled={inputDisabled}
                    title={disabledTip}
                    onChange={event => onChange(control, [event.currentTarget.value])}
                  >
                    {!control.options.some(([value]) => value === values[0]) && <option value="">{tr("Unset")}</option>}
                    {control.options.map(([value, label]) => <option value={value} key={value}>{tr(label)}</option>)}
                  </select>
                ) : control.key === "overload" ? (
                  <div class="form-stack">
                    <button
                      type="button"
                      class="switch"
                      role="switch"
                      aria-label={`${control.label} mode`}
                      aria-checked={!isOverloadOff(values)}
                      disabled={inputDisabled}
                      title={disabledTip}
                      onClick={() => {
                        if (isOverloadOff(values)) {
                          const defaultPps = Number(control.current[0]) > 0 ? control.current[0] : "100000";
                          const defaultFactor = Number(control.current[1]) > 0 ? control.current[1] : "4";
                          onChange(control, [defaultPps, defaultFactor]);
                        } else {
                          onChange(control, ["0", "0"]);
                        }
                      }}
                    >
                      <span aria-hidden="true" />
                      <b>{isOverloadOff(values) ? tr("Off") : tr("Enabled")}</b>
                    </button>
                    {!isOverloadOff(values) && (
                      <div class="field-pair">
                        {values.map((value, index) => (
                          <label key={index}>
                            {control.parts && <span>{tr(control.parts[index])}</span>}
                            <input
                              type="number"
                              value={value}
                              placeholder={index === 0 ? "100000" : "4"}
                              aria-label={control.parts ? `${control.label} · ${control.parts[index]}` : control.label}
                              min={1}
                              max={maxUint}
                              aria-invalid={isInvalid}
                              disabled={inputDisabled}
                              title={disabledTip}
                              onInput={event => onChange(control, values.map((previous, i) => i === index ? event.currentTarget.value : previous))}
                            />
                          </label>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  <div class="field-pair">
                    {values.map((value, index) => (
                      <label key={index}>
                        {control.parts && <span>{tr(control.parts[index])}</span>}
                        <input
                          type={control.numeric ? "number" : "text"}
                          value={value}
                          placeholder={value === "" ? tr(control.emptyLabel ?? "Default") : undefined}
                          aria-label={control.parts ? `${control.label} · ${control.parts[index]}` : control.label}
                          min={control.numeric ? control.min ?? 0 : undefined}
                          max={control.numeric ? control.max ?? maxUint : undefined}
                          aria-invalid={isInvalid}
                          disabled={inputDisabled}
                          title={disabledTip}
                          onInput={event => onChange(control, values.map((previous, i) => i === index ? event.currentTarget.value : previous))}
                        />
                      </label>
                    ))}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </Modal>
  );
}

const serviceKey = (service: Service) => [service.ip, service.port, service.proto].join(" ");

type ServiceRow = {
  key: string;
  ip: string;
  port: string;
  proto: string;
  runningRole: string;
  candidateRole: string;
  changed: boolean;
  canDelete: boolean;
};

function ServiceTable({ review, editable, disabledReason, action }: {
  review: Review;
  editable: boolean;
  disabledReason?: string;
  action: (commands: string[]) => void;
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [svcIp, setSvcIp] = useState("");
  const [svcPort, setSvcPort] = useState("");
  const [svcProto, setSvcProto] = useState("tcp");
  const [svcRole, setSvcRole] = useState("server");

  const rows = useMemo<ServiceRow[]>(() => {
    const before = new Map(review.running_services.map(service => [serviceKey(service), service]));
    const after = new Map(review.candidate_services.map(service => [serviceKey(service), service]));
    const allKeys = [...new Set([...before.keys(), ...after.keys()])];
    return allKeys.map(key => {
      const running = before.get(key);
      const candidate = after.get(key);
      const row = (candidate ?? running)!;
      return {
        key,
        ip: row.ip,
        port: row.port,
        proto: row.proto,
        runningRole: running?.role ?? "",
        candidateRole: candidate?.role ?? "",
        changed: running?.role !== candidate?.role,
        canDelete: Boolean(candidate),
      };
    });
  }, [review.running_services, review.candidate_services]);

  const columns = useMemo<DataTableColumn<ServiceRow>[]>(() => [
    { key: "ip", label: "IPv4", className: "mono", copyValue: r => r.ip, sortValue: r => r.ip },
    { key: "port", label: "Port", className: "mono", sortValue: r => Number(r.port) || 0 },
    { key: "proto", label: "Transport", render: r => r.proto.toUpperCase(), sortValue: r => r.proto },
    { key: "runningRole", label: "Effective role", render: r => r.runningRole || <span class="muted">{tr("Unset")}</span>, sortValue: r => r.runningRole },
    {
      key: "candidateRole",
      label: "Candidate role",
      render: r => (
        <span class="inline-flex items-center gap-1.5">
          <span>{r.candidateRole || <span class="muted">{tr("Removed")}</span>}</span>
          {r.changed && <Badge tone="amber">{tr("Staged")}</Badge>}
        </span>
      ),
      sortValue: r => r.candidateRole,
    },
    ...(editable || disabledReason ? [{
      key: "action",
      label: "Action",
      sortable: false,
      align: "right" as const,
      render: (r: ServiceRow) => r.canDelete ? (
        <button
          type="button"
          class="icon-button"
          disabled={!editable}
          title={!editable ? disabledReason : tr("Remove")}
          aria-label={`Stage removal of ${r.key}`}
          onClick={() => action([`SET service delete ${r.key}`])}
        >
          <Trash2 size={14} />
        </button>
      ) : null,
    }] : []),
  ], [editable, disabledReason, action]);

  const previewCli = svcIp.trim() && svcPort.trim()
    ? `net service add ${svcIp.trim()} ${svcPort.trim()} ${svcProto} ${svcRole}`
    : "";

  const ipValid = isValidIpv4(svcIp);
  const portNum = Number(svcPort);
  const portValid = /^\d+$/.test(svcPort.trim()) && portNum >= 1 && portNum <= 65535;
  const canSubmit = editable && ipValid && portValid;

  function submitService() {
    if (!canSubmit) return;
    action([`SET service add ${svcIp.trim()} ${portNum} ${svcProto} ${svcRole}`]);
    setSvcIp("");
    setSvcPort("");
    setDrawerOpen(false);
  }

  return (
    <Panel
      title={tr("Service endpoints")}
      icon={<ListChecks size={15} />}
      action={(
        <div class="inline-actions">
          <a href="#network/probes" class="button sm">{tr("Active probes")}</a>
          <button
            type="button"
            class="button primary sm"
            disabled={!editable}
            title={!editable ? disabledReason : undefined}
            onClick={() => setDrawerOpen(true)}
          >
            <Plus size={13} aria-hidden="true" />
            {tr("Add endpoint")}
          </button>
        </div>
      )}
    >
      <DataTable
        rows={rows}
        columns={columns}
        rowKey={r => r.key}
        compact
        searchable={rows.length > 0}
        searchKeys={["ip", "port", "proto", "runningRole", "candidateRole"]}
        searchPlaceholder="Search service IP, port, or proto..."
        defaultPageSize={10}
        pageSizeOptions={[10, 25, 50]}
        emptyText="No configured service endpoints"
        empty={rows.length === 0 ? (
          <EmptyState
            illustration="network-probe"
            title="No protected service endpoints"
            description="Register protected IPv4 service ports so XDP budgets, TCP CPS limits, and active probes track them."
            primaryAction={{
              label: "+ Add endpoint",
              variant: "primary",
              disabled: !editable,
              title: !editable ? disabledReason : undefined,
              onClick: () => setDrawerOpen(true),
            }}
          />
        ) : undefined}
      />
      {drawerOpen && editable && (
        <Modal
          drawer
          title={tr("Add service endpoint")}
          description={tr("Stages a protected service endpoint into the candidate draft.")}
          onClose={() => setDrawerOpen(false)}
          footer={
            <>
              <button type="button" class="button" onClick={() => setDrawerOpen(false)}>{tr("Cancel")}</button>
              <button type="button" class="button primary" disabled={!canSubmit} onClick={submitService}>
                <Plus size={14} />
                {tr("Stage endpoint")}
              </button>
            </>
          }
        >
          <form
            class="form-stack"
            onSubmit={event => {
              event.preventDefault();
              submitService();
            }}
          >
            <label>
              IPv4
              <input
                name="ip"
                required
                maxLength={15}
                pattern="[0-9.]{7,15}"
                placeholder="192.0.2.10"
                value={svcIp}
                aria-invalid={svcIp.trim() !== "" && !ipValid}
                onInput={e => setSvcIp((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Port")}
              <input
                name="port"
                type="number"
                min={1}
                max={65535}
                required
                placeholder="443"
                value={svcPort}
                aria-invalid={svcPort.trim() !== "" && !portValid}
                onInput={e => setSvcPort((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Transport")}
              <select
                name="protocol"
                value={svcProto}
                onChange={e => setSvcProto((e.currentTarget as HTMLSelectElement).value)}
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
            <label>
              {tr("Role")}
              <select
                name="role"
                value={svcRole}
                onChange={e => setSvcRole((e.currentTarget as HTMLSelectElement).value)}
              >
                <option value="server">{tr("Server")}</option>
                <option value="client">{tr("Client")}</option>
                <option value="both">{tr("Both")}</option>
                <option value="one-way">{tr("One-way")}</option>
              </select>
            </label>
          </form>
        </Modal>
      )}
    </Panel>
  );
}

function isUnsetMgmtIp(value: string): boolean {
  const s = value.trim();
  return !s || s === "-" || s === "—" || s === "0" || s === "0.0.0.0";
}

function isUnsetMgmtPort(value: string): boolean {
  const s = value.trim();
  return !s || s === "-" || s === "—" || Number(s) === 0;
}

function ManagementPanel({ review, editable, isAdmin, disabledReason, action }: {
  review: Review;
  editable: boolean;
  isAdmin: boolean;
  disabledReason?: string;
  action: (commands: string[]) => void;
}) {
  const runSrc = field(review.running, "mgmt_src");
  const runDst = field(review.running, "mgmt_dst");
  const runPort = field(review.running, "mgmt_port");
  const candSrc = field(review.candidate, "mgmt_src");
  const candDst = field(review.candidate, "mgmt_dst");
  const candPort = field(review.candidate, "mgmt_port");
  const [runRate, runBurst] = bucket(field(review.running, "mgmt_gcra"));
  const [candRate, candBurst] = bucket(field(review.candidate, "mgmt_gcra"));
  const runConfigured = !isUnsetMgmtIp(runSrc) && !isUnsetMgmtIp(runDst) && !isUnsetMgmtPort(runPort);
  const candConfigured = !isUnsetMgmtIp(candSrc) && !isUnsetMgmtIp(candDst) && !isUnsetMgmtPort(candPort);
  const canEditMgmt = editable && isAdmin;

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [port, setPort] = useState("22");
  const [pps, setPps] = useState("1000");
  const [burst, setBurst] = useState("2000");

  function openEditor() {
    setSrc(candConfigured && !isRedacted(candSrc) ? candSrc : "");
    setDst(candConfigured && !isRedacted(candDst) ? candDst : "");
    setPort(candConfigured && Number(candPort) ? String(Number(candPort)) : "22");
    setPps(String(Number(candRate) || 1000));
    setBurst(String(Number(candBurst) || 2000));
    setDrawerOpen(true);
  }

  const changed = runConfigured !== candConfigured
    || (runConfigured && (
      runSrc !== candSrc
      || runDst !== candDst
      || runPort !== candPort
      || runRate !== candRate
      || runBurst !== candBurst
    ));
  const mgmtBlockedReason = !isAdmin
    ? tr("Admin role is required to view or modify the management bypass reserve.")
    : (!editable ? (disabledReason || tr("Editing is currently unavailable.")) : "");

  const items: SummaryCardItem[] = [
    {
      label: "Effective",
      mono: runConfigured,
      value: runConfigured
        ? `${runSrc} → ${runDst}:${runPort} (${formatNumericString(runRate || "0")} pps / ${formatNumericString(runBurst || "0")} burst)`
        : <span class="muted">{tr("Not configured")}</span>,
    },
    {
      label: "Candidate",
      mono: candConfigured,
      value: (
        <span class="inline-flex flex-wrap items-center gap-1.5">
          {candConfigured ? (
            <span>
              {`${candSrc} → ${candDst}:${candPort} (${formatNumericString(candRate || "0")} pps / ${formatNumericString(candBurst || "0")} burst)`}
            </span>
          ) : (
            <span class="muted">{tr("Not configured")}</span>
          )}
          {changed && <Badge tone="amber">{tr("Staged")}</Badge>}
        </span>
      ),
    },
  ];
  if (!canEditMgmt && !isAdmin) {
    items.push({
      label: "Access",
      value: <span class="muted">{tr("Admin role is required to view or modify the management bypass reserve.")}</span>,
    });
  }

  const srcValid = isValidIpv4(src);
  const dstValid = isValidIpv4(dst);
  const portNum = Number(port);
  const ppsNum = Number(pps);
  const burstNum = Number(burst);
  const canSubmitMgmt = canEditMgmt
    && srcValid
    && dstValid
    && /^\d+$/.test(port.trim()) && portNum >= 1 && portNum <= 65535
    && /^\d+$/.test(pps.trim()) && ppsNum >= 1
    && /^\d+$/.test(burst.trim()) && burstNum >= 1;

  const previewCli = src.trim() && dst.trim() && port.trim() && pps.trim() && burst.trim()
    ? `ddos management ${src.trim()} ${dst.trim()} ${port.trim()} ${pps.trim()} ${burst.trim()}`
    : "";

  return (
    <>
      <div class="policy-services-side">
        <SummaryCard
          title={tr("Management reserve")}
          items={items}
          action={(
            <span class="inline-flex items-center gap-1.5">
              <Badge tone={isAdmin ? "blue" : "gray"} className="admin-role-badge">{tr("Admin")}</Badge>
              {!canEditMgmt && (
                <button
                  type="button"
                  class="button summary-edit-btn"
                  disabled
                  title={mgmtBlockedReason || undefined}
                  aria-label={tr("Edit management access")}
                >
                  <Pencil size={13} aria-hidden="true" />
                  <span>{tr("Edit")}</span>
                </button>
              )}
            </span>
          )}
          onEdit={canEditMgmt ? openEditor : undefined}
          editLabel="Edit"
        />
      </div>
      {drawerOpen && canEditMgmt && (
        <Modal
          drawer
          title={tr("Edit management reserve")}
          description={tr("Updates the in-kernel management bypass reserve in the candidate draft (Admin).")}
          onClose={() => setDrawerOpen(false)}
          footer={
            <>
              <button type="button" class="button" onClick={() => setDrawerOpen(false)}>{tr("Cancel")}</button>
              <button
                type="button"
                class="button danger"
                disabled={!candConfigured}
                title={!candConfigured ? tr("Management reserve is already not configured.") : undefined}
                onClick={() => {
                  action(["SET management off"]);
                  setDrawerOpen(false);
                }}
              >
                {tr("Disable")}
              </button>
              <button
                type="submit"
                form="mgmt-reserve-form"
                class="button primary"
                disabled={!canSubmitMgmt}
              >
                <Shield size={14} />
                {tr("Stage management")}
              </button>
            </>
          }
        >
          <form
            id="mgmt-reserve-form"
            class="form-stack"
            onSubmit={event => {
              event.preventDefault();
              if (!canSubmitMgmt) return;
              action([`SET management ${src.trim()} ${dst.trim()} ${portNum} ${ppsNum} ${burstNum}`]);
              setDrawerOpen(false);
            }}
          >
            <label>
              {tr("Source IPv4")}
              <input
                name="src"
                required
                maxLength={15}
                pattern="[0-9.]{7,15}"
                placeholder="192.0.2.5"
                value={src}
                aria-invalid={src.trim() !== "" && !srcValid}
                onInput={e => setSrc((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Destination IPv4")}
              <input
                name="dst"
                required
                maxLength={15}
                pattern="[0-9.]{7,15}"
                placeholder="192.0.2.10"
                value={dst}
                aria-invalid={dst.trim() !== "" && !dstValid}
                onInput={e => setDst((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Port")}
              <input
                name="port"
                type="number"
                min={1}
                max={65535}
                required
                value={port}
                onInput={e => setPort((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Rate (pps)")}
              <input
                name="pps"
                type="number"
                min={1}
                required
                value={pps}
                onInput={e => setPps((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Burst")}
              <input
                name="burst"
                type="number"
                min={1}
                required
                value={burst}
                onInput={e => setBurst((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
          </form>
        </Modal>
      )}
    </>
  );
}

const tcpCpsKey = (rule: TcpCpsRule) => `${rule.dst}:${rule.port}`;

type TcpCpsRow = {
  key: string;
  dst: string;
  port: string;
  rawRate: string;
  rawBurst: string;
  effective: string;
  candidate: string;
  changed: boolean;
  canDelete: boolean;
};

function TcpCpsTable({ review, editable, disabledReason, action }: {
  review: Review;
  editable: boolean;
  disabledReason?: string;
  action: (commands: string[]) => void;
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [cpsDst, setCpsDst] = useState("");
  const [cpsPort, setCpsPort] = useState("");
  const [cpsRate, setCpsRate] = useState("");
  const [cpsBurst, setCpsBurst] = useState("");

  function openAddDrawer() {
    setEditingKey(null);
    setCpsDst("");
    setCpsPort("");
    setCpsRate("");
    setCpsBurst("");
    setDrawerOpen(true);
  }

  function openEditDrawer(row: TcpCpsRow) {
    setEditingKey(row.key);
    setCpsDst(row.dst);
    setCpsPort(row.port);
    setCpsRate(row.rawRate);
    setCpsBurst(row.rawBurst);
    setDrawerOpen(true);
  }

  const rows = useMemo<TcpCpsRow[]>(() => {
    const runningRules = new Map(parseTcpCpsRules(review.running).map(rule => [tcpCpsKey(rule), rule]));
    const candidateRules = new Map(parseTcpCpsRules(review.candidate).map(rule => [tcpCpsKey(rule), rule]));
    const allKeys = [...new Set([...runningRules.keys(), ...candidateRules.keys()])];
    return allKeys.map(key => {
      const runRule = runningRules.get(key);
      const candRule = candidateRules.get(key);
      const row = (candRule ?? runRule)!;
      return {
        key,
        dst: String(row.dst),
        port: String(row.port),
        rawRate: String(row.rate ?? ""),
        rawBurst: String(row.burst ?? ""),
        effective: runRule ? `${formatNumericString(String(runRule.rate))} / ${formatNumericString(String(runRule.burst))}` : "",
        candidate: candRule ? `${formatNumericString(String(candRule.rate))} / ${formatNumericString(String(candRule.burst))}` : "",
        changed: `${runRule?.rate}/${runRule?.burst}` !== `${candRule?.rate}/${candRule?.burst}`,
        canDelete: Boolean(candRule),
      };
    });
  }, [review.running, review.candidate]);

  const columns = useMemo<DataTableColumn<TcpCpsRow>[]>(() => [
    { key: "dst", label: "Destination", className: "mono", copyValue: r => r.dst, sortValue: r => r.dst },
    { key: "port", label: "Port", className: "mono", sortValue: r => Number(r.port) || 0 },
    {
      key: "effective",
      label: "Effective (cps / burst)",
      className: "mono",
      render: r => r.effective || <span class="muted">{tr("Unset")}</span>,
      sortValue: r => r.effective,
    },
    {
      key: "candidate",
      label: "Candidate (cps / burst)",
      className: "mono",
      render: r => (
        <span class="inline-flex items-center gap-1.5">
          <span>{r.candidate || <span class="muted">{tr("Disabled")}</span>}</span>
          {r.changed && <Badge tone="amber">{tr("Staged")}</Badge>}
        </span>
      ),
      sortValue: r => r.candidate,
    },
    ...(editable || disabledReason ? [{
      key: "action",
      label: "Action",
      sortable: false,
      align: "right" as const,
      render: (r: TcpCpsRow) => (
        <span class="inline-flex items-center gap-1">
          <button
            type="button"
            class="icon-button"
            disabled={!editable}
            aria-label={`Edit TCP CPS rule ${r.key}`}
            title={!editable ? disabledReason : tr("Edit")}
            onClick={() => openEditDrawer(r)}
          >
            <Pencil size={14} />
          </button>
          {r.canDelete && (
            <button
              type="button"
              class="icon-button"
              disabled={!editable}
              aria-label={`Remove TCP CPS rule ${r.key}`}
              title={!editable ? disabledReason : tr("Disable")}
              onClick={() => action([`SET tcp-cps ${r.dst} ${r.port} off`])}
            >
              <Trash2 size={14} />
            </button>
          )}
        </span>
      ),
    }] : []),
  ], [editable, disabledReason, action]);

  const previewCli = cpsDst.trim() && cpsPort.trim() && cpsRate.trim() && cpsBurst.trim()
    ? `ddos tcp-cps ${cpsDst.trim()} ${cpsPort.trim()} ${cpsRate.trim()} ${cpsBurst.trim()}`
    : "";

  const dstValid = ipv4.test(cpsDst.trim()) && cpsDst.trim().split(".").every(part => Number(part) <= 255);
  const portNum = Number(cpsPort);
  const rateNum = Number(cpsRate);
  const burstNum = Number(cpsBurst);
  const canSubmit = editable
    && dstValid
    && /^\d+$/.test(cpsPort.trim()) && portNum >= 1 && portNum <= 65535
    && /^\d+$/.test(cpsRate.trim()) && rateNum >= 1
    && /^\d+$/.test(cpsBurst.trim()) && burstNum >= 1;

  function submitRule() {
    if (!canSubmit) return;
    action([`SET tcp-cps ${cpsDst.trim()} ${portNum} ${rateNum} ${burstNum}`]);
    setEditingKey(null);
    setCpsDst("");
    setCpsPort("");
    setCpsRate("");
    setCpsBurst("");
    setDrawerOpen(false);
  }

  return (
    <Panel
      title={tr("TCP CPS rules")}
      icon={<ListChecks size={15} />}
      action={(
        <button
          type="button"
          class="button primary sm"
          disabled={!editable}
          title={!editable ? disabledReason : undefined}
          onClick={openAddDrawer}
        >
          <Plus size={13} aria-hidden="true" />
          {tr("Add TCP CPS Rule")}
        </button>
      )}
    >
      {rows.length === 0 ? (
        <EmptyState
          variant="neutral"
          title="No TCP CPS rules configured"
          description="Add per-port TCP connection-rate limits to constrain SYN/connection floods."
          primaryAction={editable || disabledReason ? {
            label: "+ Add TCP CPS Rule",
            onClick: openAddDrawer,
            variant: "primary",
            disabled: !editable,
            title: !editable ? disabledReason : undefined,
          } : undefined}
        />
      ) : (
        <DataTable
          rows={rows}
          columns={columns}
          rowKey={r => r.key}
          compact
          searchable
          searchKeys={["dst", "port", "effective", "candidate"]}
          searchPlaceholder="Search TCP CPS destination or port"
          defaultPageSize={10}
          pageSizeOptions={[10, 25, 50]}
          emptyText="No TCP CPS rules configured"
        />
      )}
      {drawerOpen && editable && (
        <Modal
          drawer
          title={editingKey ? tr("Edit TCP CPS rule") : tr("Add TCP CPS rule")}
          description={tr("Stages a per-destination TCP connections-per-second limit in the candidate draft.")}
          onClose={() => setDrawerOpen(false)}
          footer={
            <>
              <button type="button" class="button" onClick={() => setDrawerOpen(false)}>{tr("Cancel")}</button>
              <button type="button" class="button primary" disabled={!canSubmit} onClick={submitRule}>
                {editingKey ? <Pencil size={14} /> : <Plus size={14} />}
                {tr("Stage TCP CPS")}
              </button>
            </>
          }
        >
          <form
            class="form-stack"
            onSubmit={event => {
              event.preventDefault();
              submitRule();
            }}
          >
            <label>
              {tr("Destination IPv4")}
              <input
                name="dst"
                required
                readOnly={Boolean(editingKey)}
                maxLength={15}
                pattern="[0-9.]{7,15}"
                placeholder="192.0.2.10"
                value={cpsDst}
                aria-invalid={cpsDst.trim() !== "" && !dstValid}
                onInput={e => setCpsDst((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Port")}
              <input
                name="port"
                type="number"
                min={1}
                max={65535}
                required
                readOnly={Boolean(editingKey)}
                placeholder="443"
                value={cpsPort}
                onInput={e => setCpsPort((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Rate (cps)")}
              <input
                name="cps"
                type="number"
                min={1}
                required
                placeholder="500"
                value={cpsRate}
                onInput={e => setCpsRate((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
            <label>
              {tr("Burst")}
              <input
                name="burst"
                type="number"
                min={1}
                required
                placeholder="1000"
                value={cpsBurst}
                onInput={e => setCpsBurst((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
          </form>
        </Modal>
      )}
    </Panel>
  );
}

export function PolicyPage({
  route, review, etag, loading, error, readAt, engine, operator, isAdmin, locked, onChange, draft, setDraft,
}: {
  route: string[];
  review: Review | null;
  etag: string | null;
  loading: boolean;
  error: string;
  readAt: number | null;
  engine?: Engine;
  operator: boolean;
  isAdmin: boolean;
  locked: boolean;
  onChange: () => void;
  draft: PolicyDraft;
  setDraft: (update: StateUpdater<PolicyDraft>) => void;
}) {
  const resolvedSlug = routeAliases[route[0] ?? ""] ?? (route[0] as typeof tabPaths[number]);
  const tabIndex = Math.max(0, tabPaths.indexOf(resolvedSlug));
  const deepLinkVector = vectors.find(name => route[1] === name || route[1]?.startsWith(name + "-")) ?? null;
  const { edits, generation: editGeneration } = draft;
  const [retained, setRetained] = useState<{ generation: string; keys: string[] }>({ generation: "", keys: [] });
  const [conflictNotice, setConflictNotice] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [validatedGen, setValidatedGen] = useState("");
  const actions = useOperation(onChange);

  useEffect(() => {
    if (tabIndex !== 1 || !deepLinkVector) return;
    const el = document.querySelector(`[data-card-id="vector-${deepLinkVector}"]`) as HTMLElement | null;
    if (el) el.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [tabIndex, deepLinkVector]);
  const { confirm, dialog } = useConfirm(review?.status?.instance_id);

  const protectionGroups = useMemo<Group[]>(() => (review ? protectionThresholdGroups(review) : []), [review]);
  const allVectorBudgets = useMemo<Record<typeof vectors[number], Group[]>>(() => {
    if (!review) return { arp: [], icmp: [], tcp: [], udp: [], dns: [] };
    return {
      arp: budgets(review, "arp"),
      icmp: budgets(review, "icmp"),
      tcp: budgets(review, "tcp"),
      udp: budgets(review, "udp"),
      dns: budgets(review, "dns"),
    };
  }, [review]);
  const zoneGroups = useMemo<Group[]>(() => (review ? zones(review) : []), [review]);
  const mlLimitGroups = useMemo<Group[]>(() => (review ? mlAndLimitGroups(review, engine) : []), [review, engine]);

  const allGroups = useMemo<Group[]>(
    () => [
      ...protectionGroups,
      ...vectors.flatMap(name => allVectorBudgets[name]),
      ...zoneGroups,
      ...mlLimitGroups,
    ],
    [protectionGroups, allVectorBudgets, zoneGroups, mlLimitGroups],
  );

  const all = useMemo<Control[]>(
    () => allGroups.flatMap(group => group.controls),
    [allGroups],
  );

  const filteredGroups = useMemo<Group[]>(() => {
    const trimmed = searchQuery.trim().toLowerCase();
    if (!trimmed) return [];
    return allGroups
      .map(group => ({
        ...group,
        slotSummary: undefined,
        controls: group.controls.filter(control =>
          control.label.toLowerCase().includes(trimmed) ||
          tr(control.label).toLowerCase().includes(trimmed) ||
          control.key.toLowerCase().includes(trimmed) ||
          group.title.toLowerCase().includes(trimmed) ||
          tr(group.title).toLowerCase().includes(trimmed) ||
          (group.subtitle ? group.subtitle.toLowerCase().includes(trimmed) : false),
        ),
      }))
      .filter(group => group.controls.length > 0);
  }, [searchQuery, allGroups]);

  const matchedSections = useMemo(() => {
    const trimmed = searchQuery.trim().toLowerCase();
    if (!trimmed) return [];
    const sections = [
      {
        id: "strict-preset",
        title: "Strict preset",
        tabLabel: tabs[0],
        hash: "policy/protection/strict",
        description: "Enforce with TCP challenge, UDP default drop, and unsupported IPv4 drop.",
        keywords: ["strict", "preset", "enforce", "challenge", "udp", "protection"],
      },
      {
        id: "tcp-cps-rules",
        title: "TCP CPS rules",
        tabLabel: tabs[2],
        hash: "policy/tcp-cps",
        description: "Per-destination TCP connections-per-second rate limits.",
        keywords: ["tcp-cps", "tcp cps", "cps", "connection", "rate", "burst", "syn"],
      },
      {
        id: "service-endpoints",
        title: "Service endpoints",
        tabLabel: tabs[3],
        hash: "policy/services",
        description: "Protected service endpoints (IPv4, port, transport, role).",
        keywords: ["service", "services", "endpoint", "endpoints", "port", "server", "client"],
      },
      {
        id: "management-reserve",
        title: "Management reserve",
        tabLabel: tabs[3],
        hash: "policy/services",
        description: "In-kernel management bypass reserve (Admin).",
        keywords: ["management", "mgmt", "reserve", "admin", "bypass", "ssh"],
      },
      {
        id: "v5-rebaseline",
        title: "Live detector & Rebaseline",
        tabLabel: tabs[4],
        hash: "policy/limits",
        description: "Live anomaly detector status and baseline rebuild (ddos rebaseline).",
        keywords: ["rebaseline", "v5", "ml", "loda", "cusum", "ewma", "detector", "micro", "macro", "baseline"],
      },
    ];
    return sections.filter(section =>
      section.title.toLowerCase().includes(trimmed)
      || tr(section.title).toLowerCase().includes(trimmed)
      || section.description.toLowerCase().includes(trimmed)
      || tr(section.description).toLowerCase().includes(trimmed)
      || section.tabLabel.toLowerCase().includes(trimmed)
      || section.keywords.some(kw => kw.includes(trimmed)),
    );
  }, [searchQuery]);

  const rebaselineStaged = useMemo(() => {
    if (!review) return false;
    const runSeq = fieldAny(review.running, "rebaseline_seq", "v5_rebaseline_seq");
    const candSeq = fieldAny(review.candidate, "rebaseline_seq", "v5_rebaseline_seq");
    if (runSeq !== candSeq && (runSeq !== "" || candSeq !== "")) return true;
    return Boolean(
      review.diff?.config_changes?.some(c => c.field === "rebaseline_seq" || c.field === "v5_rebaseline_seq"),
    );
  }, [review]);

  const stagedCliCommands = useMemo<string[]>(() => {
    if (!review) return [];
    const cmds: string[] = [];
    for (const control of all) {
      if (!same(control.current, control.before)) {
        cmds.push(wireToCli(control.command(control.current)));
      }
    }
    const beforeSvc = new Map(review.running_services.map(s => [serviceKey(s), s]));
    const afterSvc = new Map(review.candidate_services.map(s => [serviceKey(s), s]));
    for (const [k, svc] of afterSvc) {
      if (beforeSvc.get(k)?.role !== svc.role) {
        cmds.push(`net service add ${svc.ip} ${svc.port} ${svc.proto} ${svc.role}`);
      }
    }
    for (const [k] of beforeSvc) {
      if (!afterSvc.has(k)) {
        cmds.push(`net service del ${k}`);
      }
    }
    const beforeCps = new Map(parseTcpCpsRules(review.running).map(r => [tcpCpsKey(r), r]));
    const afterCps = new Map(parseTcpCpsRules(review.candidate).map(r => [tcpCpsKey(r), r]));
    for (const [k, r] of afterCps) {
      const prev = beforeCps.get(k);
      if (!prev || String(prev.rate) !== String(r.rate) || String(prev.burst) !== String(r.burst)) {
        cmds.push(`ddos tcp-cps ${r.dst} ${r.port} ${r.rate} ${r.burst}`);
      }
    }
    for (const [k, r] of beforeCps) {
      if (!afterCps.has(k)) {
        cmds.push(`ddos tcp-cps ${r.dst} ${r.port} off`);
      }
    }
    const runMgmtSrc = field(review.running, "mgmt_src");
    const runMgmtDst = field(review.running, "mgmt_dst");
    const runMgmtPort = field(review.running, "mgmt_port");
    const [runMgmtRate, runMgmtBurst] = bucket(field(review.running, "mgmt_gcra"));
    const candMgmtSrc = field(review.candidate, "mgmt_src");
    const candMgmtDst = field(review.candidate, "mgmt_dst");
    const candMgmtPort = field(review.candidate, "mgmt_port");
    const [candMgmtRate, candMgmtBurst] = bucket(field(review.candidate, "mgmt_gcra"));
    const runMgmtCfg = !isUnsetMgmtIp(runMgmtSrc) && !isUnsetMgmtIp(runMgmtDst) && !isUnsetMgmtPort(runMgmtPort);
    const candMgmtCfg = !isUnsetMgmtIp(candMgmtSrc) && !isUnsetMgmtIp(candMgmtDst) && !isUnsetMgmtPort(candMgmtPort);
    const mgmtChanged = runMgmtCfg !== candMgmtCfg
      || (candMgmtCfg && (
        runMgmtSrc !== candMgmtSrc
        || runMgmtDst !== candMgmtDst
        || runMgmtPort !== candMgmtPort
        || runMgmtRate !== candMgmtRate
        || runMgmtBurst !== candMgmtBurst
      ));
    if (mgmtChanged) {
      cmds.push(candMgmtCfg
        ? `ddos management ${candMgmtSrc} ${candMgmtDst} ${candMgmtPort} ${candMgmtRate || "0"} ${candMgmtBurst || "0"}`
        : "ddos management off");
    }
    if (rebaselineStaged) {
      cmds.push("ddos rebaseline");
    }
    return cmds;
  }, [review, all, rebaselineStaged]);

  const stagedDiffCount = useMemo(() => {
    if (!review) return 0;
    const local = policyDiff(
      review.running,
      review.candidate,
      review.running_services,
      review.candidate_services,
    );
    let total = local.length;
    const diff = review.diff;
    if (local.length === 0) {
      total += (diff?.config_changes?.length ?? 0) + (diff?.service_changes?.length ?? 0);
    }
    const acl = diff?.acl_changes ?? review.acl_diff;
    if (acl) {
      let aclCount = acl.rule_diffs?.length ?? 0;
      if (acl.def_changed) aclCount += 1;
      if (acl.sets_changed) aclCount += 1;
      if (acl.fqdns_changed) aclCount += 1;
      if (acl.schedules_changed) aclCount += 1;
      if (acl.attaches_changed) aclCount += 1;
      if (acl.endpoints_changed) aclCount += 1;
      if (
        aclCount === 0 &&
        acl.running_rules !== undefined &&
        acl.candidate_rules !== undefined &&
        acl.running_rules !== acl.candidate_rules
      ) {
        aclCount += 1;
      }
      total += aclCount;
    }
    return total > 0 ? total : stagedCliCommands.length;
  }, [review, stagedCliCommands]);

  const isSearchActive = searchQuery.trim().length > 0;
  const scrolledRouteRef = useRef<string>("");
  useEffect(() => {
    if (!route[1] || isSearchActive || scrolledRouteRef.current === route[1]) return;
    const row = document.getElementById(`setting-${route[1]}`);
    if (row) {
      scrolledRouteRef.current = route[1];
      row.scrollIntoView({ block: "nearest" });
      row.focus({ preventScroll: true });
    }
  }, [route[1], Boolean(review), isSearchActive]);

  if (!review) {
    return (
      <Panel title="Policy">
        <Empty>{loading ? tr("Reading running and candidate policy…") : error || tr("Policy review unavailable")}</Empty>
      </Panel>
    );
  }

  const instanceId = review.status?.instance_id ?? "";
  const generation = review.candidate.generation;
  const candidateEtag = buildCandidateEtag(instanceId, generation, etag);
  const dirty = Object.keys(edits).length;
  const stale = dirty > 0 && editGeneration !== generation;
  const editable = operator && Boolean(instanceId) && !locked && !loading && !error && !stale && !actions.busy;
  const selected = all.filter(control => edits[control.key] && !same(edits[control.key], control.current));
  const localCliCommands = selected.map(control => wireToCli(control.command(edits[control.key])));
  const retainedKeys = retained.generation === generation ? retained.keys : [];
  const exceedsBudget = vectors.filter(name => {
    const value = (key: string) => {
      const control = all.find(c => c.key === `${name}-${key}`);
      return Number((edits[`${name}-${key}`] ?? control?.current ?? [])[0] || NaN);
    };
    if (![`${name}-l3g`, `${name}-l4g`, `${name}-reserve`].some(key => key in edits)) return false;
    return value("l3g") + value("reserve") > value("l4g");
  });
  const invalid = selected.some(control => !valid(control, edits[control.key])) || exceedsBudget.length > 0;
  const clear = () => {
    setDraft({ generation: "", edits: {} });
    setRetained({ generation: "", keys: [] });
    setConflictNotice("");
  };

  function change(control: Control, value: string[]) {
    setConflictNotice("");
    setDraft(previous => {
      const next = { ...previous.edits };
      if (same(value, control.current)) delete next[control.key];
      else next[control.key] = value;
      return { generation: Object.keys(previous.edits).length ? previous.generation : generation, edits: next };
    });
  }

  function discardGroupEdits(group: Group) {
    const keys = new Set(group.controls.map(c => c.key));
    setDraft(previous => {
      const next = Object.fromEntries(Object.entries(previous.edits).filter(([k]) => !keys.has(k)));
      return { generation: Object.keys(next).length ? previous.generation : "", edits: next };
    });
  }

  async function applyPatch(patch: object, successText: string, resetKeys?: Set<string> | "all") {
    if (!editable) return false;
    setConflictNotice("");
    const result = await actions.run(async () => {
      try {
        return await patchCandidate(patch, candidateEtag);
      } catch (err) {
        if (err instanceof ApiError && err.status === 412) {
          setConflictNotice(
            "The shared candidate changed before your edit was staged (412 Precondition Failed). Reloaded latest draft — review or discard local edits below.",
          );
          onChange();
        }
        throw err;
      }
    }, successText);
    if (result) {
      setValidatedGen("");
      if (resetKeys === "all") {
        clear();
      } else if (resetKeys && resetKeys.size > 0) {
        setDraft(previous => {
          const next = Object.fromEntries(Object.entries(previous.edits).filter(([k]) => !resetKeys.has(k)));
          return { generation: Object.keys(next).length ? previous.generation : "", edits: next };
        });
      }
      return true;
    }
    return false;
  }

  function applyCommands(commands: string[], resetKeys?: Set<string> | "all") {
    if (!commands.length) return;
    void applyPatch({ commands }, "Changes staged. Open Commit to review.", resetKeys);
  }

  async function stageGroupAndClose(group: Group) {
    const groupControls = group.controls.filter(c => edits[c.key] && !same(edits[c.key], c.current));
    if (!groupControls.length) return;
    const ok = await applyPatch(
      { commands: groupControls.map(c => c.command(edits[c.key])) },
      "Changes staged. Open Commit to review.",
      new Set(groupControls.map(c => c.key)),
    );
    if (ok) setEditingGroupId(null);
  }

  async function runValidate() {
    if (!operator || !instanceId || locked || loading || Boolean(error) || actions.busy) return;
    const res = await actions.run(
      () => request<{ generation?: string }>("validate", { instance: instanceId, body: { generation } }),
      "Candidate validation passed.",
    );
    if (res) setValidatedGen(res.generation || generation);
  }

  const presetActive = isStrict(field(review.candidate, "mode"), review.candidate.flags_parsed);
  const searching = searchQuery.trim().length > 0;
  const matchedControlCount = filteredGroups.reduce((sum, group) => sum + group.controls.length, 0) + matchedSections.length;
  const editingGroup = editingGroupId ? allGroups.find(g => g.id === editingGroupId) ?? null : null;
  const headerCliCommands = localCliCommands.length > 0
    ? localCliCommands
    : stagedCliCommands.length > 0
      ? stagedCliCommands
      : ["inspect diff"];
  const editBlockedReason = !operator
    ? tr("Read-only session: Operator or Admin role required to edit policy.")
    : locked
      ? (review.status?.candidate_lock_owner
        ? `${tr("Locked by")} ${review.status.candidate_lock_owner}`
        : tr("Candidate draft is locked by another operator."))
      : !instanceId
        ? tr("Daemon offline — start or connect the daemon to edit policy.")
        : "";
  const tableBlockedReason = editBlockedReason
    || (dirty > 0 ? tr("Stage or clear pending local edits before modifying rules.") : "");

  return (
    <div class="operational-page">
      <PageHeader
        title="Policy"
        subtitle="Compare effective settings and prepare changes for Commit."
        badge={
          (dirty > 0 || stagedDiffCount > 0 || validatedGen === generation || locked) ? (
            <span class="inline-flex flex-wrap items-center gap-1.5">
              {locked && (
                <a class="status-chip status-chip-amber" href="#commit" title={editBlockedReason || tr("Candidate draft is locked by another operator.")}>
                  <Lock size={11} aria-hidden="true" />
                  <span>{tr("Candidate locked")}</span>
                </a>
              )}
              {dirty > 0 && (
                <Badge tone="amber">{dirty} {tr(dirty === 1 ? "unstaged edit" : "unstaged edits")}</Badge>
              )}
              {stagedDiffCount > 0 && (
                <Badge tone="amber">{stagedDiffCount} {tr("staged")}</Badge>
              )}
              {validatedGen === generation && (
                <Badge tone="green">{tr("Validated")}</Badge>
              )}
            </span>
          ) : undefined
        }
        actions={
          <>
            {operator && (
              <button
                type="button"
                class="button sm"
                disabled={!instanceId || locked || loading || Boolean(error) || actions.busy || dirty > 0}
                title={dirty > 0 ? tr("Stage or clear local edits before validating candidate.") : locked ? tr("Locked by another session") : !instanceId ? tr("Waiting for fresh daemon status") : undefined}
                onClick={() => void runValidate()}
              >
                <CheckCircle2 size={13} aria-hidden="true" />
                {validatedGen === generation ? tr("Validated") : tr("Validate")}
              </button>
            )}
            <a class={stagedDiffCount > 0 || dirty > 0 ? "button sm primary" : "button sm"} href="#commit">
              {tr("View Diff")}
              <ArrowRight size={13} aria-hidden="true" />
            </a>
          </>
        }
      />



      <div class="page-tab-bar">
        <Tabs
          variant="underline"
          idPrefix="policy"
          panelId="policy-tabpanel"
          options={tabs}
          active={tabs[tabIndex]}
          onChange={value => {
            setSearchQuery("");
            location.hash = `policy/${tabPaths[tabs.indexOf(value)]}`;
          }}
          label={tr("Policy tabs")}
        />
        <div class="data-table-search">
          <Search size={14} aria-hidden="true" class="data-table-search-icon" />
          <input
            type="search"
            class="data-table-search-input"
            value={searchQuery}
            aria-label={tr("Filter settings across all tabs")}
            placeholder={tr("Quick search all policy settings…")}
            onInput={e => setSearchQuery((e.currentTarget as HTMLInputElement).value)}
          />
          {searching && (
            <button
              type="button"
              class="data-table-search-clear"
              aria-label={tr("Clear search")}
              onClick={() => setSearchQuery("")}
            >
              <X size={13} aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      <div id="policy-tabpanel" role="tabpanel" aria-labelledby={`policy-tab-${tabIndex}`} class="operational-tabpanel">
      {searching && (
        <div class="scope-strip justify-between" role="status" aria-live="polite">
          <span>
            {tr("Filtering across all policy tabs")}: <b class="mono">{matchedControlCount}</b> {tr("matches")}
          </span>
          <button type="button" class="header-link" onClick={() => setSearchQuery("")}>
            {tr("Clear filter")}
          </button>
        </div>
      )}

      {!locked && editBlockedReason && <p class="notice" data-tone="amber" role="status">{editBlockedReason}</p>}
      {conflictNotice && <p class="notice" data-tone="amber" role="alert">{tr(conflictNotice)}</p>}
      {error && (
        <p class="notice" data-tone="red" role="alert">
          {error}{readAt && ` Last read ${new Date(readAt).toLocaleTimeString()}.`}
        </p>
      )}
      {exceedsBudget.length > 0 && (
        <p class="notice" data-tone="amber" role="alert">
          {tr("L3 rate plus reserve must fit within L4 for") + " "}{exceedsBudget.map(name => name.toUpperCase()).join(", ")}.
        </p>
      )}
      {selected.length > 40 && (
        <p class="notice" data-tone="amber">{tr("Stage up to 40 changes per request.")}</p>
      )}

      {stale && (
        <Panel title="Review retained edits">
          <div class="panel-form form-stack">
            <p>{tr("The shared draft changed. Choose which local edits to keep, or discard all local edits to sync with the latest candidate.")}</p>
            {selected.map(control => (
              <label class="rebase-choice" key={control.key}>
                <input
                  type="checkbox"
                  checked={retainedKeys.includes(control.key)}
                  onChange={event => {
                    const checked = event.currentTarget.checked;
                    setRetained({
                      generation,
                      keys: checked ? [...retainedKeys, control.key] : retainedKeys.filter(key => key !== control.key),
                    });
                  }}
                />
                <span>
                  {control.label}{" "}
                  <small>
                    {tr("Candidate") + " "}{control.current.join(" / ")}{" " + tr("· Local edit") + " "}{edits[control.key].join(" / ")}
                  </small>
                </span>
              </label>
            ))}
            <div class="inline-actions">
              <button
                type="button"
                class="button primary"
                disabled={!retainedKeys.length || !operator || loading || Boolean(error)}
                onClick={() => {
                  const keep = selected.filter(control => retainedKeys.includes(control.key));
                  setDraft({ generation, edits: Object.fromEntries(keep.map(control => [control.key, edits[control.key]])) });
                  setRetained({ generation: "", keys: [] });
                  setConflictNotice("");
                }}
              >
                {tr("Keep selected edits")}
              </button>
              <button type="button" class="button danger" onClick={clear}>
                {tr("Discard all local edits")}
              </button>
            </div>
          </div>
        </Panel>
      )}

      {searching ? (
        matchedSections.length > 0 || filteredGroups.length > 0 ? (
          <>
            {matchedSections.length > 0 && (
              <Panel title="Matching panels & tabs">
                <div class="form-stack">
                  {matchedSections.map(section => (
                    <div key={section.id} class="preset">
                      <div>
                        <span class="inline-flex items-center gap-1.5">
                          <strong>{tr(section.title)}</strong>
                          <Badge tone="gray">{tr(section.tabLabel)}</Badge>
                        </span>
                        <p>{tr(section.description)}</p>
                      </div>
                      <button
                        type="button"
                        class="button sm"
                        onClick={() => {
                          setSearchQuery("");
                          location.hash = section.hash;
                        }}
                      >
                        {tr("Open")}
                        <ArrowRight size={13} aria-hidden="true" />
                      </button>
                    </div>
                  ))}
                </div>
              </Panel>
            )}
            {filteredGroups.length > 0 && (
              <GroupSummaryGrid
                groups={filteredGroups}
                edits={edits}
                canEdit={editable}
                showDisabledEdit={operator && !editable}
                disabledReason={editBlockedReason}
                onEditGroup={group => setEditingGroupId(group.id)}
              />
            )}
          </>
        ) : (
          <Panel title="Search results">
            <Empty>{tr("No policy settings match your filter.")}</Empty>
          </Panel>
        )
      ) : (
        <>
          {tabIndex === 0 && (
            <GroupSummaryGrid
              layout="2col"
              groups={protectionGroups}
              edits={edits}
              canEdit={editable}
              showDisabledEdit={operator && !editable}
              disabledReason={editBlockedReason}
              onEditGroup={group => setEditingGroupId(group.id)}
              toolbarLead={
                <div
                  id="setting-strict"
                  tabIndex={-1}
                  class="preset-inline"
                  title={tr("Enforce with TCP challenge, UDP default drop, and unsupported IPv4 drop.")}
                >
                  <strong class="preset-inline-label">{tr("Strict preset")}</strong>
                  <span class="preset-inline-desc muted">
                    {tr("Enforce with TCP challenge, UDP default drop, and unsupported IPv4 drop.")}
                  </span>
                  <Badge tone={presetActive ? "green" : "gray"} dot>
                    {presetActive ? tr("Enabled in candidate") : tr("Custom candidate")}
                  </Badge>
                  {operator && (() => {
                    const strictTargets = all.filter(
                      control => (isAdmin && control.key === "mode") || strictFlags.some(flag => flag === control.key),
                    );
                    const strictTargetsAlreadySet = strictTargets.length > 0 && strictTargets.every(control => {
                      const target = control.key === "mode" ? "enforce" : "1";
                      return (edits[control.key] ?? control.current)[0] === target;
                    });
                    return (
                      <button
                        type="button"
                        class="button sm"
                        disabled={!editable || presetActive || strictTargetsAlreadySet}
                        title={
                          !editable
                            ? editBlockedReason || undefined
                            : !isAdmin
                              ? tr("Stages strict flags only; Admin role is required to change Packet policy mode.")
                              : undefined
                        }
                        onClick={() => {
                          strictTargets.forEach(control => change(control, [control.key === "mode" ? "enforce" : "1"]));
                        }}
                      >
                        {tr("Use preset")}
                      </button>
                    );
                  })()}
                </div>
              }
            />
          )}

          {tabIndex === 1 && (
            <GroupSummaryGrid
              layout="3col"
              groups={[...vectors.flatMap(name => allVectorBudgets[name]), ...zoneGroups]}
              edits={edits}
              canEdit={editable}
              showDisabledEdit={operator && !editable}
              disabledReason={editBlockedReason}
              onEditGroup={group => setEditingGroupId(group.id)}
            />
          )}

          {tabIndex === 2 && (
            <TcpCpsTable
              review={review}
              editable={editable && !dirty}
              disabledReason={operator ? tableBlockedReason : ""}
              action={commands => confirm({
                title: "Stage TCP CPS rule change?",
                detail: "Updates TCP connections-per-second rate limits in the daemon candidate.",
                label: "Stage TCP CPS",
                run: () => applyCommands(commands),
              })}
            />
          )}

          {tabIndex === 3 && (
            <div class="policy-services-split">
              <div class="policy-services-main">
                <ServiceTable
                  review={review}
                  editable={editable && !dirty}
                  disabledReason={tableBlockedReason}
                  action={commands => confirm({
                    title: "Stage service change?",
                    detail: "The endpoint change is added to the daemon candidate.",
                    label: "Stage endpoint",
                    run: () => applyCommands(commands),
                  })}
                />
              </div>
              <ManagementPanel
                review={review}
                editable={editable && !dirty}
                isAdmin={isAdmin}
                disabledReason={tableBlockedReason}
                action={commands => confirm({
                  title: "Stage management reserve change?",
                  detail: "Updates the in-kernel management bypass reserve in the candidate draft (Admin).",
                  label: "Stage management",
                  run: () => applyCommands(commands),
                })}
              />
            </div>
          )}

          {tabIndex === 4 && (() => {
            const v5Available = Boolean(engine?.available);
            const v5Mode = engine?.available ? engine.v5_mode : (review.status?.v5_mode || fieldAny(review.running, "v5_mode"));
            const microEnabled = v5Available && (v5Mode === "two-tier" || v5Mode === "shadow");
            const microState = !v5Available
              ? { label: "Disabled", tone: "gray" as const }
              : !microEnabled
                ? { label: "Disabled", tone: "gray" as const }
                : engine?.available && engine.ml_ready
                  ? { label: v5Mode === "shadow" ? "Active (Shadow)" : "Active", tone: "green" as const }
                  : { label: "Warming", tone: "amber" as const };
            const macroEngineName = engine?.available
              ? (engine.macro_engine === "r-plus" ? "LAPIS R+" : engine.macro_engine.toUpperCase())
              : (review.status?.macro_engine || fieldAny(review.running, "macro_engine") || "Default");
            const readyObs = engine?.available ? Number(engine.pop_ready_obs ?? 0) : 0;
            const totalRef = engine?.available ? Number(engine.pop_total_ref ?? 0) : 0;
            const probCnt = engine?.available ? Number(engine.micro_probation_cnt ?? 0) : 0;
            const blkCnt = engine?.available ? Number(engine.micro_blocked_cnt ?? 0) : 0;
            const overrideOn = Boolean(engine?.available && engine.override_triggered);
            return (
              <>
                <div class="scope-strip justify-between">
                  <span class="inline-flex flex-wrap items-center gap-2">
                    <span>{tr("Effective model readiness")}:</span>
                    <Badge tone={microState.tone}>
                      {!v5Available
                        ? tr("Disabled")
                        : !microEnabled
                          ? `${tr("Disabled")} (${tr("Macro only")})`
                          : tr(microState.label)}
                    </Badge>
                    {rebaselineStaged && (
                      <Badge tone="amber">{tr("Rebaseline staged")}</Badge>
                    )}
                  </span>
                  {operator && (
                    <button
                      type="button"
                      class="button sm"
                      disabled={!editable}
                      title={!editable ? editBlockedReason || undefined : undefined}
                      onClick={() => confirm({
                        title: "Stage detector rebaseline?",
                        detail: "Stages ddos rebaseline in the candidate draft so the macro/micro detectors rebuild their baseline after Commit.",
                        label: "Stage rebaseline",
                        run: () => { void applyPatch({ rebaseline: true }, "Rebaseline staged. Open Commit to review."); },
                      })}
                    >
                      <RefreshCw size={13} aria-hidden="true" />
                      {tr("Rebaseline detector")}
                    </button>
                  )}
                </div>
                <section class="kpi-strip detection-kpi-strip" aria-label={tr("Live detector status")}>
                  <div class="kpi-cell">
                    <span class="kpi-label">{tr("Anomaly detector (LODA + CUSUM)")}</span>
                    <span class="kpi-value" data-tone={microState.tone === "gray" ? undefined : microState.tone}>
                      {tr(microState.label)}
                    </span>
                    <span class="kpi-sub">{v5Mode || tr("Default")}</span>
                  </div>
                  <div class="kpi-cell">
                    <span class="kpi-label">{tr("EWMA / Macro engine")}</span>
                    <span class="kpi-value" data-tone={v5Available ? "green" : undefined}>
                      {macroEngineName === "—" ? "—" : macroEngineName.toUpperCase()}
                    </span>
                    <span class="kpi-sub">{v5Available ? tr("Active") : tr("Disabled")}</span>
                  </div>
                  <div class="kpi-cell">
                    <span class="kpi-label">{tr("Baseline observations")}</span>
                    <span class="kpi-value">
                      {v5Available
                        ? `${formatNumericString(String(readyObs))} / ${formatNumericString(String(totalRef))}`
                        : "0 / 0"}
                    </span>
                    <span class="kpi-sub">
                      {v5Available ? tr("Ready / Reference") : tr("N/A (not configured)")}
                    </span>
                  </div>
                  <div class="kpi-cell">
                    <span class="kpi-label">{tr("Micro probation / blocked")}</span>
                    <span class="kpi-value">
                      {`${formatNumericString(String(probCnt))} / ${formatNumericString(String(blkCnt))}`}
                    </span>
                    <span class="kpi-sub">{tr("Active micro hosts")}</span>
                  </div>
                  <div class="kpi-cell">
                    <span class="kpi-label">{tr("Override triggered")}</span>
                    <span class="kpi-value" data-tone={overrideOn ? "amber" : undefined}>
                      {overrideOn ? tr("Active") : tr("Off")}
                    </span>
                    <span class="kpi-sub">{tr("Emergency macro override")}</span>
                  </div>
                </section>
                <GroupSummaryGrid
                  layout="2col"
                  groups={mlLimitGroups}
                  edits={edits}
                  canEdit={editable}
                  showDisabledEdit={operator && !editable}
                  disabledReason={editBlockedReason}
                  onEditGroup={group => setEditingGroupId(group.id)}
                />
              </>
            );
          })()}
        </>
      )}
      </div>

      {editingGroup && operator && (
        <GroupEditorDrawer
          group={editingGroup}
          edits={edits}
          editable={editable}
          isAdmin={isAdmin}
          editBlockedReason={editBlockedReason}
          exceedsBudget={exceedsBudget}
          onChange={change}
          onDiscardGroup={discardGroupEdits}
          onStageGroup={group => void stageGroupAndClose(group)}
          onClose={() => setEditingGroupId(null)}
        />
      )}
      {dirty > 0 && (
        <div class="sticky-commit-bar" role="region" aria-label={tr("Uncommitted changes")}>
          <div class="sticky-commit-meta">
            <span class="diff-dot" aria-hidden="true" />
            <strong class="mono tabular-nums">{dirty}</strong>
            <span>{tr("unsaved local edits")}</span>
            {stagedDiffCount > 0 && (
              <span class="muted">· {stagedDiffCount} {tr("staged")}</span>
            )}
          </div>
          <div class="inline-actions">
            {operator && (
              <>
                <button type="button" class="button sm" onClick={clear}>{tr("Clear local edits")}</button>
                <button
                  type="button"
                  class="button primary sm"
                  disabled={!editable || !selected.length || selected.length > 40 || invalid}
                  title={invalid ? tr("Fix invalid input values before staging.") : selected.length > 40 ? tr("Too many edits in one batch (max 40).") : !editable ? (editBlockedReason || tr("Candidate is unavailable for staging.")) : undefined}
                  onClick={() => applyCommands(selected.map(control => control.command(edits[control.key])), "all")}
                >
                  {tr("Stage changes")}
                </button>
              </>
            )}
            <a class="button sm" href="#commit">
              {tr("View Diff")}
              <ArrowRight size={13} aria-hidden="true" />
            </a>
          </div>
        </div>
      )}
      {dialog}
    </div>
  );
}
