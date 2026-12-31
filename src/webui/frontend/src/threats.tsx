import { tr } from "./language";
import { Eye, Filter, Plus, RotateCcw, ShieldCheck, Trash2 } from "lucide-preact";
import { useEffect, useMemo, useState } from "preact/hooks";
import { ApiError, buildCandidateEtag, currentSearch, patchCandidate, request, ruleSelector } from "./api";
import { threatTone } from "./command_center";
import { DataTable, type DataTableColumn } from "./data_table";
import { unblockBody, type ThreatRow } from "./threat_data";
import type { Review } from "./dashboard";
import { Badge, EmptyState, Modal, Notice, PageHeader, Tabs, useConfirm, useOperation } from "./ui";

type ThreatTab = "active" | "permanent";
type LegacyThreatTab = ThreatTab | "v5" | "ml";
type SourceFilterChip = "all" | "dataplane" | "manual" | "v5";
type BlockFormMode = "ingress" | "source-v4" | "ipv6";
type NormalizedRule = { ip: string; dst: string; protocol: string; ports: string; ttl: number };
type ThreatOrigin = ThreatRow["origin"];
type MergedThreatRow = ThreatRow & {
  origins: ThreatOrigin[];
  mergedRows: ThreatRow[];
};

const blankSelector = { ip: "any", dst: "", ports: "any", ttl: 60 };
const MAC_ADDR_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;
const ML_SCORE_TOOLTIP = "LODA = anomaly score (Lightweight Online Detector of Anomalies) · CUSUM = sustained drift score (Cumulative Sum)";

const intFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
const scoreFmt = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });
const nocTimeFmt = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const nocDateTimeFmt = new Intl.DateTimeFormat("en-GB", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function formatInt(value?: number | null): string {
  return value != null && Number.isFinite(value) ? intFmt.format(Math.round(value)) : "—";
}

function formatScore(value?: number | null): string {
  return value != null && Number.isFinite(value) ? scoreFmt.format(value) : "N/A";
}

function formatNocTime(ms: number): string {
  return Number.isFinite(ms) ? nocTimeFmt.format(new Date(ms)) : "—";
}

function formatNocDateTime(ms: number): string {
  return Number.isFinite(ms) ? nocDateTimeFmt.format(new Date(ms)) : "—";
}

function isMacAddress(value: string): boolean {
  return MAC_ADDR_RE.test(value.trim());
}

function isMergedDataplaneV5(row: MergedThreatRow): boolean {
  return row.origins.includes("Dataplane") && row.origins.includes("v5");
}

function readHashSubroute(): string {
  if (typeof location === "undefined") return "";
  const raw = location.hash.replace(/^#/, "");
  const path = raw.split("?")[0].replace(/^\/+/, "").toLowerCase();
  const parts = path.split("/");
  return parts[0] === "threats" ? (parts[1] ?? "") : "";
}

function isMlSubroute(subroute: string): boolean {
  return subroute === "v5" || subroute === "ml";
}

function maxDefined(a?: number, b?: number): number | undefined {
  if (a !== undefined && b !== undefined) return Math.max(a, b);
  return a !== undefined ? a : b;
}

function deduplicateThreatRows(rows: ThreatRow[]): MergedThreatRow[] {
  const v5Keys = new Set<string>();
  const dataplaneKeys = new Set<string>();
  for (const row of rows) {
    if (row.kind === "permanent") continue;
    const key = row.source.trim().toLowerCase();
    if (!key) continue;
    if (row.origin === "v5") v5Keys.add(key);
    else if (row.origin === "Dataplane") dataplaneKeys.add(key);
  }

  const overlapKeys = new Set<string>();
  for (const key of v5Keys) {
    if (dataplaneKeys.has(key)) overlapKeys.add(key);
  }

  const mergedByKey = new Map<string, MergedThreatRow>();
  const result: MergedThreatRow[] = [];

  for (const row of rows) {
    const key = row.source.trim().toLowerCase();
    if (
      row.kind !== "permanent" &&
      (row.origin === "v5" || row.origin === "Dataplane") &&
      overlapKeys.has(key)
    ) {
      const existing = mergedByKey.get(key);
      if (!existing) {
        const initial: MergedThreatRow = {
          ...row,
          id: `merged|${key}`,
          origins: [row.origin],
          mergedRows: [row],
        };
        mergedByKey.set(key, initial);
        result.push(initial);
      } else {
        if (!existing.origins.includes(row.origin)) {
          existing.origins = existing.origins.includes("Dataplane") || row.origin === "Dataplane"
            ? ["Dataplane", "v5"]
            : [...existing.origins, row.origin];
        }
        existing.mergedRows.push(row);
        if (row.kind === "block") existing.kind = "block";
        if (row.origin === "Dataplane") existing.origin = "Dataplane";
        if (row.protocol && (!existing.protocol || existing.protocol === "all")) {
          existing.protocol = row.protocol;
        }
        if (row.destination && !existing.destination) existing.destination = row.destination;
        if (row.ports && !existing.ports) existing.ports = row.ports;
        existing.pps = maxDefined(existing.pps, row.pps);
        existing.hits = maxDefined(existing.hits, row.hits);
        existing.score = existing.score ?? row.score;
        existing.cusum = existing.cusum ?? row.cusum;
        existing.ttl = maxDefined(existing.ttl, row.ttl);
        if (row.manual && !existing.manual) existing.manual = row.manual;
      }
      continue;
    }

    result.push({
      ...row,
      origins: [row.origin],
      mergedRows: [row],
    });
  }

  return result;
}

function parseTimestampMs(raw?: string | number): number | null {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw <= 0) return null;
    return raw > 1e12 ? raw : raw > 1e9 ? raw * 1000 : null;
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isFinite(num) || num <= 0) return null;
    return num > 1e12 ? num : num > 1e9 ? num * 1000 : null;
  }
  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

function rowDetectedMs(row: MergedThreatRow): number | null {
  for (const candidate of [row, ...row.mergedRows]) {
    const m = candidate.manual;
    if (!m) continue;
    const ts = parseTimestampMs(m.detected_at ?? m.created_at ?? m.first_seen ?? m.timestamp_ms);
    if (ts !== null) return ts;
  }
  return null;
}

function originLabel(row: MergedThreatRow): string {
  if (isMergedDataplaneV5(row)) return tr("Dataplane + LODA");
  if (row.origin === "v5") return "LODA";
  return row.origin;
}

function scopeSummary(row: MergedThreatRow): string {
  if (isMacAddress(row.source)) return "Source MAC (L2)";
  if (row.manual?.ipv6) return "IPv6";
  if (row.destination) return row.destination;
  return "Source IP";
}

function triggerSummary(row: MergedThreatRow): string {
  if (row.protocol) {
    return `${row.protocol.toUpperCase()}${row.ports ? ` / ${row.ports}` : ""}`;
  }
  if (row.origins.includes("v5")) {
    return "LODA";
  }
  return "—";
}

function rateHitsSummary(row: ThreatRow): string {
  if (row.pps !== undefined && row.hits !== undefined) {
    return `${formatInt(row.pps)} / ${formatInt(row.hits)}`;
  }
  if (row.pps !== undefined) {
    return `${formatInt(row.pps)} pps`;
  }
  if (row.hits !== undefined) {
    return formatInt(row.hits);
  }
  return "—";
}

function rateHitsSortValue(row: ThreatRow): number {
  if (row.hits !== undefined) return row.hits;
  if (row.pps !== undefined) return row.pps;
  return -1;
}

function mlScoreSummary(row: ThreatRow): string {
  if (row.score === undefined && row.cusum === undefined) {
    return "N/A";
  }
  if (row.score !== undefined && row.cusum !== undefined) {
    return `LODA ${formatScore(row.score)} · CUSUM ${formatScore(row.cusum)}`;
  }
  if (row.score !== undefined) {
    return `LODA ${formatScore(row.score)}`;
  }
  return `CUSUM ${formatScore(row.cusum)}`;
}

function mlScoreSortValue(row: ThreatRow): number {
  if (row.score !== undefined) return row.score;
  if (row.cusum !== undefined) return row.cusum;
  return -1;
}

function resolveUnblockBody(row: MergedThreatRow) {
  if (row.kind !== "block") return null;
  if (row.origins.includes("v5")) {
    return { ip: row.source, class: "all" };
  }
  const direct = unblockBody(row);
  if (direct) return direct;
  for (const sub of row.mergedRows) {
    const body = unblockBody(sub);
    if (body) return body;
  }
  return null;
}

function buildValidAddBlockCli(params: {
  blockMode: BlockFormMode;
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
  const ttl = Number(params.ttl) > 0 ? String(Math.round(Number(params.ttl))) : "60";
  if (params.blockMode === "ingress") {
    const src = params.ip.trim() || "any";
    const dst = params.dst.trim() || "<dst-cidr>";
    const proto = params.protocol || "tcp";
    const ports = proto === "icmp-echo" ? "any" : (params.ports.trim() || "any");
    if (params.kind === "permanent") {
      return `acl static-block add ${src} ${proto} ${dst} ${ports}`;
    }
    return `block v4-add ${src} ${proto} ${dst} ${ports} --ttl ${ttl}`;
  }
  if (params.blockMode === "source-v4") {
    const src = params.ip.trim() || "<src-ipv4>";
    const cls = params.sourceClass || "all";
    return params.permanentLive
      ? `block add ${src} ${cls}`
      : `block add ${src} ${cls} --ttl ${ttl}`;
  }
  const v6 = params.ipv6.trim() || "<src-ipv6>";
  return params.permanentLive
    ? `block v6-add ${v6}`
    : `block v6-add ${v6} --ttl ${ttl}`;
}

function buildValidRowCli(row: MergedThreatRow): string[] {
  const cmds: string[] = [];
  const rule = row.manual;
  if (row.kind === "permanent" && rule?.ip) {
    cmds.push(`acl static-block del ${ruleSelector(rule)}`);
  } else if (rule?.ipv6) {
    cmds.push(`block v6-del ${rule.ipv6}`);
  } else if (rule?.dst && rule.ip) {
    const ports = rule.ports || (rule.dport && rule.dport !== "0" ? rule.dport : "any");
    cmds.push(`block v4-del ${rule.ip} ${rule.class || "tcp"} ${rule.dst} ${ports}`);
  } else if (row.kind === "block" && !isMacAddress(row.source)) {
    const cls = row.origins.includes("v5") ? "all" : (row.protocol || "all");
    cmds.push(`block del ${row.source} ${cls}`);
  }
  if (isMergedDataplaneV5(row)) {
    cmds.push("inspect blocks");
    cmds.push("inspect ddos sources");
  } else {
    cmds.push(row.origin === "v5" ? "inspect ddos sources" : "inspect blocks");
  }
  return cmds;
}

export function ThreatsPage({
  rows,
  available,
  partial,
  error,
  operator,
  isAdmin,
  instance,
  attached,
  review,
  etag,
  locked,
  onChange,
  permanentView = false,
  initialTab,
  mode,
}: {
  rows: ThreatRow[];
  available: boolean;
  partial: boolean;
  error: string;
  operator: boolean;
  isAdmin: boolean;
  instance?: string;
  attached: boolean;
  review: Review | null;
  etag: string | null;
  locked: boolean;
  onChange: () => void;
  permanentView?: boolean;
  initialTab?: LegacyThreatTab;
  mode?: string;
}) {
  const initialHashSubroute = readHashSubroute();
  const initialIsMl = initialTab === "v5" || initialTab === "ml" || isMlSubroute(initialHashSubroute);
  const [selectedTab, setSelectedTab] = useState<ThreatTab>(
    permanentView || initialTab === "permanent" || initialHashSubroute === "permanent" ? "permanent" : "active",
  );
  const [sourceChip, setSourceChip] = useState<SourceFilterChip>(initialIsMl ? "v5" : "all");
  const [selectedId, setSelectedId] = useState("");
  const vector = currentSearch().get("vector") ?? "";

  useEffect(() => {
    if (permanentView || initialTab === "permanent") {
      setSelectedTab("permanent");
    } else if (initialTab === "v5" || initialTab === "ml") {
      setSelectedTab("active");
      setSourceChip("v5");
    } else if (initialTab === "active") {
      setSelectedTab("active");
    }
  }, [permanentView, initialTab]);

  useEffect(() => {
    function syncFromHash() {
      const subroute = readHashSubroute();
      if (subroute === "permanent") {
        setSelectedTab("permanent");
      } else if (isMlSubroute(subroute)) {
        setSelectedTab("active");
        setSourceChip("v5");
      }
    }
    syncFromHash();
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  // Collapsible filter bar state
  const [showFilters, setShowFilters] = useState(false);
  const [sourceVectorFilter, setSourceVectorFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [minScoreFilter, setMinScoreFilter] = useState("");
  const [onlyActive, setOnlyActive] = useState(false);
  const [tableResetKey, setTableResetKey] = useState(0);

  // Right Slide-Over Editor state (+ Block IP / CIDR)
  const [drawerScope, setDrawerScope] = useState<string | null>(null);
  const drawer = drawerScope !== null && drawerScope === instance;
  const [blockMode, setBlockMode] = useState<BlockFormMode>("ingress");
  const [kind, setKind] = useState("timed");
  const [protocol, setProtocol] = useState("tcp");
  const [selector, setSelector] = useState(blankSelector);
  const [sourceV4Ip, setSourceV4Ip] = useState("");
  const [sourceV4Class, setSourceV4Class] = useState("all");
  const [sourceV4Ttl, setSourceV4Ttl] = useState(60);
  const [ipv6Addr, setIpv6Addr] = useState("");
  const [ipv6Ttl, setIpv6Ttl] = useState(60);
  const [livePermanent, setLivePermanent] = useState(false);
  const [validationError, setValidationError] = useState("");
  const [preview, setPreview] = useState<{ rule: NormalizedRule; generation?: string } | null>(null);

  const actions = useOperation(onChange);
  const { confirm, dialog } = useConfirm(instance);
  const canStage = operator && Boolean(instance && review?.status?.instance_id === instance) && !locked;
  const canBlock = operator && Boolean(instance) && attached;
  const candidateEtag = buildCandidateEtag(review?.status?.instance_id, review?.candidate.generation, etag);
  const previewStale = kind === "permanent" && preview?.generation !== review?.candidate.generation;

  const activeTab: ThreatTab = permanentView ? "permanent" : selectedTab;
  const isPermanentTab = activeTab === "permanent";

  const mergedRows = useMemo(() => deduplicateThreatRows(rows), [rows]);

  const parsedMinScore = useMemo(() => {
    const trimmed = minScoreFilter.trim();
    if (!trimmed) return null;
    const num = Number(trimmed);
    return Number.isFinite(num) ? num : null;
  }, [minScoreFilter]);

  const activeFilterCount = useMemo(() => {
    let count = 0;
    if (sourceVectorFilter !== "all") count++;
    if (statusFilter !== "all") count++;
    if (parsedMinScore !== null) count++;
    if (onlyActive) count++;
    return count;
  }, [sourceVectorFilter, statusFilter, parsedMinScore, onlyActive]);

  const tabCounts = useMemo(() => {
    let activeCount = 0;
    let permCount = 0;
    let dataplaneCount = 0;
    let manualCount = 0;
    let v5Count = 0;
    for (const row of mergedRows) {
      if (row.kind === "permanent") {
        permCount++;
      } else {
        activeCount++;
        if (row.origins.includes("Dataplane")) dataplaneCount++;
        if (row.origins.includes("Manual")) manualCount++;
        if (row.origins.includes("v5")) v5Count++;
      }
    }
    return { activeCount, permCount, dataplaneCount, manualCount, v5Count };
  }, [mergedRows]);

  const shown = useMemo(() => {
    return mergedRows.filter(row => {
      if (activeTab === "permanent") {
        if (row.kind !== "permanent") return false;
      } else {
        if (row.kind === "permanent") return false;
        if (sourceChip === "dataplane" && !row.origins.includes("Dataplane")) return false;
        if (sourceChip === "manual" && !row.origins.includes("Manual")) return false;
        if (sourceChip === "v5" && !row.origins.includes("v5")) return false;
      }

      if (vector && row.protocol?.toLowerCase() !== vector.toLowerCase()) return false;

      if (sourceVectorFilter !== "all") {
        if (sourceVectorFilter === "origin:v5" && !row.origins.includes("v5")) return false;
        else if (sourceVectorFilter === "origin:manual" && !row.origins.includes("Manual")) return false;
        else if (sourceVectorFilter === "origin:dataplane" && !row.origins.includes("Dataplane")) return false;
        else if (
          sourceVectorFilter === "ipv6" &&
          !row.manual?.ipv6 &&
          (isMacAddress(row.source) || !row.source.includes(":"))
        ) return false;
        else if (!sourceVectorFilter.startsWith("origin:") && sourceVectorFilter !== "ipv6") {
          if ((row.protocol ?? "").toLowerCase() !== sourceVectorFilter) return false;
        }
      }

      if (statusFilter !== "all") {
        if (statusFilter === "draft:added" && row.draft !== "Added") return false;
        else if (statusFilter === "draft:removal" && row.draft !== "Removal") return false;
        else if (!statusFilter.startsWith("draft:") && row.kind !== statusFilter) return false;
      }

      if (parsedMinScore !== null) {
        if (mlScoreSortValue(row) < parsedMinScore) return false;
      }

      if (onlyActive) {
        if (row.kind === "probation" || row.draft === "Removal") return false;
      }

      return true;
    });
  }, [mergedRows, activeTab, sourceChip, vector, sourceVectorFilter, statusFilter, parsedMinScore, onlyActive]);

  const selected = useMemo(() => shown.find(row => row.id === selectedId) ?? null, [shown, selectedId]);

  function resetAllFilters() {
    setSourceVectorFilter("all");
    setStatusFilter("all");
    setMinScoreFilter("");
    setOnlyActive(false);
    setSourceChip("all");
    setTableResetKey(k => k + 1);
    if (vector) {
      location.hash = isPermanentTab ? "#threats/permanent" : "#threats";
    }
  }

  function switchTab(target: ThreatTab) {
    setSelectedId("");
    setSelectedTab(target);
    const suffix = vector ? `?vector=${encodeURIComponent(vector)}` : "";
    if (target === "permanent") {
      if (!permanentView) location.hash = `#threats/permanent${suffix}`;
      return;
    }
    if (permanentView || isMlSubroute(readHashSubroute())) {
      location.hash = `#threats${suffix}`;
    }
  }

  function closeDrawer() {
    setDrawerScope(null);
    setPreview(null);
    setLivePermanent(false);
    setValidationError("");
  }

  function openDrawer(preferredTab?: ThreatTab) {
    actions.clear();
    setValidationError("");
    setBlockMode("ingress");
    const targetPermanent = preferredTab ? preferredTab === "permanent" : isPermanentTab;
    setKind(canStage && (targetPermanent || !canBlock) ? "permanent" : "timed");
    setProtocol("tcp");
    setSelector(blankSelector);
    setSourceV4Ip("");
    setSourceV4Class("all");
    setSourceV4Ttl(60);
    setIpv6Addr("");
    setIpv6Ttl(60);
    setLivePermanent(false);
    setPreview(null);
    setDrawerScope(instance ?? null);
  }

  async function stageBlockCommands(commands: string[], successText: string) {
    return actions.run(async () => {
      try {
        return await patchCandidate({ commands }, candidateEtag);
      } catch (err) {
        if (err instanceof ApiError && err.status === 412) onChange();
        throw err;
      }
    }, successText);
  }

  function buildIngressBody() {
    return {
      ip: selector.ip.trim(),
      dst: selector.dst.trim(),
      protocol,
      ports: protocol === "icmp-echo" ? "any" : selector.ports.trim(),
      ttl: kind === "permanent" ? 60 : Number(selector.ttl),
    };
  }

  function validateIngress(): string {
    const ip = selector.ip.trim();
    const dst = selector.dst.trim();
    const ports = protocol === "icmp-echo" ? "any" : selector.ports.trim();
    if (!ip) return tr("Source IPv4 or CIDR is required (use 'any' for all sources).");
    if (!dst) return tr("Destination IPv4 or CIDR is required.");
    if (!ports) return tr("Destination ports are required (use 'any' for all ports).");
    if (kind === "timed") {
      const ttl = Number(selector.ttl);
      if (!Number.isFinite(ttl) || ttl < 1 || ttl > 86400) {
        return tr("Duration must be between 1 and 86400 seconds.");
      }
    }
    return "";
  }

  async function runPreviewImpact(): Promise<NormalizedRule | null> {
    const err = validateIngress();
    if (err) {
      setValidationError(err);
      return null;
    }
    setValidationError("");
    const body = buildIngressBody();
    setSelector(body);
    const result = await actions.run(() => request<{ rule: NormalizedRule }>("blocks/preview", { body }));
    if (result?.rule) {
      setPreview({ rule: result.rule, generation: review?.candidate.generation });
      return result.rule;
    }
    return null;
  }

  async function applyIngressRule(rule: NormalizedRule) {
    if ((kind === "permanent" && (!canStage || previewStale)) || (kind === "timed" && !canBlock)) return;
    const result = kind === "permanent" && review
      ? await stageBlockCommands(
        [`SET block add ${ruleSelector(rule)}`],
        "Permanent acl static-block staged. Open Commit to apply.",
      )
      : await actions.run(() => request("block", { instance, body: rule }), "Timed runtime block applied.");
    if (result) closeDrawer();
  }

  async function applySourceV4() {
    if (!canBlock) return;
    const ip = sourceV4Ip.trim();
    if (!/^[0-9.]{7,15}$/.test(ip)) {
      setValidationError(tr("Enter a valid source IPv4 address (e.g. 198.51.100.25)."));
      return;
    }
    const usePermanent = isAdmin && livePermanent;
    const ttl = usePermanent ? undefined : Number(sourceV4Ttl);
    if (!usePermanent && (!Number.isFinite(ttl) || (ttl as number) < 1 || (ttl as number) > 86400)) {
      setValidationError(tr("Duration must be between 1 and 86400 seconds."));
      return;
    }
    setValidationError("");
    const cls = sourceV4Class.trim() || "all";
    const body = usePermanent ? { ip, class: cls, permanent: true } : { ip, class: cls, ttl };
    const result = await actions.run(
      () => request("block", { instance, body }),
      usePermanent ? "Permanent IPv4 source block applied." : "IPv4 source block applied.",
    );
    if (result) closeDrawer();
  }

  async function applyIpv6() {
    if (!canBlock) return;
    const ipv6 = ipv6Addr.trim();
    if (!ipv6 || !ipv6.includes(":")) {
      setValidationError(tr("Enter a valid source IPv6 address (e.g. 2001:db8::42)."));
      return;
    }
    const usePermanent = isAdmin && livePermanent;
    const ttl = usePermanent ? undefined : Number(ipv6Ttl);
    if (!usePermanent && (!Number.isFinite(ttl) || (ttl as number) < 1 || (ttl as number) > 86400)) {
      setValidationError(tr("Duration must be between 1 and 86400 seconds."));
      return;
    }
    setValidationError("");
    const body = usePermanent ? { ipv6, permanent: true } : { ipv6, ttl };
    const result = await actions.run(
      () => request("block", { instance, body }),
      usePermanent ? "Permanent IPv6 block applied." : "IPv6 block applied.",
    );
    if (result) closeDrawer();
  }

  async function handleEditorSubmit(event?: SubmitEvent) {
    event?.preventDefault();
    if (actions.busy) return;
    if (blockMode === "ingress") {
      if (preview && !previewStale) {
        await applyIngressRule(preview.rule);
        return;
      }
      const normalized = await runPreviewImpact();
      if (normalized) {
        await applyIngressRule(normalized);
      }
      return;
    }
    if (blockMode === "source-v4") {
      await applySourceV4();
      return;
    }
    await applyIpv6();
  }

  function isRowRemovable(row: MergedThreatRow): boolean {
    return row.kind === "permanent"
      ? Boolean(row.manual?.ip && canStage && row.draft !== "Removal")
      : Boolean(canBlock && resolveUnblockBody(row));
  }

  function unblockDisabledReason(row: MergedThreatRow): string {
    if (actions.busy) return tr("Another action is currently in progress.");
    if (!operator) return tr("Read-only mode: requires operator or admin write role.");
    if (row.kind === "permanent") {
      if (row.draft === "Removal") return tr("Removal is already staged in the candidate config.");
      if (locked) return tr("Candidate config is locked; unlock candidate to stage removal.");
      if (!canStage) return tr("Policy candidate is unavailable for staging.");
      return tr("This permanent rule cannot be staged for removal.");
    }
    if (!canBlock) return tr("Daemon is offline or detached; live runtime unblock is unavailable.");
    if (row.kind === "probation") return tr("Probation entries expire automatically and cannot be unblocked directly.");
    if (isMacAddress(row.source)) return tr("L2 MAC dataplane blocks cannot be unblocked via IP unblock API; use Console.");
    return tr("Direct unblock is unavailable for this entry.");
  }

  function remove(row: MergedThreatRow) {
    const rule = row.manual;
    const label = [row.source, row.protocol, row.destination, row.ports].filter(Boolean).join(" · ");
    if (row.kind === "permanent" && canStage && review && rule?.ip) {
      confirm({
        title: "Stage removal of permanent ACL static-block?",
        detail: `${label}. Stages an acl static-block del change in the candidate config; requires Commit to take effect.`,
        label: "Stage removal",
        run: () => {
          void stageBlockCommands(
            [`SET block delete ${ruleSelector(rule)}`],
            "Removal of acl static-block staged. Open Commit to apply.",
          ).then(ok => {
            if (ok && selectedId === row.id) setSelectedId("");
          });
        },
      });
      return;
    }
    const body = canBlock ? resolveUnblockBody(row) : null;
    if (!body) return;
    const effect = "class" in body ? " This can also clear automatic source decisions in the dataplane." : "";
    confirm({
      title: "Remove live runtime block?",
      detail: label + effect,
      label: "Unblock",
      run: () => {
        void actions.run(
          () => request("unblock", { instance, body }),
          "Block removal accepted. Refreshing inventory.",
        ).then(ok => {
          if (ok && selectedId === row.id) setSelectedId("");
        });
      },
    });
  }

  function bulkRemove(selectedRows: MergedThreatRow[], clearSelection: () => void) {
    const removableRows = selectedRows.filter(isRowRemovable);
    if (!removableRows.length) return;
    if (isPermanentTab) {
      const commands = removableRows
        .map(row => row.manual)
        .filter((rule): rule is NonNullable<ThreatRow["manual"]> => Boolean(rule?.ip))
        .map(rule => `SET block delete ${ruleSelector(rule)}`);
      if (!commands.length) return;
      confirm({
        title: `Stage removal of ${commands.length} permanent ACL static-blocks?`,
        detail: "Selected acl static-block entries will be staged for removal in the candidate config and require Commit to take effect.",
        label: "Stage removals",
        run: () => {
          void stageBlockCommands(
            commands,
            `Staged removal of ${commands.length} acl static-block rules. Open Commit to apply.`,
          ).then(ok => {
            if (ok) clearSelection();
          });
        },
      });
      return;
    }

    const targets = removableRows
      .map(row => ({ row, body: resolveUnblockBody(row) }))
      .filter((item): item is { row: MergedThreatRow; body: NonNullable<ReturnType<typeof resolveUnblockBody>> } => Boolean(item.body));
    if (!targets.length) return;

    confirm({
      title: `Unblock ${targets.length} selected entries?`,
      detail: "Removes the selected live runtime blocks from the dataplane. Automatic LODA source decisions for matching IPs may also be cleared.",
      label: "Unblock Selected",
      run: () => {
        void actions.run(async () => {
          let succeeded = 0;
          let failed = 0;
          for (const { body } of targets) {
            try {
              await request("unblock", { instance, body });
              succeeded++;
            } catch {
              failed++;
            }
          }
          if (succeeded === 0 && failed > 0) {
            throw new Error(`Failed to unblock ${failed} selected entries.`);
          }
          return { succeeded, failed };
        }, ({ succeeded, failed }) => failed > 0
          ? `Unblocked ${succeeded} entries (${failed} failed). Refreshing inventory.`
          : `Unblocked ${succeeded} entries. Refreshing inventory.`).then(result => {
          if (result) clearSelection();
        });
      },
    });
  }

  const columns = useMemo<DataTableColumn<MergedThreatRow>[]>(() => {
    const sourceCol: DataTableColumn<MergedThreatRow> = {
      key: "source",
      label: "IP / CIDR",
      className: "mono",
      copyValue: row => row.source,
      sortValue: row => row.source,
      render: row => (
        <span class="inline-flex items-center gap-1.5">
          <span class="font-medium">{row.source}</span>
          {row.draft && <small class="draft-label">{row.draft}{" " + tr("in draft")}</small>}
        </span>
      ),
    };
    const rateHitsCol: DataTableColumn<MergedThreatRow> = {
      key: "hits",
      label: "Rate / Hits",
      className: "mono num tabular-nums",
      align: "right",
      sortValue: row => rateHitsSortValue(row),
      render: row => rateHitsSummary(row),
    };
    const mlScoreCol: DataTableColumn<MergedThreatRow> = {
      key: "mlScore",
      label: "ML Score",
      className: "mono num tabular-nums whitespace-nowrap",
      align: "right",
      sortValue: row => mlScoreSortValue(row),
      render: row => row.score === undefined && row.cusum === undefined
        ? <span class="muted" title={tr(ML_SCORE_TOOLTIP)}>N/A</span>
        : <span title={tr(ML_SCORE_TOOLTIP)}>{mlScoreSummary(row)}</span>,
    };
    const ttlCol: DataTableColumn<MergedThreatRow> = {
      key: "ttl",
      label: "TTL / Expires",
      className: "mono num tabular-nums whitespace-nowrap",
      align: "right",
      sortValue: row => row.kind === "permanent" ? Number.MAX_SAFE_INTEGER : (row.ttl ?? -1),
      render: row => {
        if (row.kind === "permanent") return tr("No expiry");
        if (row.ttl === undefined) return "—";
        const expiresMs = Date.now() + row.ttl * 1000;
        return (
          <span title={`${tr("Expires")} ${formatNocDateTime(expiresMs)}`}>
            {formatInt(row.ttl)} s <span class="muted">· {formatNocTime(expiresMs)}</span>
          </span>
        );
      },
    };
    const modeCol: DataTableColumn<MergedThreatRow> = {
      key: "mode",
      label: "Mode",
      sortValue: row => row.kind,
      render: row => (
        <span class="inline-flex items-center gap-1.5">
          <Badge tone={threatTone(row.kind)}>{row.kind}</Badge>
          {mode && <span class="mono muted text-[11px] uppercase">{mode}</span>}
        </span>
      ),
    };
    const actionsCol: DataTableColumn<MergedThreatRow> = {
      key: "actions",
      label: "Actions",
      sortable: false,
      align: "right",
      className: "col-actions",
      headerClassName: "col-actions",
      render: row => {
        const removable = operator && isRowRemovable(row);
        const cliCmds = buildValidRowCli(row);
        const isPerm = row.kind === "permanent";
        const unblockLabel = isPerm ? tr("Stage removal") : tr("Unblock");
        const unblockTitle = removable && !actions.busy
          ? unblockLabel
          : unblockDisabledReason(row);
        return (
          <div class="inline-flex items-center justify-end gap-1">
            <button
              type="button"
              class="button sm danger"
              aria-label={`${unblockLabel} ${row.source}`}
              title={unblockTitle}
              disabled={actions.busy || !removable}
              onClick={event => {
                event.stopPropagation();
                if (removable) remove(row);
              }}
            >
              <Trash2 size={12} aria-hidden="true" />
              <span>{unblockLabel}</span>
            </button>
            <button
              type="button"
              class="icon-button"
              aria-label={`${tr("Inspect")} ${row.source}`}
              title={tr("Inspect")}
              onClick={event => {
                event.stopPropagation();
                setSelectedId(row.id);
              }}
            >
              <Eye size={14} aria-hidden="true" />
            </button>
          </div>
        );
      },
    };

    return [
      sourceCol,
      {
        key: "scope",
        label: "Scope / Type",
        sortValue: row => `${originLabel(row)} ${scopeSummary(row)}`,
        render: row => {
          const combined = isMergedDataplaneV5(row);
          const tone = combined || row.origin === "v5"
            ? "blue"
            : row.origin === "Manual"
              ? "gray"
              : "amber";
          return (
            <span class="inline-flex items-center gap-1.5">
              <Badge tone={tone}>{originLabel(row)}</Badge>
              <span class="mono muted">{scopeSummary(row)}</span>
            </span>
          );
        },
      },
      {
        key: "trigger",
        label: "Trigger / Vector",
        className: "mono",
        sortValue: row => triggerSummary(row),
        render: row => triggerSummary(row),
      },
      rateHitsCol,
      mlScoreCol,
      ttlCol,
      modeCol,
      actionsCol,
    ];
  }, [operator, actions.busy, canStage, canBlock, isPermanentTab, instance, review, candidateEtag, mode, locked]);

  const drawerCli = useMemo(() => {
    if (preview && blockMode === "ingress") {
      return buildValidAddBlockCli({
        blockMode: "ingress",
        kind,
        ip: preview.rule.ip,
        dst: preview.rule.dst,
        protocol: preview.rule.protocol,
        ports: preview.rule.ports,
        ttl: preview.rule.ttl,
        sourceClass: sourceV4Class,
        ipv6: ipv6Addr,
        permanentLive: false,
      });
    }
    return buildValidAddBlockCli({
      blockMode,
      kind,
      ip: blockMode === "source-v4" ? sourceV4Ip : selector.ip,
      dst: selector.dst,
      protocol,
      ports: selector.ports,
      ttl: blockMode === "source-v4" ? sourceV4Ttl : blockMode === "ipv6" ? ipv6Ttl : selector.ttl,
      sourceClass: sourceV4Class,
      ipv6: ipv6Addr,
      permanentLive: isAdmin && livePermanent,
    });
  }, [preview, blockMode, kind, selector, protocol, sourceV4Ip, sourceV4Class, sourceV4Ttl, ipv6Addr, ipv6Ttl, isAdmin, livePermanent]);

  const hasActiveFilter = activeFilterCount > 0 || Boolean(vector) || (!isPermanentTab && sourceChip !== "all");
  const emptyMessage = isPermanentTab
    ? (review
      ? (hasActiveFilter
        ? "No permanent ACL static-block rules match the current filter."
        : "No permanent ACL static-block rules configured.")
      : "Policy review unavailable.")
    : (error || (available
      ? (hasActiveFilter
        ? (sourceChip === "v5" && activeFilterCount === 0 && !vector
          ? "No LODA detections currently active."
          : "No threats match the current filter.")
        : "No active threats or timed blocks.")
      : "Threat inventory unavailable."));

  const blockDisabled = !canBlock && !canStage;
  const blockDisabledTitle = !blockDisabled
    ? undefined
    : !operator
      ? tr("Read-only mode: requires operator or admin write role.")
      : !instance
        ? tr("Select an instance with an attached daemon or unlocked candidate.")
        : locked
          ? tr("Daemon is offline or detached and candidate config is locked; attach the daemon for immediate runtime blocks or unlock candidate for permanent rules.")
          : tr("Daemon is offline or detached and policy candidate is unavailable; attach the daemon for live blocks or wait for candidate sync.");

  const headerCliCommands = isPermanentTab
    ? ["inspect blocks", "inspect config"]
    : sourceChip === "v5"
      ? ["inspect ddos sources", "inspect ddos status"]
      : ["inspect blocks", "inspect ddos sources"];

  const panelTitle = isPermanentTab
    ? tr("Permanent Blocks (Staged)")
    : tr("Active & Timed Blocks (Runtime)");

  const editorCanSubmit = blockMode === "ingress"
    ? (kind === "timed" ? canBlock : canStage && !previewStale)
    : canBlock;

  const editorSubmitLabel = blockMode === "ingress" && kind === "permanent"
    ? tr("Stage Permanent Block")
    : tr("Block IP / CIDR");

  const selectedDetectedMs = selected ? rowDetectedMs(selected) : null;
  const selectedExpiresMs = selected && selected.kind !== "permanent" && selected.ttl !== undefined
    ? Date.now() + selected.ttl * 1000
    : null;

  const normalizedMode = (mode ?? "").toLowerCase();
  const modeDisplay = normalizedMode === "observe" ? "OBSERVE" : "ENFORCE";
  const emptyState = ((isPermanentTab && !review) || (!isPermanentTab && (Boolean(error) || !available)))
    ? (
      <EmptyState
        variant="unavailable"
        title={isPermanentTab ? "Policy review unavailable" : "Threat inventory unavailable"}
        description={emptyMessage}
      />
    )
    : (hasActiveFilter || shown.length > 0)
    ? (
      <EmptyState
        illustration="shield-rules"
        variant="filtered-empty"
        icon={<Filter size={20} />}
        title="No entries match current filters"
        description="Adjust or clear your active filters to view all entries."
        primaryAction={{ label: "Reset Filters", onClick: resetAllFilters, variant: "primary" }}
      />
    )
    : isPermanentTab
      ? (
        <EmptyState
        illustration="shield-rules"
          variant="armed-clear"
          icon={<ShieldCheck size={20} />}
          title="No permanent blocks configured"
          description="Permanent blocks are deny-only blocklist entries staged for Commit. For ordered permit or rate-limit rules, use ACL."
          facts={[
            { label: "Scope", value: "Permanent Blocklist", tone: "blue" },
            { label: "Mode", value: "Staged", tone: "gray" },
          ]}
          primaryAction={{
            label: "+ Block IP / CIDR",
            onClick: () => openDrawer("permanent"),
            variant: "primary",
            disabled: !canStage,
            title: !canStage
              ? (!operator
                  ? tr("Read-only mode: requires operator or admin write role.")
                  : locked
                    ? tr("Candidate config is locked; unlock candidate to stage permanent rules.")
                    : tr("Policy candidate is unavailable; wait for candidate sync."))
              : undefined,
          }}
          secondaryAction={{ label: "Commits", href: "#commit" }}
        />
      )
      : (
        <EmptyState
        illustration="shield-rules"
          variant={attached ? (normalizedMode === "observe" ? "observe-clear" : "armed-clear") : "detached"}
          icon={<ShieldCheck size={20} />}
          title="No active threats or blocks"
          description={attached
            ? "Dataplane protection is armed and monitoring traffic with zero active runtime blocks."
            : "XDP is currently in standby; runtime blocks appear once attached."}
          facts={[
            { label: "Mode", value: modeDisplay, tone: normalizedMode === "observe" ? "amber" : "green" },
            { label: "Scope", value: "Runtime XDP", tone: "blue" },
            { label: "Status", value: attached ? "Attached" : "Standby", tone: attached ? "green" : "gray" },
          ]}
          primaryAction={{
            label: "+ Block IP / CIDR",
            onClick: () => openDrawer("active"),
            variant: "primary",
            disabled: !canBlock && !canStage,
            title: blockDisabledTitle,
          }}
          secondaryAction={{ label: "History", href: "#history" }}
        />
      );

  function handleTabKeyDown(event: KeyboardEvent, current: ThreatTab) {
    if (event.key === "ArrowRight" || event.key === "ArrowLeft" || event.key === "Home" || event.key === "End") {
      event.preventDefault();
      const next: ThreatTab = event.key === "Home"
        ? "active"
        : event.key === "End"
          ? "permanent"
          : (current === "active" ? "permanent" : "active");
      switchTab(next);
      document.getElementById(next === "active" ? "threats-tab-active" : "threats-tab-permanent")?.focus();
    }
  }

  return (
    <div class="operational-page">
      <PageHeader
        title="Threats"
        subtitle="Live runtime blocks, permanent blocklist entries, and LODA anomaly detections."
        actions={
          <div class="inline-actions">
            <button
              type="button"
              class="button sm"
              aria-expanded={showFilters}
              aria-controls="threat-filters-panel"
              onClick={() => setShowFilters(v => !v)}
            >
              <Filter size={13} aria-hidden="true" />
              <span>{showFilters ? tr("Hide Filters") : tr("Show Filters")}</span>
              {activeFilterCount > 0 && <Badge tone="amber">{activeFilterCount}</Badge>}
            </button>
            <button
              class="button sm primary"
              type="button"
              disabled={blockDisabled}
              title={blockDisabledTitle}
              onClick={() => openDrawer()}
            >
              <Plus size={13} aria-hidden="true" />
              <span>{tr("Block IP / CIDR")}</span>
            </button>
          </div>
        }
      />


      <div class="tabs tabs-underline" role="tablist" aria-label={tr("Threat view")}>
        <button
          id="threats-tab-active"
          type="button"
          role="tab"
          aria-selected={activeTab === "active"}
          aria-controls="threats-tabpanel"
          tabIndex={activeTab === "active" ? 0 : -1}
          onClick={() => switchTab("active")}
          onKeyDown={e => handleTabKeyDown(e, "active")}
        >
          <span>{tr("Active & Timed Blocks (Runtime)")}</span>
          <span class="mono num tabular-nums muted">{formatInt(tabCounts.activeCount)}</span>
        </button>
        <button
          id="threats-tab-permanent"
          type="button"
          role="tab"
          aria-selected={activeTab === "permanent"}
          aria-controls="threats-tabpanel"
          tabIndex={activeTab === "permanent" ? 0 : -1}
          onClick={() => switchTab("permanent")}
          onKeyDown={e => handleTabKeyDown(e, "permanent")}
        >
          <span>{tr("Permanent Blocks (Staged)")}</span>
          <span class="mono num tabular-nums muted">{formatInt(tabCounts.permCount)}</span>
        </button>
      </div>

      {vector && (
        <div class="scope-strip">
          <Badge tone="gray">{vector.toUpperCase()}</Badge>
          <span>{tr("Showing decisions with a recorded match for this class.")}</span>
          <a class="header-link" href={isPermanentTab ? "#threats/permanent" : "#threats"}>{tr("All classes")}</a>
          <a class="header-link" href={`#history?vector=${encodeURIComponent(vector)}`}>{tr("Replay class")}</a>
          <a class="header-link" href={`#policy/budgets/${encodeURIComponent(vector)}`}>{tr("Policy budgets")}</a>
        </div>
      )}

      <section
        id="threats-tabpanel"
        class="panel"
        role="tabpanel"
        aria-labelledby={isPermanentTab ? "threats-tab-permanent" : "threats-tab-active"}
        aria-label={panelTitle}
      >
        {showFilters && (
          <div id="threat-filters-panel" class="acl-proto-bar" role="region" aria-label={tr("Threat filters")}>
            <div class="flex flex-wrap items-center gap-2 flex-1 min-w-0">
              <select
                aria-label={tr("Source / Vector")}
                value={sourceVectorFilter}
                onChange={event => setSourceVectorFilter(event.currentTarget.value)}
              >
                <option value="all">{tr("Vector / Origin: All")}</option>
                <option value="origin:v5">{tr("Origin: LODA")}</option>
                <option value="origin:manual">{tr("Origin: Manual")}</option>
                <option value="origin:dataplane">{tr("Origin: Dataplane")}</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="tcp-udp">TCP + UDP</option>
                <option value="dns">DNS</option>
                <option value="icmp">ICMP</option>
                <option value="icmp-echo">ICMP Echo</option>
                <option value="arp">ARP</option>
                <option value="ipv6">IPv6</option>
              </select>
              <select
                aria-label={tr("Status")}
                value={statusFilter}
                onChange={event => setStatusFilter(event.currentTarget.value)}
              >
                <option value="all">{tr("Status: All")}</option>
                <option value="block">{tr("Block")}</option>
                <option value="probation">{tr("Probation")}</option>
                <option value="permanent">{tr("Permanent")}</option>
                <option value="draft:added">{tr("Draft: Added")}</option>
                <option value="draft:removal">{tr("Draft: Removal")}</option>
              </select>
              <input
                type="number"
                step="0.1"
                min="0"
                class="w-36 max-w-full"
                aria-label={tr("Minimum ML score")}
                placeholder={tr("Min score…")}
                value={minScoreFilter}
                onInput={event => setMinScoreFilter(event.currentTarget.value)}
              />
              <label class="checkbox-row">
                <input
                  type="checkbox"
                  checked={onlyActive}
                  onChange={event => setOnlyActive(event.currentTarget.checked)}
                />
                <span>{tr("Only Active")}</span>
              </label>
            </div>
            {(activeFilterCount > 0 || (!isPermanentTab && sourceChip !== "all") || Boolean(vector)) && (
              <button type="button" class="button sm" onClick={resetAllFilters}>
                <RotateCcw size={12} aria-hidden="true" />
                <span>{tr("Reset")}</span>
              </button>
            )}
          </div>
        )}

        {isPermanentTab ? (
          <p class="panel-note">
            {review
              ? tr("Staged permanent blocklist entries — adding or removing permanent blocks stages a candidate change requiring Commit (unlike immediate runtime timed blocks).")
              : tr("Policy comparison unavailable.")}{" "}
            <a class="header-link" href="#commit">{tr("Review Commit")}</a>
          </p>
        ) : partial ? (
          <p class="panel-note" role="status">
            {tr("Partial inventory · one or more sources are unavailable or truncated.")}
          </p>
        ) : null}

        <DataTable
          key={`${activeTab}-${tableResetKey}`}
          toolbarLeft={!isPermanentTab ? (
            <div class="pills" role="group" aria-label={tr("Source filter")}>
              <button
                type="button"
                aria-pressed={sourceChip === "all"}
                onClick={() => setSourceChip("all")}
              >
                <span>{tr("All")}</span>
                <span class="mono num tabular-nums muted">{formatInt(tabCounts.activeCount)}</span>
              </button>
              <button
                type="button"
                aria-pressed={sourceChip === "dataplane"}
                onClick={() => setSourceChip("dataplane")}
              >
                <span>{tr("Dataplane")}</span>
                <span class="mono num tabular-nums muted">{formatInt(tabCounts.dataplaneCount)}</span>
              </button>
              <button
                type="button"
                aria-pressed={sourceChip === "manual"}
                onClick={() => setSourceChip("manual")}
              >
                <span>{tr("Manual")}</span>
                <span class="mono num tabular-nums muted">{formatInt(tabCounts.manualCount)}</span>
              </button>
              <button
                type="button"
                aria-pressed={sourceChip === "v5"}
                onClick={() => setSourceChip("v5")}
              >
                <span>{tr("LODA")}</span>
                <span class="mono num tabular-nums muted">{formatInt(tabCounts.v5Count)}</span>
              </button>
            </div>
          ) : undefined}
          rows={shown}
          columns={columns}
          rowKey={row => row.id}
          rowClassName={row => row.id === selectedId ? "data-table-row-selected" : ""}
          compact
          searchable
          initialQuery={currentSearch().get("q") ?? ""}
          searchPlaceholder="Search IP, CIDR or protocol"
          searchKeys={[
            row => row.source,
            row => row.destination ?? "",
            row => row.protocol ?? "",
            row => row.ports ?? "",
            row => originLabel(row),
            row => scopeSummary(row),
            row => row.kind,
          ]}
          toolbar={<span class="panel-count mono num tabular-nums">{formatInt(shown.length)}{" " + tr("entries")}</span>}
          pageSizeOptions={[25, 50, 100]}
          defaultPageSize={25}
          selectable
          isRowSelectable={row => operator && isRowRemovable(row)}
          bulkActions={(selectedRows, clearSelection) => {
            const removableCount = operator ? selectedRows.filter(isRowRemovable).length : 0;
            const bulkDisabled = actions.busy || removableCount === 0;
            const bulkTitle = !bulkDisabled
              ? undefined
              : !operator
                ? tr("Read-only mode: requires operator or admin write role.")
                : actions.busy
                  ? tr("Another action is currently in progress.")
                  : isPermanentTab
                    ? tr("None of the selected entries can be staged for removal.")
                    : tr("None of the selected entries can be unblocked directly.");
            return (
              <button
                type="button"
                class="button danger sm"
                disabled={bulkDisabled}
                title={bulkTitle}
                onClick={() => bulkRemove(selectedRows, clearSelection)}
              >
                <Trash2 size={12} aria-hidden="true" />
                <span>
                  {isPermanentTab ? tr("Stage Removal Selected") : tr("Unblock Selected")} ({formatInt(removableCount)})
                </span>
              </button>
            );
          }}
          onRowClick={row => setSelectedId(row.id)}
          empty={emptyState}
          emptyText={emptyMessage}
        />
      </section>

      {/* Decision Evidence Right Slide-Over Inspector */}
      {selected && (
        <Modal
          drawer
          title={tr("Decision evidence")}
          description={selected.source}
          onClose={() => setSelectedId("")}
          footer={
            <>
              <button type="button" class="button" onClick={() => setSelectedId("")}>
                {tr("Close")}
              </button>
              <button
                type="button"
                class="button danger"
                disabled={actions.busy || !(operator && isRowRemovable(selected))}
                title={operator && isRowRemovable(selected) && !actions.busy
                  ? (selected.kind === "permanent" ? tr("Stage removal") : tr("Unblock"))
                  : unblockDisabledReason(selected)}
                onClick={() => remove(selected)}
              >
                <Trash2 size={13} aria-hidden="true" />
                <span>{selected.kind === "permanent" ? tr("Stage removal") : tr("Unblock")}</span>
              </button>
            </>
          }
        >
          <Notice notice={actions.notice} />

          <div class="flex flex-wrap items-center gap-1.5">
            <Badge tone={threatTone(selected.kind)}>{selected.kind}</Badge>
            <Badge tone={isMergedDataplaneV5(selected) || selected.origin === "v5" ? "blue" : selected.origin === "Manual" ? "gray" : "amber"}>
              {originLabel(selected)}
            </Badge>
            {selected.draft && <Badge tone="amber">{selected.draft} {tr("in draft")}</Badge>}
            {mode && <Badge tone="gray">{mode.toUpperCase()}</Badge>}
          </div>

          <dl class="review-facts">
            <div><dt>{tr("IP / CIDR")}</dt><dd class="mono">{selected.source}</dd></div>
            <div><dt>{tr("Origin")}</dt><dd>{originLabel(selected)}</dd></div>
            <div>
              <dt>{tr("Scope / Type")}</dt>
              <dd class="mono">
                {isMacAddress(selected.source)
                  ? [scopeSummary(selected), selected.protocol].filter(Boolean).join(" · ")
                  : ([selected.protocol, selected.destination, selected.ports].filter(Boolean).join(" · ") || scopeSummary(selected))}
              </dd>
            </div>
            <div><dt>{tr("Trigger / Vector")}</dt><dd class="mono">{triggerSummary(selected)}</dd></div>
            <div><dt>{tr("Decision")}</dt><dd>{selected.kind}</dd></div>
            <div><dt>{tr("Rate / Hits")}</dt><dd class="mono num tabular-nums">{rateHitsSummary(selected)}</dd></div>
            <div>
              <dt title={tr(ML_SCORE_TOOLTIP)}>{tr("ML Score (LODA / CUSUM)")}</dt>
              <dd class="mono num tabular-nums" title={tr(ML_SCORE_TOOLTIP)}>
                {selected.score === undefined && selected.cusum === undefined
                  ? <span class="muted">N/A</span>
                  : mlScoreSummary(selected)}
              </dd>
            </div>
            {selectedDetectedMs !== null && (
              <div><dt>{tr("Detected")}</dt><dd class="mono num tabular-nums">{formatNocDateTime(selectedDetectedMs)}</dd></div>
            )}
            <div>
              <dt>{tr("TTL / Expires")}</dt>
              <dd class="mono num tabular-nums">
                {selected.kind === "permanent"
                  ? tr("No expiry (ACL Static)")
                  : selected.ttl === undefined
                    ? "—"
                    : `${formatInt(selected.ttl)} s · ${tr("Expires")} ${formatNocDateTime(selectedExpiresMs as number)}`}
              </dd>
            </div>
            <div><dt>{tr("Effective mode")}</dt><dd>{mode || tr("Unknown")}</dd></div>
          </dl>

          <p class="panel-note">
            {selected.kind === "permanent"
              ? tr("Permanent ACL static-blocks are managed in candidate config and take effect on Commit.")
              : tr("A recorded decision can be inspected here. Actual verdicts appear in History.")}
          </p>

        </Modal>
      )}

      {/* + Block IP / CIDR Right Slide-Over Editor */}
      {drawer && (
        <Modal
          drawer
          title={tr("Block IP / CIDR")}
          description={tr("Review the selector and impact before applying a runtime block or staging an acl static-block.")}
          onClose={() => { if (!actions.busy) closeDrawer(); }}
          footer={
            <>
              <button
                type="button"
                class="button"
                disabled={actions.busy}
                onClick={closeDrawer}
              >
                {tr("Cancel")}
              </button>
              {blockMode === "ingress" && (
                <button
                  type="button"
                  class="button"
                  disabled={actions.busy}
                  onClick={() => void runPreviewImpact()}
                >
                  {tr("Preview Impact")}
                </button>
              )}
              <button
                type="button"
                class="button primary"
                disabled={actions.busy || !editorCanSubmit}
                onClick={() => void handleEditorSubmit()}
              >
                {editorSubmitLabel}
              </button>
            </>
          }
        >
          <Notice notice={actions.notice} />
          {validationError && (
            <p class="notice" data-tone="red" role="alert">{validationError}</p>
          )}

          <Tabs
            variant="underline"
            idPrefix="threats-drawer"
            panelId="threats-drawer-panel"
            label={tr("Block type")}
            options={canBlock ? (["IPv4 selector", "Source-only IPv4", "IPv6 block"] as const) : (["IPv4 selector"] as const)}
            active={blockMode === "ingress" ? "IPv4 selector" : blockMode === "source-v4" ? "Source-only IPv4" : "IPv6 block"}
            onChange={val => {
              setBlockMode(val === "IPv4 selector" ? "ingress" : val === "Source-only IPv4" ? "source-v4" : "ipv6");
              setValidationError("");
              setPreview(null);
              actions.clear();
            }}
          />

          <div
            id="threats-drawer-panel"
            role="tabpanel"
            aria-labelledby={`threats-drawer-tab-${blockMode === "ingress" ? 0 : blockMode === "source-v4" ? 1 : 2}`}
          >
          {blockMode === "ingress" && (
            <form class="form-stack" onSubmit={event => void handleEditorSubmit(event)}>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label>
                  {tr("Lifetime")}
                  <select
                    value={kind}
                    onChange={event => { setKind(event.currentTarget.value); setPreview(null); }}
                  >
                    {canBlock && <option value="timed">{tr("Timed block (immediate runtime)")}</option>}
                    {canStage && <option value="permanent">{tr("Permanent (ACL Static · requires Commit)")}</option>}
                  </select>
                </label>
                <label>
                  {tr("Protocol")}
                  <select
                    value={protocol}
                    onChange={event => { setProtocol(event.currentTarget.value); setPreview(null); }}
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="tcp-udp">TCP + UDP</option>
                    <option value="icmp-echo">ICMP Echo</option>
                  </select>
                </label>
              </div>

              <p class="panel-note">
                {kind === "permanent"
                  ? tr("Stages an acl static-block add entry in candidate configuration; open Commit to apply.")
                  : tr("Applies immediately to the live runtime dataplane with automatic TTL expiry (no Commit required).")}
              </p>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label>
                  {tr("Source IPv4 or CIDR")}
                  <input
                    name="ip"
                    required
                    maxLength={32}
                    value={selector.ip}
                    onInput={event => {
                      const val = event.currentTarget.value;
                      setSelector(prev => ({ ...prev, ip: val }));
                      setPreview(null);
                    }}
                  />
                </label>
                <label>
                  {tr("Destination IPv4 or CIDR")}
                  <input
                    name="dst"
                    required
                    maxLength={32}
                    value={selector.dst}
                    placeholder="192.0.2.10"
                    onInput={event => {
                      const val = event.currentTarget.value;
                      setSelector(prev => ({ ...prev, dst: val }));
                      setPreview(null);
                    }}
                  />
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label>
                  {tr("Destination ports")}
                  <input
                    name="ports"
                    required
                    disabled={protocol === "icmp-echo"}
                    maxLength={120}
                    value={selector.ports}
                    placeholder="any or 80,443,8000-8100"
                    onInput={event => {
                      const val = event.currentTarget.value;
                      setSelector(prev => ({ ...prev, ports: val }));
                      setPreview(null);
                    }}
                  />
                </label>
                {kind === "timed" && (
                  <label>
                    {tr("Duration (seconds)")}
                    <input
                      name="ttl"
                      type="number"
                      min="1"
                      max="86400"
                      required
                      value={selector.ttl}
                      onInput={event => {
                        const raw = event.currentTarget.value; const val = raw === "" ? 0 : Math.max(1, Math.min(86400, Number(raw) || 60));
                        setSelector(prev => ({ ...prev, ttl: val }));
                        setPreview(null);
                      }}
                    />
                  </label>
                )}
              </div>

              {preview && (
                <div class="panel">
                  <div class="panel-heading">
                    <div class="panel-heading-title">
                      <h3>{tr("Impact preview")}</h3>
                    </div>
                    <Badge tone={previewStale ? "amber" : "green"}>
                      {previewStale ? tr("Stale") : tr("Normalized")}
                    </Badge>
                  </div>
                  <div class="panel-body">
                    <dl class="review-facts">
                      <div><dt>{tr("Source")}</dt><dd class="mono">{preview.rule.ip}</dd></div>
                      <div><dt>{tr("Destination")}</dt><dd class="mono">{preview.rule.dst}</dd></div>
                      <div><dt>{tr("Protocol / ports")}</dt><dd class="mono">{preview.rule.protocol} / {preview.rule.ports}</dd></div>
                      <div>
                        <dt>{tr("Lifetime")}</dt>
                        <dd class="mono num tabular-nums">
                          {kind === "timed"
                            ? `${formatInt(preview.rule.ttl)} s · ${tr("applies immediately")} (${tr("Expires")} ~${formatNocTime(Date.now() + preview.rule.ttl * 1000)})`
                            : tr("Permanent (ACL Static) · stages acl static-block, requires Commit")}
                        </dd>
                      </div>
                    </dl>
                    {previewStale && (
                      <p class="notice" data-tone="amber" role="status">
                        {tr("The candidate changed. Preview the selector again.")}
                      </p>
                    )}
                  </div>
                </div>
              )}
            </form>
          )}

          {blockMode === "source-v4" && (
            <form class="form-stack" onSubmit={event => void handleEditorSubmit(event)}>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label>
                  {tr("Source IPv4")}
                  <input
                    name="ip"
                    required
                    maxLength={15}
                    pattern="[0-9.]{7,15}"
                    placeholder="198.51.100.25"
                    value={sourceV4Ip}
                    onInput={event => setSourceV4Ip(event.currentTarget.value)}
                  />
                </label>
                <label>
                  {tr("Traffic class")}
                  <select
                    name="class"
                    value={sourceV4Class}
                    onChange={event => setSourceV4Class(event.currentTarget.value)}
                  >
                    <option value="all">{tr("All classes")}</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="dns">DNS</option>
                    <option value="icmp">ICMP</option>
                  </select>
                </label>
              </div>
              {isAdmin && (
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={livePermanent}
                    onChange={event => setLivePermanent(event.currentTarget.checked)}
                  />
                  <span>{tr("No-TTL live runtime block (Admin)")}</span>
                </label>
              )}
              {(!isAdmin || !livePermanent) && (
                <label>
                  {tr("Duration (seconds)")}
                  <input
                    name="ttl"
                    type="number"
                    min="1"
                    max="86400"
                    required
                    value={sourceV4Ttl}
                    onInput={event => { const raw = event.currentTarget.value; setSourceV4Ttl(raw === "" ? 0 : Math.max(1, Math.min(86400, Number(raw) || 60))); }}
                  />
                </label>
              )}
            </form>
          )}

          {blockMode === "ipv6" && (
            <form class="form-stack" onSubmit={event => void handleEditorSubmit(event)}>
              <label>
                {tr("Source IPv6")}
                <input
                  name="ipv6"
                  required
                  maxLength={64}
                  placeholder="2001:db8::42"
                  value={ipv6Addr}
                  onInput={event => setIpv6Addr(event.currentTarget.value)}
                />
              </label>
              {isAdmin && (
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={livePermanent}
                    onChange={event => setLivePermanent(event.currentTarget.checked)}
                  />
                  <span>{tr("No-TTL live runtime block (Admin)")}</span>
                </label>
              )}
              {(!isAdmin || !livePermanent) && (
                <label>
                  {tr("Duration (seconds)")}
                  <input
                    name="ttl"
                    type="number"
                    min="1"
                    max="86400"
                    required
                    value={ipv6Ttl || ""}
                    onInput={event => {
                      const raw = event.currentTarget.value;
                      setIpv6Ttl(raw === "" ? 0 : Math.max(1, Math.min(86400, Number(raw) || 60)));
                    }}
                  />
                </label>
              )}
            </form>
          )}
          </div>

        </Modal>
      )}

      {dialog}
    </div>
  );
}
