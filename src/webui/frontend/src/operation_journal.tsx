import { tr } from "./language";
import { Check, ClipboardList, Copy, Download, History } from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { currentSearch, useQuery, type OperationRecord, type OperationState } from "./api";
import { DataTable, type DataTableColumn } from "./data_table";
import { Badge, Empty, EmptyState, Modal, PageHeader, Panel } from "./ui";

const journalDate = new Intl.DateTimeFormat("en-GB", {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

const labels: Record<OperationState, string> = {
  accepted: "Accepted by engine",
  succeeded: "Succeeded",
  rejected: "Rejected",
  failed: "Failed",
  rolled_back: "Rolled back",
  pending: "Awaiting response",
  running: "Running",
  unknown: "Outcome unknown",
};

type OperationWithCli = OperationRecord & {
  cli?: string;
  cli_equivalent?: string;
  target?: string;
  summary?: string;
  detail?: string;
  description?: string;
  arguments?: Record<string, unknown>;
  params?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  ip?: string;
  cidr?: string;
  prefix?: string;
  seq?: number | string;
  acl_id?: number | string;
  revision?: number | string;
  generation?: number | string;
  iface?: string;
  interface?: string;
  out_if?: string;
  in_if?: string;
  mode?: string;
  label?: string;
  persist_id?: string;
};

function cliForAction(action?: string): string {
  const raw = (action ?? "").trim();
  if (!raw) return "inspect status";
  const key = raw.toLowerCase();

  switch (key) {
    case "validate":
    case "acl/validate":
    case "acl.validate":
    case "tx.validate":
    case "tx/validate":
      return "tx validate";
    case "commit":
    case "acl/commit":
    case "acl.commit":
    case "tx.commit":
    case "tx/commit":
      return "tx commit --timeout 60";
    case "commit-confirm":
    case "commit.start":
    case "tx.commit-confirm":
      return "tx commit";
    case "confirm":
    case "acl/confirm":
    case "acl.confirm":
    case "commit.confirm":
    case "tx.confirm":
    case "tx/confirm":
      return "tx confirm";
    case "rollback":
    case "acl/rollback":
    case "acl.rollback":
    case "commit.rollback":
    case "tx.rollback":
    case "tx/rollback":
      return "tx rollback";
    case "discard":
    case "commit.discard":
    case "tx.discard":
    case "tx/discard":
      return "tx discard";
    case "cancel-commit":
    case "commit.cancel":
    case "tx.cancel":
    case "tx/cancel":
      return "tx cancel";
    case "lock":
    case "candidate.lock":
    case "tx.lock":
    case "tx/lock":
      return "tx lock --ttl 300";
    case "unlock":
    case "candidate.unlock":
    case "tx.unlock":
    case "tx/unlock":
      return "tx unlock";
    case "restore":
    case "revision.restore":
      return "tx restore ...";
    case "revision-delete":
    case "revision.delete":
      return "tx delete-revision ...";
    case "block":
    case "block.add":
    case "block/add":
      return "block add ...";
    case "unblock":
    case "block.del":
    case "block.delete":
    case "block.remove":
    case "block/del":
    case "block/remove":
      return "block del ...";
    case "stage":
    case "policy.stage":
    case "policy/stage":
    case "ddos.stage":
    case "ddos/stage":
      return "ddos ...";
    case "mode":
    case "policy.mode":
    case "ddos.mode":
      return "ddos mode ...";
    case "acl.stage":
    case "acl/stage":
      return "acl ...";
    case "acl.ep-session":
    case "acl/ep-session":
      return "acl live ep-session ...";
    case "acl.sched-mask":
    case "acl/sched-mask":
      return "acl live sched-mask ...";
    case "acl.import-json":
    case "acl/import-json":
      return "acl import ...";
    case "attach":
    case "net.attach":
    case "net/attach":
    case "xdp.attach":
      return "net attach";
    case "detach":
    case "net.detach":
    case "net/detach":
    case "xdp.detach":
      return "net detach";
    case "net/probe":
    case "net.probe":
    case "probe":
      return "net probe status";
    case "daemon/start":
    case "daemon.start":
      return "daemon start";
    case "daemon/stop":
    case "daemon.stop":
      return "daemon stop";
    case "daemon/restart":
    case "daemon.restart":
      return "daemon restart";
    default:
      break;
  }

  if (key.startsWith("block.") || key.startsWith("block/")) {
    const verb = key.slice(6).replace(/[./]+/g, " ").trim();
    return verb ? `block ${verb} ...` : "block ...";
  }
  if (key.startsWith("policy.") || key.startsWith("policy/") || key.startsWith("ddos.") || key.startsWith("ddos/")) {
    return "ddos ...";
  }
  if (key.startsWith("acl.") || key.startsWith("acl/")) {
    return "acl ...";
  }
  if (key.startsWith("commit.") || key.startsWith("commit/") || key.startsWith("tx.") || key.startsWith("tx/")) {
    const verb = key.replace(/^(?:commit|tx)[./]+/, "").replace(/[./]+/g, " ").trim();
    return verb ? `tx ${verb}` : "tx ...";
  }
  if (key.startsWith("net.") || key.startsWith("net/")) {
    const verb = key.slice(4).replace(/[./]+/g, " ").trim();
    return verb ? `net ${verb}` : "net ...";
  }
  if (key.startsWith("daemon.") || key.startsWith("daemon/")) {
    const verb = key.slice(7).replace(/[./]+/g, " ").trim();
    return verb ? `daemon ${verb}` : "daemon ...";
  }
  if (key.includes(".") || key.includes("/")) {
    return `${key.replace(/[./]+/g, " ")} ...`;
  }
  return "inspect status";
}

function cliForOperation(op?: OperationWithCli | null): string {
  const explicit = (op?.cli ?? op?.cli_equivalent ?? "").trim();
  if (explicit) return explicit.replace(/^lapisctl\s+/i, "");
  return cliForAction(op?.action);
}

function pickStr(source: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const val = source[key];
    if (typeof val === "string" && val.trim() !== "") return val.trim();
    if (typeof val === "number" && Number.isFinite(val)) return String(val);
  }
  return "";
}

function summarizeOperation(op?: OperationWithCli | null): string {
  if (!op) return "—";
  const direct = (op.summary ?? op.target ?? op.detail ?? op.description ?? "").trim();
  if (direct) return direct;

  const bag: Record<string, unknown> = {
    ...(op.metadata ?? {}),
    ...(op.params ?? {}),
    ...(op.arguments ?? {}),
    ip: op.ip,
    cidr: op.cidr,
    prefix: op.prefix,
    seq: op.seq,
    acl_id: op.acl_id,
    revision: op.revision,
    generation: op.generation,
    iface: op.iface,
    interface: op.interface,
    out_if: op.out_if,
    in_if: op.in_if,
    mode: op.mode,
    label: op.label,
    persist_id: op.persist_id,
  };

  const parts: string[] = [];
  const addr = pickStr(bag, "cidr", "prefix", "ip", "source", "src", "dst");
  if (addr) parts.push(addr);

  const aclId = pickStr(bag, "acl_id", "acl");
  const seq = pickStr(bag, "seq", "rule_seq");
  if (aclId && seq) parts.push(`ACL #${aclId} seq ${seq}`);
  else if (aclId) parts.push(`ACL #${aclId}`);
  else if (seq) parts.push(`seq ${seq}`);

  const rev = pickStr(bag, "revision", "restore", "rev");
  if (rev) parts.push(`rev ${rev}`);

  const gen = pickStr(bag, "generation", "gen");
  if (gen) parts.push(`gen ${gen}`);

  const outIf = pickStr(bag, "out_if");
  const inIf = pickStr(bag, "in_if");
  const iface = pickStr(bag, "interface", "iface");
  if (outIf && inIf) parts.push(`${outIf} ↔ ${inIf}`);
  else if (outIf) parts.push(outIf);
  else if (iface) parts.push(iface);

  const mode = pickStr(bag, "mode");
  if (mode) parts.push(`mode=${mode}`);

  const ttl = pickStr(bag, "ttl_s", "ttl");
  if (ttl) parts.push(`ttl ${ttl}s`);

  const secs = pickStr(bag, "seconds", "timeout");
  if (secs) parts.push(`trial ${secs}s`);

  const persistId = pickStr(bag, "persist_id");
  if (persistId) parts.push(`persist ${persistId}`);

  const label = pickStr(bag, "label");
  if (label) parts.push(`"${label}"`);

  if (parts.length > 0) return parts.join(" · ");

  const explicitCli = (op.cli ?? op.cli_equivalent ?? "").trim().replace(/^lapisctl\s+/i, "");
  if (explicitCli) return explicitCli;

  const key = (op.action ?? "").trim().toLowerCase();
  switch (key) {
    case "validate":
    case "acl/validate":
    case "acl.validate":
    case "tx.validate":
    case "tx/validate":
      return tr("Candidate policy validation");
    case "commit":
    case "acl/commit":
    case "acl.commit":
    case "commit-confirm":
    case "commit.start":
    case "tx.commit":
    case "tx/commit":
    case "tx.commit-confirm":
      return tr("Commit-confirm trial");
    case "confirm":
    case "acl/confirm":
    case "acl.confirm":
    case "commit.confirm":
    case "tx.confirm":
    case "tx/confirm":
      return tr("Confirm active trial");
    case "rollback":
    case "acl/rollback":
    case "acl.rollback":
    case "commit.rollback":
    case "tx.rollback":
    case "tx/rollback":
      return tr("Rollback to prior policy");
    case "discard":
    case "commit.discard":
    case "tx.discard":
    case "tx/discard":
      return tr("Discard candidate edits");
    case "cancel-commit":
    case "commit.cancel":
    case "tx.cancel":
    case "tx/cancel":
      return tr("Cancel trial preparation");
    case "lock":
    case "candidate.lock":
    case "tx.lock":
    case "tx/lock":
      return tr("Acquire candidate lock");
    case "unlock":
    case "candidate.unlock":
    case "tx.unlock":
    case "tx/unlock":
      return tr("Release candidate lock");
    case "restore":
    case "revision.restore":
      return tr("Restore saved revision");
    case "revision-delete":
    case "revision.delete":
      return tr("Delete saved revision");
    case "attach":
    case "net.attach":
    case "net/attach":
    case "xdp.attach":
      return tr("Attach XDP data plane");
    case "detach":
    case "net.detach":
    case "net/detach":
    case "xdp.detach":
      return tr("Detach XDP data plane");
    case "net/probe":
    case "net.probe":
    case "probe":
      return tr("Configure active service probe");
    case "mode":
    case "policy.mode":
    case "ddos.mode":
      return tr("Switch operating mode");
    case "block":
    case "block.add":
    case "block/add":
      return tr("Add operational block");
    case "unblock":
    case "block.del":
    case "block.delete":
    case "block.remove":
    case "block/del":
    case "block/remove":
      return tr("Remove operational block");
    case "stage":
    case "policy.stage":
    case "policy/stage":
    case "ddos.stage":
    case "ddos/stage":
      return tr("Stage DDoS / ML policy changes");
    case "acl.stage":
    case "acl/stage":
      return tr("Stage Access Control List changes");
    case "acl.ep-session":
    case "acl/ep-session":
      return tr("Update ACL endpoint session");
    case "acl.sched-mask":
    case "acl/sched-mask":
      return tr("Update ACL schedule mask");
    case "acl.import-json":
    case "acl/import-json":
      return tr("Import ACL policy JSON");
    case "daemon/start":
    case "daemon.start":
      return tr("Start lapisd daemon");
    case "daemon/stop":
    case "daemon.stop":
      return tr("Stop lapisd daemon");
    case "daemon/restart":
    case "daemon.restart":
      return tr("Restart lapisd daemon");
    default:
      if (key) {
        const cleaned = key.replace(/[./_-]+/g, " ").trim();
        return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : "—";
      }
      return "—";
  }
}

function csvEscape(value: string): string {
  const safe = /^(?:[\t\r\n]|\s*[=+\-@])/.test(value) ? `'${value}` : value;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

function triggerDownload(content: string, mimeType: string, filename: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } finally {
    URL.revokeObjectURL(url);
  }
}

function formatDuration(createdMs?: number, updatedMs?: number): string {
  if (!createdMs || !updatedMs || updatedMs < createdMs) return "—";
  const diffMs = updatedMs - createdMs;
  if (diffMs < 1000) return `${diffMs} ms`;
  if (diffMs < 60_000) return `${(diffMs / 1000).toFixed(1)} s`;
  const mins = Math.floor(diffMs / 60_000);
  const secs = Math.round((diffMs % 60_000) / 1000);
  return `${mins}m ${secs}s`;
}

export function OperationJournal({ revision }: { revision: number }) {
  const selected = currentSearch().get("operation") ?? "";
  let browserOperation: string | null = null;
  try { browserOperation = localStorage.getItem("lapis-recent-operation"); } catch { /* Journal entries still load. */ }

  const list = useQuery<{ available: boolean; operations: OperationWithCli[] }>("operations", { interval: 5000, revision });
  const entry = useQuery<{ operation: OperationWithCli }>(
    `operations/${encodeURIComponent(selected)}`,
    { enabled: /^[0-9a-f]{32}$/.test(selected), interval: 2500, revision },
  );
  const detail = entry.data?.operation;
  const [stateFilter, setStateFilter] = useState("all");
  const [actionFilter, setActionFilter] = useState("all");
  const [actorFilter, setActorFilter] = useState("all");
  const [timeFilter, setTimeFilter] = useState<"all" | "15m" | "1h" | "24h">("all");
  const [copiedId, setCopiedId] = useState(false);
  const copyTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
    };
  }, []);

  async function copyOperationId(id: string) {
    let ok = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(id);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      try {
        const el = document.createElement("textarea");
        el.value = id;
        el.className = "sr-only";
        el.setAttribute("readonly", "");
        document.body.appendChild(el);
        el.select();
        document.execCommand("copy");
        document.body.removeChild(el);
        ok = true;
      } catch {
        ok = false;
      }
    }
    if (ok) {
      setCopiedId(true);
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
      copyTimer.current = window.setTimeout(() => setCopiedId(false), 1500);
    }
  }

  function closeInspector() {
    location.hash = "commit/operations";
  }

  const stamp = (value?: number) => (value ? journalDate.format(value) : "—");
  const statusBadge = (item: OperationRecord) => {
    const tone = item.state === "accepted" || item.state === "succeeded" ? "green"
      : item.state === "rejected" || item.state === "failed" || item.state === "rolled_back" ? "red" : "amber";
    return <Badge tone={tone} dot>{tr(labels[item.state] ?? item.state)}</Badge>;
  };

  const operations = list.data?.operations ?? [];
  const uniqueActions = useMemo(() => [...new Set(operations.map(op => op.action).filter(Boolean))].sort(), [operations]);
  const uniqueActors = useMemo(() => [...new Set(operations.map(op => op.actor || "").filter(Boolean))].sort(), [operations]);
  const hasActiveFilter = stateFilter !== "all" || actionFilter !== "all" || actorFilter !== "all" || timeFilter !== "all";
  function resetFilters() {
    setStateFilter("all");
    setActionFilter("all");
    setActorFilter("all");
    setTimeFilter("all");
  }
  const filteredOps = useMemo(() => {
    const now = Date.now();
    const cutoff = timeFilter === "15m" ? now - 15 * 60_000
      : timeFilter === "1h" ? now - 60 * 60_000
      : timeFilter === "24h" ? now - 24 * 60 * 60_000
      : 0;
    return operations.filter(op => {
      if (stateFilter !== "all" && op.state !== stateFilter) return false;
      if (actionFilter !== "all" && op.action !== actionFilter) return false;
      if (actorFilter !== "all" && (op.actor || "") !== actorFilter) return false;
      if (cutoff > 0 && (op.created_ms ?? 0) < cutoff) return false;
      return true;
    });
  }, [operations, stateFilter, actionFilter, actorFilter, timeFilter]);

  function exportJson() {
    if (!filteredOps.length) return;
    const stampTag = new Date().toISOString().replace(/[:.]/g, "-");
    const payload = filteredOps.map(op => ({
      ...op,
      timestamp_noc: stamp(op.created_ms),
      target_summary: summarizeOperation(op),
      duration: formatDuration(op.created_ms, op.updated_ms),
      cli_equivalent: `lapisctl ${cliForOperation(op)}`,
    }));
    triggerDownload(
      JSON.stringify(payload, null, 2),
      "application/json;charset=utf-8",
      `lapis-operation-journal-${stampTag}.json`,
    );
  }

  function exportCsv() {
    if (!filteredOps.length) return;
    const stampTag = new Date().toISOString().replace(/[:.]/g, "-");
    const header = ["id", "timestamp", "actor", "action", "target_summary", "state", "phase", "duration", "cli_equivalent"];
    const lines = [
      header.join(","),
      ...filteredOps.map(op => [
        op.id,
        stamp(op.created_ms),
        op.actor || "",
        op.action,
        summarizeOperation(op),
        op.state,
        op.stage || "",
        formatDuration(op.created_ms, op.updated_ms),
        `lapisctl ${cliForOperation(op)}`,
      ].map(cell => csvEscape(String(cell ?? ""))).join(",")),
    ];
    triggerDownload(
      lines.join("\n") + "\n",
      "text/csv;charset=utf-8",
      `lapis-operation-journal-${stampTag}.csv`,
    );
  }

  const columns: DataTableColumn<OperationWithCli>[] = useMemo(() => [
    {
      key: "created_ms",
      label: "Timestamp",
      className: "mono tabular-nums",
      sortValue: row => row.created_ms ?? 0,
      render: row => stamp(row.created_ms),
    },
    {
      key: "actor",
      label: "Actor",
      sortValue: row => row.actor ?? "",
      render: row => row.actor || "—",
    },
    {
      key: "action",
      label: "Action",
      sortValue: row => row.action,
      render: row => (
        <a class="header-link" href={`#commit/operations?operation=${encodeURIComponent(row.id)}`} onClick={e => e.stopPropagation()}>
          {row.action}
        </a>
      ),
    },
    {
      key: "summary",
      label: "Target / Summary",
      className: "mono",
      sortValue: row => summarizeOperation(row),
      render: row => summarizeOperation(row),
    },
    {
      key: "state",
      label: "State",
      sortValue: row => row.state,
      render: row => statusBadge(row),
    },
    {
      key: "stage",
      label: "Phase",
      sortValue: row => row.stage ?? "",
      render: row => row.stage || "—",
    },
    {
      key: "duration",
      label: "Duration",
      className: "mono tabular-nums",
      align: "right",
      sortValue: row => (row.created_ms && row.updated_ms ? row.updated_ms - row.created_ms : -1),
      render: row => formatDuration(row.created_ms, row.updated_ms),
    },
    {
      key: "cli",
      label: "CLI Equivalent",
      align: "left",
      className: "mono text-left!",
      headerClassName: "text-left!",
      sortValue: row => cliForOperation(row),
      copyValue: row => `lapisctl ${cliForOperation(row)}`,
      render: row => <code class="block max-w-[280px] truncate" title={`lapisctl ${cliForOperation(row)}`}>{cliForOperation(row)}</code>,
    },
  ], []);

  return <div class="operational-page">
    <PageHeader
      title="Journal"
      subtitle="Audit daemon operations, CLI equivalents, and phase transitions."
      actions={
        <div class="inline-actions">
          {browserOperation && /^[0-9a-f]{32}$/.test(browserOperation) && browserOperation !== selected ? (
            <a class="button sm" href={`#commit/operations?operation=${encodeURIComponent(browserOperation)}`}>
              {tr("Pending request")}
            </a>
          ) : operations[0]?.id && operations[0].id !== selected ? (
            <a class="button sm" href={`#commit/operations?operation=${encodeURIComponent(operations[0].id)}`}>
              {tr("Latest action")}
            </a>
          ) : null}
          <button
            type="button"
            class="button sm"
            disabled={filteredOps.length === 0}
            title={filteredOps.length === 0 ? tr("No operations to export") : undefined}
            onClick={exportJson}
          >
            <Download size={12} aria-hidden="true" />
            <span>{tr("Export JSON")}</span>
          </button>
          <button
            type="button"
            class="button sm"
            disabled={filteredOps.length === 0}
            title={filteredOps.length === 0 ? tr("No operations to export") : undefined}
            onClick={exportCsv}
          >
            <Download size={12} aria-hidden="true" />
            <span>{tr("Export CSV")}</span>
          </button>
        </div>
      }
    />

    <Panel
      title={tr("Recent operations")}
      icon={<ClipboardList size={16} aria-hidden="true" />}
      action={
        <span class="panel-count mono tabular-nums">{filteredOps.length} / {operations.length}</span>
      }
    >
      {list.error && !operations.length ? (
        <EmptyState
          variant="unavailable"
          title="Failed to load operation journal"
          description={list.error}
        />
      ) : list.data?.available === false ? (
        <EmptyState
          variant="unavailable"
          title="Operation journal unavailable"
          description="The WebUI operation journal database is not accessible on this host."
        />
      ) : (
        <DataTable
          rows={filteredOps}
          columns={columns}
          rowKey={row => row.id}
          rowClassName={row => (row.id === selected ? "data-table-row-selected" : "")}
          searchKeys={["id", "action", "state", "actor", "stage", row => summarizeOperation(row)]}
          searchPlaceholder="Search ID, action, target, actor, or phase..."
          defaultSortKey="created_ms"
          defaultSortDir="desc"
          defaultPageSize={25}
          compact
          emptyText="No operations recorded"
          empty={
            hasActiveFilter ? (
              <EmptyState
            illustration="audit-log"
                variant="filtered-empty"
                icon={<ClipboardList size={20} />}
                title="No entries match current filters"
                description="Clear active filters to inspect all recorded operations."
                primaryAction={{ label: "Reset Filters", onClick: resetFilters, variant: "primary" }}
              />
            ) : (
              <EmptyState
            illustration="audit-log"
                variant="neutral"
                icon={<ClipboardList size={20} />}
                title="No operations recorded"
                description="Daemon configuration, commit, and mitigation actions will be audited here."
              />
            )
          }
          onRowClick={row => { location.hash = `commit/operations?operation=${row.id}`; }}
          toolbar={<>
            <select aria-label={tr("Filter by time range")} value={timeFilter} onChange={e => setTimeFilter(e.currentTarget.value as "all" | "15m" | "1h" | "24h")}>
              <option value="all">{tr("All time")}</option>
              <option value="15m">15m</option>
              <option value="1h">1h</option>
              <option value="24h">24h</option>
            </select>
            <select aria-label={tr("Filter by state")} value={stateFilter} onChange={e => setStateFilter(e.currentTarget.value)}>
              <option value="all">{tr("All states")}</option>
              {(Object.keys(labels) as OperationState[]).map(st => (
                <option key={st} value={st}>{tr(labels[st])}</option>
              ))}
            </select>
            <select aria-label={tr("Filter by action")} value={actionFilter} onChange={e => setActionFilter(e.currentTarget.value)}>
              <option value="all">{tr("All actions")}</option>
              {uniqueActions.map(act => <option key={act} value={act}>{act}</option>)}
            </select>
            {uniqueActors.length > 0 && (
              <select aria-label={tr("Filter by actor")} value={actorFilter} onChange={e => setActorFilter(e.currentTarget.value)}>
                <option value="all">{tr("All actors")}</option>
                {uniqueActors.map(act => <option key={act} value={act}>{act}</option>)}
              </select>
            )}
            {hasActiveFilter && (
              <button type="button" class="button sm" onClick={resetFilters}>{tr("Reset Filters")}</button>
            )}
          </>}
        />
      )}
    </Panel>

    {selected && (
      <Modal
        drawer
        title="Operation details"
        description={detail ? `${detail.action} · ${detail.id.slice(0, 12)}…` : selected}
        onClose={closeInspector}
        footer={
          <>
            <button type="button" class="button" onClick={closeInspector}>{tr("Close")}</button>
            {detail && (
              <button type="button" class="button" onClick={() => void copyOperationId(detail.id)}>
                {copiedId ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                <span>{copiedId ? tr("Copied ID") : tr("Copy ID")}</span>
              </button>
            )}
            {(detail?.updated_ms ?? detail?.created_ms) && (
              <a class="button primary" href={`#history?end=${(detail!.updated_ms ?? detail!.created_ms!) + 300000}`}>
                <History size={13} aria-hidden="true" />
                <span>{tr("Replay around this operation")}</span>
              </a>
            )}
          </>
        }
      >
        {detail ? (
          <div class="form-stack">
            <div class="inline-actions">
              {statusBadge(detail)}
              {detail.stage && <Badge tone="gray">{detail.stage}</Badge>}
            </div>
            <dl class="review-facts">
              <div><dt>{tr("Operation ID")}</dt><dd class="mono break-word">{detail.id}</dd></div>
              <div><dt>{tr("Action")}</dt><dd class="mono">{detail.action}</dd></div>
              <div><dt>{tr("Target / Summary")}</dt><dd class="mono break-word">{summarizeOperation(detail)}</dd></div>
              <div><dt>{tr("Actor")}</dt><dd>{detail.actor || "—"}</dd></div>
              <div><dt>{tr("Last recorded phase")}</dt><dd>{detail.stage || "—"}</dd></div>
              <div><dt>{tr("Requested")}</dt><dd class="mono tabular-nums">{stamp(detail.created_ms)}</dd></div>
              <div><dt>{tr("Updated")}</dt><dd class="mono tabular-nums">{stamp(detail.updated_ms)}</dd></div>
              <div><dt>{tr("Duration")}</dt><dd class="mono tabular-nums">{formatDuration(detail.created_ms, detail.updated_ms)}</dd></div>
              <div><dt>{tr("CLI Equivalent")}</dt><dd class="mono break-word"><code>lapisctl {cliForOperation(detail)}</code></dd></div>
            </dl>
            {(detail.state === "failed" || detail.state === "rejected" || detail.state === "rolled_back") && (
              <p class="notice" data-tone="red" role="alert">
                {String((detail as unknown as Record<string, unknown>).error ?? (detail as unknown as Record<string, unknown>).detail ?? `${tr("Operation ended with state")}: ${detail.state}`)}
              </p>
            )}
            {detail.state === "unknown" && (
              <p class="notice" data-tone="amber" role="status">
                {tr("Check the effective configuration or inventory before submitting another change.")}
              </p>
            )}
          </div>
        ) : (
          <Empty>{entry.error || tr("Reading operation…")}</Empty>
        )}
      </Modal>
    )}
  </div>;
}
