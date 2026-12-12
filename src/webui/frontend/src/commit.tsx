import { tr } from "./language";
import {
  Check,
  CheckCircle2,
  Clock3,
  Copy,
  Eye,
  GitCommitHorizontal,
  GitFork,
  Lock,
  RadioTower,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
} from "lucide-preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  ApiError, buildCandidateEtag, format, patchCandidate, policyDiff, request, useQuery,
  type AclDiffSummary, type Config, type FieldMap, type Revision, type Service,
} from "./api";
import type { DashboardView, Review, Status } from "./dashboard";
import { DataTable, type DataTableColumn } from "./data_table";
import { Badge, Empty, EmptyState, PageHeader, Modal, Notice, Panel, SummaryCard, Tabs, formValues, useConfirm, useOperation } from "./ui";

const date = new Intl.DateTimeFormat("en-GB", {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

export function policyLocked(status?: Status) {
  return Boolean(
    status?.pending_confirm ||
    status?.commit_preparing ||
    ["writing", "finishing", "retrying"].includes(status?.persistence ?? "") ||
    ["saving", "restoring", "unknown"].includes(status?.confirm_recovery ?? ""),
  );
}

type DiffKind = "added" | "modified" | "removed";
type DiffDomain = "All" | "DDoS Policy" | "ACL" | "Network";
type DiffRow = { id: string; label: string; group: string; before?: string; after?: string };
type CommitTab = "Candidate Diff & Commit" | "Revision Tree";

const COMMIT_TABS: readonly CommitTab[] = ["Candidate Diff & Commit", "Revision Tree"];
const DIFF_DOMAINS: readonly DiffDomain[] = ["All", "DDoS Policy", "ACL", "Network"];

function classifyDiff(row: DiffRow): DiffKind {
  const beforeEmpty = !row.before || row.before === "Absent";
  const afterEmpty = !row.after || row.after === "Absent" || row.after === "Removed";
  if (beforeEmpty && !afterEmpty) return "added";
  if (!beforeEmpty && afterEmpty) return "removed";
  return "modified";
}

function domainForRow(row: DiffRow): Exclude<DiffDomain, "All"> {
  if (row.group === "Access Control List") return "ACL";
  const hay = `${row.group} ${row.label}`.toLowerCase();
  if (/\b(iface|interface|nic|xdp|net|topology|vlan|mtu|egress|ingress|port|bind)\b/.test(hay)) {
    return "Network";
  }
  return "DDoS Policy";
}

function aclDiffRows(acl?: AclDiffSummary): DiffRow[] {
  if (!acl) return [];
  const rows: DiffRow[] = [];
  const flags: [keyof AclDiffSummary, string][] = [
    ["def_changed", "ACL definitions / default actions"],
    ["sets_changed", "ACL defined & aux sets"],
    ["fqdns_changed", "ACL FQDN aliases"],
    ["schedules_changed", "ACL schedules"],
    ["attaches_changed", "ACL attachment points"],
    ["endpoints_changed", "ACL endpoint groups"],
  ];
  for (const [key, label] of flags) {
    if (acl[key]) {
      rows.push({ id: `acl-meta:${key}`, label, group: "Access Control List", before: "Running", after: "Modified" });
    }
  }
  for (const rule of acl.rule_diffs ?? []) {
    const label = `ACL #${rule.acl_id} · seq ${rule.seq}`;
    const op = String(rule.op || "mod");
    rows.push({
      id: `acl-rule:${rule.acl_id}:${rule.seq}:${op}`,
      label,
      group: "Access Control List",
      before: op === "add" ? "Absent" : "Present",
      after: op === "del" ? "Removed" : rule.action !== undefined ? `action=${rule.action}` : op,
    });
  }
  if (!rows.length && acl.running_rules !== undefined && acl.candidate_rules !== undefined && acl.running_rules !== acl.candidate_rules) {
    rows.push({
      id: "acl-rule-count",
      label: "ACL rule count",
      group: "Access Control List",
      before: String(acl.running_rules),
      after: String(acl.candidate_rules),
    });
  }
  return rows;
}

function combinedPolicyDiff(review: Review | null): DiffRow[] {
  if (!review) return [];
  const local = policyDiff(review.running, review.candidate, review.running_services, review.candidate_services);
  const acl = aclDiffRows(review.diff?.acl_changes ?? review.acl_diff);
  const extraCfg: DiffRow[] = [];
  if (review.diff?.config_changes?.length && !local.length) {
    for (const item of review.diff.config_changes) {
      extraCfg.push({
        id: `daemon-cfg:${item.field}`,
        label: item.field,
        group: "Settings",
        before: item.running,
        after: item.candidate,
      });
    }
  }
  return [...local, ...extraCfg, ...acl];
}

function TrialCountdown({
  deadlineMs,
  remainingSec,
  active,
  onExpire,
}: {
  deadlineMs: number;
  remainingSec?: number | null;
  active: boolean;
  onExpire?: () => void;
}) {
  const hasShared = typeof remainingSec === "number" && Number.isFinite(remainingSec);
  const [now, setNow] = useState(() => performance.now());
  const expiredNotifiedRef = useRef(false);
  const onExpireRef = useRef(onExpire);
  onExpireRef.current = onExpire;

  useEffect(() => {
    if (hasShared) return;
    expiredNotifiedRef.current = false;
    setNow(performance.now());
  }, [deadlineMs, active, hasShared]);

  useEffect(() => {
    if (!active || hasShared) return;
    const timer = window.setInterval(() => {
      const current = performance.now();
      setNow(current);
      if (current >= deadlineMs && !expiredNotifiedRef.current) {
        expiredNotifiedRef.current = true;
        onExpireRef.current?.();
      }
    }, 250);
    return () => window.clearInterval(timer);
  }, [active, deadlineMs, hasShared]);

  useEffect(() => {
    if (!active || !hasShared) return;
    const sec = Math.max(0, Math.ceil(remainingSec));
    if (sec === 0 && !expiredNotifiedRef.current) {
      expiredNotifiedRef.current = true;
      onExpireRef.current?.();
    } else if (sec > 0) {
      expiredNotifiedRef.current = false;
    }
  }, [active, hasShared, remainingSec]);

  if (!active) return null;
  const secondsLeft = hasShared
    ? Math.max(0, Math.ceil(remainingSec))
    : Math.max(0, Math.ceil((deadlineMs - now) / 1000));
  const mins = Math.floor(secondsLeft / 60);
  const secs = secondsLeft % 60;
  const clock = `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  return secondsLeft > 0 ? (
    <span class="mono tabular-nums" role="timer" aria-live="off">
      {clock} ({secondsLeft}{" " + tr("s remaining")})
    </span>
  ) : (
    <span class="mono" role="status">{tr("Waiting for daemon after trial deadline")}</span>
  );
}

function Diff({ diff, before = "Effective", after = "Candidate" }: {
  diff: DiffRow[]; before?: string; after?: string;
}) {
  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<"all" | DiffKind>("all");
  const [domainFilter, setDomainFilter] = useState<DiffDomain>("All");
  const groups = ["Settings", "Services", "Permanent rules", "Access Control List"];

  const annotated = useMemo(
    () => diff.map(row => ({ ...row, kind: classifyDiff(row), domain: domainForRow(row) })),
    [diff],
  );

  const counts = useMemo(() => {
    let added = 0, modified = 0, removed = 0;
    for (const row of annotated) {
      if (row.kind === "added") added += 1;
      else if (row.kind === "removed") removed += 1;
      else modified += 1;
    }
    return { added, modified, removed };
  }, [annotated]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return annotated.filter(row => {
      if (domainFilter !== "All" && row.domain !== domainFilter) return false;
      if (kindFilter !== "all" && row.kind !== kindFilter) return false;
      if (!q) return true;
      return (
        row.label.toLowerCase().includes(q) ||
        row.group.toLowerCase().includes(q) ||
        (row.before ?? "").toLowerCase().includes(q) ||
        (row.after ?? "").toLowerCase().includes(q)
      );
    });
  }, [annotated, query, kindFilter, domainFilter]);

  if (!diff.length) {
    return <EmptyState
      variant="armed-clear"
      icon={<CheckCircle2 size={20} />}
      illustration="sync-check"
      title="Running and candidate policies are in sync"
      description="No uncommitted candidate changes to validate or deploy."
      primaryAction={{ label: "Policy", href: "#policy" }}
      secondaryAction={{ label: "ACL", href: "#acl" }}
    />;
  }

  return <div>
    <div class="data-table-toolbar commit-diff-toolbar">
      <div class="data-table-toolbar-left">
        <Tabs
          options={DIFF_DOMAINS}
          active={domainFilter}
          onChange={setDomainFilter}
          label={tr("Filter diff by domain")}
        />
        <div class="data-table-search">
          <Search size={14} aria-hidden="true" class="data-table-search-icon" />
          <input
            type="search"
            class="data-table-search-input"
            value={query}
            aria-label={tr("Filter diff")}
            placeholder={tr("Filter settings, values…")}
            onInput={e => setQuery(e.currentTarget.value)}
          />
          {query && (
            <button
              type="button"
              class="data-table-search-clear"
              aria-label={tr("Clear filter")}
              onClick={() => setQuery("")}
            >
              <X size={13} aria-hidden="true" />
            </button>
          )}
        </div>
        <select
          aria-label={tr("Filter by change type")}
          value={kindFilter}
          onChange={e => setKindFilter(e.currentTarget.value as "all" | DiffKind)}
        >
          <option value="all">{tr("All changes")} ({diff.length})</option>
          <option value="added">{tr("Added")} ({counts.added})</option>
          <option value="modified">{tr("Modified")} ({counts.modified})</option>
          <option value="removed">{tr("Removed")} ({counts.removed})</option>
        </select>
      </div>
      <div class="data-table-toolbar-right">
        <span class="panel-count mono">{filtered.length} / {diff.length}</span>
        {counts.added > 0 && <Badge tone="green">+{counts.added} {tr("Added")}</Badge>}
        {counts.modified > 0 && <Badge tone="amber">~{counts.modified} {tr("Modified")}</Badge>}
        {counts.removed > 0 && <Badge tone="red">-{counts.removed} {tr("Removed")}</Badge>}
      </div>
    </div>

    {filtered.length ? (
      <div class="diff-viewer" role="region" aria-label={tr("Visual configuration diff")}>
        <div class="diff-line diff-ctx">
          <span>@@</span>
          <span>{tr(before)} → {tr(after)} ({filtered.length} {tr("changes")})</span>
        </div>
        {groups.map(group => {
          const entries = filtered.filter(row => row.group === group);
          if (!entries.length) return null;
          return <div key={group}>
            <div class="diff-line diff-ctx">
              <span>#</span>
              <span>{tr(group)} ({entries.length})</span>
            </div>
            {entries.map(row => {
              const cls = row.kind === "added"
                ? "diff-line diff-add"
                : row.kind === "removed"
                  ? "diff-line diff-del"
                  : "diff-line diff-mod";
              const symbol = row.kind === "added" ? "+" : row.kind === "removed" ? "-" : "~";
              const detail = row.kind === "added"
                ? `${row.label}: ${row.after ?? ""}`
                : row.kind === "removed"
                  ? `${row.label}: ${row.before ?? ""}`
                  : `${row.label}: ${row.before ?? "Absent"} → ${row.after ?? "Absent"}`;
              return <div key={row.id} class={cls}>
                <span>{symbol}</span>
                <span>{detail}</span>
              </div>;
            })}
          </div>;
        })}
      </div>
    ) : (
      <Empty>{tr("No diff entries match your filter.")}</Empty>
    )}
  </div>;
}

type OrderedRevision = { node: Revision; depth: number };
type RevisionExtended = Revision & {
  actor?: string;
  generation?: string | number;
  gen?: string | number;
};

function revisionActor(node: Revision): string {
  const actor = (node as RevisionExtended).actor;
  return typeof actor === "string" ? actor.trim() : "";
}

function revisionGeneration(node: Revision, runningRevision?: string, runningGen?: string): string {
  const ext = node as RevisionExtended;
  const direct = ext.generation ?? ext.gen;
  if (direct !== undefined && direct !== null && String(direct).trim() !== "") {
    return String(direct).trim();
  }
  if (runningRevision && node.revision === runningRevision && runningGen) {
    return runningGen;
  }
  return "—";
}

function compareRevisionsDesc(a: Revision, b: Revision): number {
  const numA = Number(a.revision);
  const numB = Number(b.revision);
  const bothNumeric =
    Number.isFinite(numA) &&
    Number.isFinite(numB) &&
    a.revision.trim() !== "" &&
    b.revision.trim() !== "";
  if (bothNumeric && numA !== numB) return numB - numA;
  const mtimeDiff = (b.mtime ?? 0) - (a.mtime ?? 0);
  if (mtimeDiff !== 0) return mtimeDiff;
  return b.revision.localeCompare(a.revision, undefined, { numeric: true, sensitivity: "base" });
}

function revisionTree(revisions: Revision[]): OrderedRevision[] {
  const ids = new Set(revisions.map(revision => revision.revision));
  const parents = new Map<string, Revision[]>();
  for (const revision of revisions) {
    const key = revision.parent_rev && ids.has(revision.parent_rev) ? revision.parent_rev : "";
    const group = parents.get(key) ?? [];
    group.push(revision);
    parents.set(key, group);
  }
  for (const group of parents.values()) {
    group.sort(compareRevisionsDesc);
  }
  const seen = new Set<string>();
  const ordered: OrderedRevision[] = [];
  function visit(node: Revision, depth: number) {
    if (seen.has(node.revision)) return;
    seen.add(node.revision);
    ordered.push({ node, depth });
    for (const child of parents.get(node.revision) ?? []) visit(child, depth + 1);
  }
  for (const root of parents.get("") ?? []) visit(root, 0);
  const sortedOrphans = [...revisions].sort(compareRevisionsDesc);
  for (const orphan of sortedOrphans) visit(orphan, 0);
  return ordered;
}

function Revisions({ review, runningGen, canAdminAction, disabledReason, load, remove }: {
  review: Review;
  runningGen: string;
  canAdminAction: boolean;
  disabledReason: string;
  load: (revision: string) => void;
  remove: (revision: string) => void;
}) {
  const [selected, setSelected] = useState("");
  const selection = useQuery<{ config: Config; services: Service[]; meta: Revision }>(
    `revisions?rev=${encodeURIComponent(selected)}`,
    { enabled: Boolean(selected) },
  );
  const orderedRevisions = useMemo(() => revisionTree(review.revisions), [review.revisions]);
  const hasActor = useMemo(
    () => review.revisions.some(rev => Boolean(revisionActor(rev))),
    [review.revisions],
  );

  const columns: DataTableColumn<OrderedRevision>[] = useMemo(() => [
    {
      key: "revision",
      label: "Revision ID",
      className: "mono tabular-nums",
      sortValue: item => {
        const n = Number(item.node.revision);
        return Number.isFinite(n) && item.node.revision.trim() !== "" ? n : item.node.revision;
      },
      copyValue: item => item.node.revision,
      render: ({ node, depth }) => (
        <button
          type="button"
          class="revision-node mono tabular-nums"
          aria-pressed={selected === node.revision}
          onClick={e => {
            e.stopPropagation();
            setSelected(node.revision);
          }}
        >
          {Array.from({ length: Math.min(depth, 8) }, (_, index) => <i key={index} aria-hidden="true" />)}
          <GitCommitHorizontal size={14} aria-hidden="true" />
          <span>{node.revision}</span>
          {node.parent_rev && <span class="muted">← {node.parent_rev}</span>}
          {node.revision === review.running.revision && <Badge tone="green">{tr("Effective")}</Badge>}
        </button>
      ),
    },
    {
      key: "generation",
      label: "Generation",
      align: "right",
      className: "mono tabular-nums",
      headerClassName: "tabular-nums",
      sortValue: item => {
        const gen = revisionGeneration(item.node, review.running.revision, runningGen);
        const n = Number(gen);
        return Number.isFinite(n) && gen !== "" && gen !== "—" ? n : -1;
      },
      render: ({ node }) => revisionGeneration(node, review.running.revision, runningGen),
    },
    {
      key: "mtime",
      label: "Timestamp",
      className: "mono tabular-nums",
      sortValue: item => item.node.mtime ?? 0,
      render: ({ node }) => (node.mtime ? date.format(node.mtime * 1000) : "—"),
    },
    {
      key: "mode",
      label: hasActor ? "Actor / Mode" : "Mode",
      sortValue: item => {
        const actor = revisionActor(item.node);
        const mode = item.node.mode ?? "";
        return hasActor ? `${actor} ${mode}`.trim() : mode;
      },
      render: ({ node }) => {
        const actor = revisionActor(node);
        const modeBadge = node.mode ? (
          <Badge tone={node.mode === "enforce" ? "green" : "amber"}>{node.mode}</Badge>
        ) : null;
        if (!hasActor) {
          return modeBadge ?? "—";
        }
        if (!actor && !modeBadge) return "—";
        return (
          <span class="inline-actions" style={{ alignItems: "center" }}>
            <span class={actor ? undefined : "muted"}>{actor || "—"}</span>
            <span class="muted" aria-hidden="true">·</span>
            {modeBadge ?? <span class="muted">—</span>}
          </span>
        );
      },
    },
    {
      key: "label",
      label: "Description",
      sortValue: item => item.node.label ?? "",
      render: ({ node }) => node.label || "—",
    },
    {
      key: "actions",
      label: "Actions",
      sortable: false,
      align: "right",
      className: "col-actions",
      headerClassName: "col-actions",
      render: ({ node }) => {
        const isEffective = node.revision === review.running.revision;
        const restoreDisabled = !canAdminAction;
        const restoreTitle = restoreDisabled
          ? (disabledReason || tr("Admin role required"))
          : `tx restore ${node.revision}`;
        const deleteDisabled = !canAdminAction || isEffective;
        const deleteTitle = isEffective
          ? tr("Cannot delete the currently effective revision")
          : !canAdminAction
            ? (disabledReason || tr("Admin role required"))
            : `tx delete-revision ${node.revision}`;
        return (
          <div
            class="inline-actions"
            style={{ justifyContent: "flex-end" }}
            onClick={e => e.stopPropagation()}
          >
            <button
              type="button"
              class="button sm"
              onClick={() => setSelected(node.revision)}
            >
              <Eye size={12} aria-hidden="true" />
              <span>{tr("Inspect Diff")}</span>
            </button>
            <button
              type="button"
              class="button sm"
              disabled={restoreDisabled}
              title={restoreTitle}
              onClick={() => load(node.revision)}
            >
              <RotateCcw size={12} aria-hidden="true" />
              <span>{tr("Stage Restore")}</span>
            </button>
            <button
              type="button"
              class="button sm danger"
              aria-label={`${tr("Delete revision")} ${node.revision}`}
              disabled={deleteDisabled}
              title={deleteTitle}
              onClick={() => {
                remove(node.revision);
                if (selected === node.revision) setSelected("");
              }}
            >
              <Trash2 size={12} aria-hidden="true" />
              <span>{tr("Delete")}</span>
            </button>
          </div>
        );
      },
    },
  ], [selected, review.running.revision, runningGen, canAdminAction, disabledReason, load, remove, hasActor]);

  const selectedIsEffective = selected === review.running.revision;
  const modalDeleteDisabled = !canAdminAction || selectedIsEffective || !selection.data;
  const modalDeleteTitle = selectedIsEffective
    ? tr("Cannot delete the currently effective revision")
    : !canAdminAction
      ? (disabledReason || tr("Admin role required"))
      : `tx delete-revision ${selected}`;
  const modalRestoreDisabled = !canAdminAction || !selection.data;
  const modalRestoreTitle = !canAdminAction
    ? (disabledReason || tr("Admin role required"))
    : `tx restore ${selected}`;

  return <>
    <Panel
      title={tr("Revision Tree")}
      icon={<GitFork size={16} aria-hidden="true" />}
      action={<div class="inline-actions">
        <span class="panel-count">{tr("Candidate base") + " "}<b class="mono tabular-nums">{review.candidate_base_revision || "—"}</b></span>
      </div>}
    >
      {review.revisions_supported && review.revisions.length ? (
        <DataTable
          rows={orderedRevisions}
          columns={columns}
          rowKey={item => item.node.revision}
          searchKeys={[
            item => item.node.revision,
            item => revisionGeneration(item.node, review.running.revision, runningGen),
            item => item.node.parent_rev ?? "",
            item => item.node.label ?? "",
            item => revisionActor(item.node),
            item => item.node.mode ?? "",
          ]}
          searchPlaceholder="Filter revision, parent, or description..."
          defaultPageSize={25}
          compact
          emptyText="No revisions match your filter."
          onRowClick={item => setSelected(item.node.revision)}
        />
      ) : (
        <Empty>{review.revisions_supported ? tr("No saved revisions") : tr("Revision history unavailable")}</Empty>
      )}
    </Panel>

    {selected && (
      <Modal
        drawer
        wide
        title={`Compare saved revision ${selected}`}
        description={selection.data?.meta?.label || tr("Visual diff between current running policy and saved revision.")}
        onClose={() => setSelected("")}
        footer={
          <>
            <button type="button" class="button" onClick={() => setSelected("")}>{tr("Close")}</button>
            <button
              type="button"
              class="button danger"
              disabled={modalDeleteDisabled}
              title={modalDeleteTitle}
              onClick={() => {
                remove(selected);
                setSelected("");
              }}
            >
              <Trash2 size={13} aria-hidden="true" />
              <span>{tr("Delete revision")}</span>
            </button>
            <button
              type="button"
              class="button primary"
              disabled={modalRestoreDisabled}
              title={modalRestoreTitle}
              onClick={() => {
                load(selected);
                setSelected("");
              }}
            >
              <RotateCcw size={13} aria-hidden="true" />
              <span>{tr("Load into candidate")}</span>
            </button>
          </>
        }
      >
        {selection.data ? (
          <div class="form-stack">
            <Diff
              diff={policyDiff(review.running, selection.data.config, review.running_services, selection.data.services)}
              after={`Saved revision #${selected}`}
            />
          </div>
        ) : (
          <Empty>{selection.error || tr("Loading revision…")}</Empty>
        )}
      </Modal>
    )}
  </>;
}

export function CommitPage({ review, etag, status, statusStartedAt, statusReceivedAt,
  loading, error, statusError, readAt, reviewStartedAt, reviewReceivedAt, serviceProbe, operator, isAdmin, confirmRemainingSec, onChange }: {
  review: Review | null; etag: string | null; status?: Status; loading: boolean; error: string; statusError: boolean; readAt: number | null;
  statusStartedAt: number | null; statusReceivedAt: number | null;
  reviewStartedAt: number | null; reviewReceivedAt: number | null;
  serviceProbe: DashboardView["serviceProbe"]; operator: boolean; isAdmin: boolean; confirmRemainingSec?: number | null; onChange: () => void;
}) {
  const actions = useOperation(onChange);
  const instance = status?.instance_id;
  const { confirm, dialog } = useConfirm(instance);
  const [activeTab, setActiveTab] = useState<CommitTab>(() =>
    location.hash.startsWith("#commit/revisions") ? "Revision Tree" : "Candidate Diff & Commit"
  );
  useEffect(() => {
    const syncTab = () => {
      if (location.hash.startsWith("#commit/revisions")) setActiveTab("Revision Tree");
      else if (location.hash === "#commit" || location.hash === "#commit/" || location.hash.startsWith("#commit?")) setActiveTab("Candidate Diff & Commit");
    };
    window.addEventListener("hashchange", syncTab);
    return () => window.removeEventListener("hashchange", syncTab);
  }, []);
  const [commitDrawerOpen, setCommitDrawerOpen] = useState(false);
  const [validated, setValidated] = useState("");
  const [confirmPersistId, setConfirmPersistId] = useState("");
  const [trialSecondsInput, setTrialSecondsInput] = useState("60");
  const [trialLabel, setTrialLabel] = useState("");
  const [trialPersistId, setTrialPersistId] = useState("");
  const [lockTtlInput, setLockTtlInput] = useState("300");
  const [copiedNc, setCopiedNc] = useState(false);
  const copyNcTimerRef = useRef<number | null>(null);

  const parsedTrialSeconds = Number(trialSecondsInput.trim());
  const trialSeconds = Number.isFinite(parsedTrialSeconds) && parsedTrialSeconds > 0
    ? Math.max(1, Math.min(3600, Math.round(parsedTrialSeconds)))
    : 60;
  const parsedLockTtl = Number(lockTtlInput.trim());
  const lockTtl = Number.isFinite(parsedLockTtl) && parsedLockTtl > 0
    ? Math.max(10, Math.min(3600, Math.round(parsedLockTtl)))
    : 300;
  const [probeReply, setProbe] = useState<{ generation?: string; values: FieldMap } | null>(null);
  const [probeHidden, setProbeHidden] = useState(false);
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeError, setProbeError] = useState("");
  const [trialReview, setTrialReview] = useState<{
    previousRunningGen?: string; diff: DiffRow[];
  } | null>(null);
  const [trialExpired, setTrialExpired] = useState(false);
  const [postCommitReport, setPostCommitReport] = useState<{
    action: string;
    generation: string;
    persistence?: string;
    recovery?: string;
    timestamp: number;
  } | null>(null);

  const active = status?.available ? status : review?.status;
  const trial = active?.pending_confirm === true;
  const preparing = active?.commit_preparing === true;
  const recovery = active?.confirm_recovery;
  const probeState = active?.confirm_probe;
  const probeFetchable = probeState === "waiting" || probeState === "verified" || probeState === "ready";
  const saving = recovery === "saving" || ["writing", "finishing", "retrying"].includes(active?.persistence ?? "");
  const recoveryLock = saving || recovery === "restoring" || recovery === "unknown";
  const candidateLocked = active?.candidate_locked === true;
  const [visibleSince, setVisibleSince] = useState<number | null>(null);

  useEffect(() => {
    const visibilityChanged = (event: Event) => {
      if (!document.hidden) setVisibleSince(event.timeStamp);
    };
    document.addEventListener("visibilitychange", visibilityChanged);
    return () => {
      document.removeEventListener("visibilitychange", visibilityChanged);
      if (copyNcTimerRef.current !== null) window.clearTimeout(copyNcTimerRef.current);
    };
  }, []);

  useEffect(() => {
    setProbe(null);
    setProbeHidden(false);
    setProbeError("");
  }, [trial, active?.running_gen, operator, instance]);

  // Auto-fill persist_id from backend status (e.g. when trial was started from CLI).
  useEffect(() => {
    if (active?.persist_id) {
      setConfirmPersistId(active.persist_id);
    } else if (!trial && !preparing) {
      setConfirmPersistId("");
    }
  }, [active?.persist_id, trial, preparing]);

  const now = performance.now();
  const sampledAt = status?.available ? statusStartedAt : reviewStartedAt;
  const sampleAge = status?.available ? status.sample_age_ms ?? 0 : 0;
  const deadlineMs = sampledAt === null ? now : sampledAt - sampleAge + (active?.confirm_remaining_s || 0) * 1000;
  const hasSharedCountdown = typeof confirmRemainingSec === "number" && Number.isFinite(confirmRemainingSec);
  const initialSecondsLeft = hasSharedCountdown
    ? Math.max(0, Math.ceil(confirmRemainingSec))
    : Math.max(0, Math.ceil((deadlineMs - now) / 1000));

  useEffect(() => {
    if (!trial) {
      setTrialExpired(false);
    } else {
      setTrialExpired(initialSecondsLeft === 0);
    }
  }, [trial, initialSecondsLeft, deadlineMs]);

  useEffect(() => {
    if (trialExpired) setProbe(null);
  }, [trialExpired]);

  const expired = trial && trialExpired;

  // Automatically fetch /api/v1/confirm-probe when a commit-confirm trial is active.
  useEffect(() => {
    if (!operator || !trial || expired || !probeFetchable) return;
    if (probeReply && (!active?.running_gen || !probeReply.generation || probeReply.generation === active.running_gen)) {
      return;
    }
    const controller = new AbortController();
    setProbeLoading(true);
    setProbeError("");
    void request<{ probe?: FieldMap }>("confirm-probe", { signal: controller.signal })
      .then(result => {
        if (controller.signal.aborted) return;
        const values = result?.probe;
        if (values && Object.keys(values).length > 0) {
          setProbe({ generation: values.tx_id || active?.running_gen, values });
        }
      })
      .catch(err => {
        if (controller.signal.aborted) return;
        setProbeError(err instanceof Error ? err.message : tr("Confirmation probe details unavailable."));
      })
      .finally(() => {
        if (!controller.signal.aborted) setProbeLoading(false);
      });
    return () => controller.abort();
  }, [operator, trial, expired, probeFetchable, active?.running_gen, instance, probeReply]);

  const diff = useMemo(() => combinedPolicyDiff(review), [review]);
  const probe = trial && !expired && operator && probeReply?.values &&
    (!active?.running_gen || !probeReply.generation || probeReply.generation === active.running_gen)
    ? probeReply.values
    : null;
  const probeVisible = Boolean(probe && !probeHidden);

  if (!review && !preparing && !trial) {
    return <Panel title={tr("Commit")} action={<a class="button sm" href="#commit/operations">{tr("Journal")}</a>}>
      <Empty>{loading ? tr("Reading policy candidate…") : error || tr("Candidate unavailable")}</Empty>
    </Panel>;
  }

  const generation = active?.candidate_generation || review?.candidate.generation || "";
  const runningGen = active?.running_gen || review?.running.generation || "";
  const candidateEtag = buildCandidateEtag(instance, generation, etag);
  const activePersistId = (confirmPersistId.trim() || active?.persist_id || "").trim();
  const hasChanges = Boolean(
    review?.has_changes === true ||
    review?.diff?.dirty === true ||
    diff.length > 0,
  );
  const trialDiff = trial && trialReview && active?.running_gen && active.running_gen !== trialReview.previousRunningGen
    ? trialReview.diff : null;
  const freshStatus = !statusError && status?.available === true && statusReceivedAt !== null &&
    now - statusReceivedAt <= 16000 &&
    (visibleSince === null || statusStartedAt === null || statusStartedAt >= visibleSince);
  const instanceMismatch = Boolean(instance && review?.status?.instance_id && review.status.instance_id !== instance);
  const reviewing = loading || !review || reviewReceivedAt === null || instanceMismatch ||
    (visibleSince !== null && (reviewStartedAt === null || reviewStartedAt < visibleSince)) ||
    ((trial || preparing) && (reviewReceivedAt === null || now - reviewReceivedAt > 16000)) ||
    Boolean(status?.running_gen && status.running_gen !== review?.status?.running_gen);
  const lockedByOtherEarly = Boolean(
    candidateLocked &&
    active?.candidate_lock_owner &&
    !active.candidate_lock_owner.toLowerCase().includes("webui"),
  );
  const canManageLock = operator && freshStatus && !actions.busy && !error && !reviewing;
  const canWrite = canManageLock && !lockedByOtherEarly;
  const txActionDisabledReason = !operator
    ? tr("Observer access is read-only.")
    : lockedByOtherEarly
      ? `${tr("Locked by another session")} (${active?.candidate_lock_owner})`
      : !freshStatus || reviewing
        ? tr("Waiting for fresh daemon status")
        : !hasChanges
          ? tr("In sync — no candidate changes")
          : undefined;
  const recoveryGeneration = status?.candidate_generation || generation;
  const canRecover = operator && freshStatus && !actions.busy && !recoveryLock &&
    Boolean(recoveryGeneration && /^[0-9]{1,20}$/.test(recoveryGeneration));
  const checking = !freshStatus || (!trial && !preparing && Boolean(review) && reviewing);
  const probeReady = probeState === "verified" || probeState === "not_required" || probeState === "ready" || probe?.verified === "1";
  const probeTone = probeState === "verified" || probeState === "ready" || probe?.verified === "1"
    ? "green"
    : probeState === "waiting"
      ? "amber"
      : probeState === "unavailable" || probeState === "unconfigured"
        ? "red"
        : "gray";
  const probeHost = probe
    ? (probe.address || probe.host || (probe.endpoint ? probe.endpoint.split(":")[0] : "") || "")
    : "";
  const probePort = probe
    ? (probe.port || (probe.endpoint && probe.endpoint.includes(":") ? probe.endpoint.split(":").pop() : "") || "")
    : "";
  const probeEndpoint = probe
    ? (probeHost && probePort
      ? `${probeHost}:${probePort}`
      : probe.endpoint || "—")
    : "—";
  const probeNcCmd = probe && probeHost && probePort && probe.token
    ? `printf '%s\\n' '${String(probe.token).replaceAll("'", "'\\''")}' | nc ${probeHost} ${probePort}`
    : "";
  const confirmDisabled = !canWrite || recoveryLock || expired || !probeReady;
  const confirmDisabledReason = !operator
    ? tr("Operator role required")
    : lockedByOtherEarly
      ? `${tr("Locked by another session")} (${active?.candidate_lock_owner})`
      : !freshStatus
      ? tr("Waiting for fresh daemon status")
      : actions.busy
        ? tr("Operation in progress")
        : error
          ? tr("Candidate review error")
          : reviewing
            ? tr("Refreshing candidate review")
            : recoveryLock
              ? tr("Recovery or persistence in progress")
              : expired
                ? tr("Trial deadline expired")
                : !probeReady
                  ? tr("Complete TCP confirmation probe first")
                  : "";
  const rollbackDisabled = !canRecover;
  const rollbackDisabledReason = !operator
    ? tr("Operator role required")
    : !freshStatus
      ? tr("Waiting for fresh daemon status")
      : actions.busy
        ? tr("Operation in progress")
        : recoveryLock
          ? tr("Recovery or persistence in progress")
          : !(recoveryGeneration && /^[0-9]{1,20}$/.test(recoveryGeneration))
            ? tr("Candidate generation unavailable")
            : "";
  const trialActionReason = confirmDisabled && rollbackDisabled && confirmDisabledReason === rollbackDisabledReason
    ? confirmDisabledReason
    : confirmDisabled
      ? confirmDisabledReason
      : rollbackDisabled
        ? rollbackDisabledReason
        : "";
  const probeStatusLabel = probe?.verified === "1" || probeState === "verified"
    ? tr("Verified")
    : probeState === "ready"
      ? tr("Ready")
      : probeState === "waiting"
        ? tr("Waiting for token")
        : (probeState || tr("Unknown"));
  const lockedByOther = Boolean(
    candidateLocked &&
    active?.candidate_lock_owner &&
    !active.candidate_lock_owner.toLowerCase().includes("webui"),
  );
  const revisionActionDisabledReason = !isAdmin
    ? tr("Admin role required")
    : lockedByOther
      ? `${tr("Locked by another session")} (${active?.candidate_lock_owner})`
      : policyLocked(active)
        ? tr("Locked while commit trial or persistence is active")
        : !canWrite
          ? tr("Waiting for fresh daemon status")
          : "";
  const canAdminRevisionAction = Boolean(canWrite && isAdmin && !policyLocked(active) && !lockedByOther);
  const preparationResult = active?.commit_preparation;
  const phase = (trial && !expired) ? "Trial active"
    : checking ? "Waiting for current daemon status"
    : preparing ? preparationResult === "cancelling" ? "Cancelling preparation" : "Preparing trial"
    : saving ? active?.persistence === "retrying" ? "Retrying configuration persistence" : "Saving configuration"
    : recovery === "restoring" ? "Restoring prior policy"
    : recovery === "unknown" ? "Waiting for recovery status"
    : trial ? !expired ? "Trial active" : "Waiting for daemon after trial deadline"
    : active?.persistence === "failed" ? "Persistence failed"
    : preparationResult === "failed" ? "Preparation failed"
    : preparationResult === "timeout" ? "Preparation timed out"
    : preparationResult === "cancelled" ? "Preparation cancelled"
    : hasChanges ? "Candidate ready for review" : "In sync";

  const commitCliCmd = [
    `tx commit --timeout ${trialSeconds || 60}`,
    trialPersistId.trim() ? `--persist-id ${trialPersistId.trim()}` : "",
    trialLabel.trim() ? `--label "${trialLabel.trim().replaceAll('"', '\\"')}"` : "",
  ].filter(Boolean).join(" ");
  const confirmCliCmd = activePersistId ? `tx confirm --persist-id ${activePersistId}` : "tx confirm";
  const rollbackCliCmd = activePersistId ? `tx rollback --persist-id ${activePersistId}` : "tx rollback";

  function runValidate() {
    if (!canWrite || !hasChanges) return;
    setValidated("");
    void actions.run(
      () => request<{ generation?: string }>("validate", { instance, body: { generation } }),
      "Candidate validation passed.",
    ).then(result => {
      if (result) setValidated(result.generation || generation);
    });
  }

  function mutate(path: string, title: string, detail: string, label: string, extraBody: Record<string, unknown> = {}) {
    const isRecovery = path === "rollback" || path === "cancel-commit";
    const expectedGeneration = isRecovery ? recoveryGeneration : generation;
    if (!(isRecovery ? canRecover : canWrite) || !expectedGeneration) return;
    confirm({
      title, detail, label,
      run: () => {
        void actions.run(() => request<{ persistence?: string; recovery?: string; journal_available?: boolean }>(
          path, { instance, body: { generation: expectedGeneration, ...extraBody } }), result => {
            const message = result.recovery === "pending" ? "Rollback accepted. Restoring the prior policy."
              : result.persistence === "pending" ? "Trial confirmed. Saving configuration is pending." : `${label} requested.`;
            return result.journal_available === false ? `${tr(message)} ${tr("The WebUI journal is unavailable.")}` : message;
          }).then(result => {
          if (result) {
            setValidated("");
            setPostCommitReport({
              action: label,
              generation: expectedGeneration,
              persistence: result.persistence,
              recovery: result.recovery,
              timestamp: Date.now(),
            });
          }
        });
      },
    });
  }

  function loadRevision(saved: string) {
    if (!canAdminRevisionAction || !/^\d+$/.test(saved)) return;
    confirm({
      title: `Load saved revision ${saved} into candidate?`,
      detail: "This replaces the shared candidate settings and services. The effective policy continues until a trial starts.",
      label: "Load into candidate",
      run: () => {
        void actions.run(async () => {
          try {
            return await patchCandidate({ restore: saved }, candidateEtag);
          } catch (err) {
            if (err instanceof ApiError && err.status === 412) onChange();
            throw err;
          }
        }, "Saved revision staged in candidate.").then(result => {
          if (result) {
            setValidated("");
            setActiveTab("Candidate Diff & Commit");
          }
        });
      },
    });
  }

  function deleteRevision(saved: string) {
    if (!canAdminRevisionAction || !/^\d+$/.test(saved)) return;
    confirm({
      title: `Delete saved revision ${saved}?`,
      detail: "Permanently removes this saved revision from the daemon history (Admin).",
      label: "Delete revision",
      run: () => {
        void actions.run(
          () => request("revision-delete", { instance, body: { revision: saved, generation } }),
          `Revision ${saved} deleted.`,
        );
      },
    });
  }

  function startTrial(event: SubmitEvent) {
    const data = formValues(event);
    if (!canWrite || validated !== generation || !hasChanges) return;
    const seconds = Number(data.get("seconds"));
    const label = String(data.get("label") ?? "").trim();
    const persistId = String(data.get("persist_id") ?? "").trim();
    const body: Record<string, unknown> = { generation, seconds, label };
    if (persistId) body.persist_id = persistId;
    confirm({
      title: "Start policy trial?",
      detail: `Activate generation ${generation} for up to ${seconds} seconds${persistId ? ` (persist-id: ${persistId})` : ""}. An unconfirmed trial reverts automatically.`,
      label: "Start trial",
      run: () => {
        void actions.run(
          () => request<{ persist_id?: string }>("commit", { instance, body }),
          "Trial requested. Watch preparation and TCP probe status.",
        ).then(result => {
          if (result) {
            setTrialReview({ previousRunningGen: runningGen, diff });
            if (result.persist_id) setConfirmPersistId(result.persist_id);
            else if (persistId) setConfirmPersistId(persistId);
            setValidated("");
            setCommitDrawerOpen(false);
            setPostCommitReport({
              action: "Commit-Confirm Trial",
              generation,
              persistence: "trial_active",
              timestamp: Date.now(),
            });
          }
        });
      },
    });
  }

  function toggleProbeDetails() {
    if (probeVisible) {
      setProbeHidden(true);
      return;
    }
    if (probe) {
      setProbeHidden(false);
      return;
    }
    setProbeHidden(false);
    setProbeError("");
    void actions.run(() => request<{ probe?: FieldMap }>("confirm-probe")).then(result => {
      const values = result?.probe;
      if (values && Object.keys(values).length > 0) {
        setProbe({ generation: values.tx_id || active?.running_gen, values });
      }
    });
  }

  async function copyNcCommand() {
    if (!probeNcCmd) return;
    let ok = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(probeNcCmd);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      try {
        const el = document.createElement("textarea");
        el.value = probeNcCmd;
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
      setCopiedNc(true);
      if (copyNcTimerRef.current !== null) window.clearTimeout(copyNcTimerRef.current);
      copyNcTimerRef.current = window.setTimeout(() => setCopiedNc(false), 1500);
    }
  }

  const aclSummary = review?.diff?.acl_changes ?? review?.acl_diff;
  const capacityItems = [
    { label: "Effective Revision", value: review?.running.revision || "—", mono: true },
    { label: "Running / Candidate Gen", value: `${runningGen || "—"} / ${generation || "—"}`, mono: true },
    {
      label: "Pending Changes",
      value: <Badge tone={hasChanges ? "amber" : "green"}>{diff.length} {tr("items")}</Badge>,
    },
    {
      label: "ACL Rules (Run → Cand)",
      value: aclSummary?.running_rules !== undefined || aclSummary?.candidate_rules !== undefined
        ? `${aclSummary?.running_rules ?? "—"} → ${aclSummary?.candidate_rules ?? "—"}`
        : "—",
      mono: true,
    },
    {
      label: "Protected Services",
      value: `${review?.running_services.length ?? 0} → ${review?.candidate_services.length ?? 0}`,
      mono: true,
    },
    {
      label: "Persistence",
      value: <Badge tone={active?.persistence === "failed" ? "red" : saving ? "amber" : "green"}>{active?.persistence || tr("Idle")}</Badge>,
    },
  ];

  return <div class="operational-page">
    <PageHeader
      title="Commits"
      subtitle="Review visual diff, manage RFC 6241 candidate lock, and run reversible commit-confirm trials."
      badge={
        <span role="status">
          <Badge tone={checking || error || trial || preparing || recoveryLock || hasChanges ? "amber" : "green"} dot>
            {tr(phase)}
          </Badge>
        </span>
      }
      actions={
        <a class="button sm" href="#commit/operations">{tr("Journal")}</a>
      }
    />

    <div class="page-tab-bar commit-tab-bar">
    <Tabs
      options={COMMIT_TABS}
      active={activeTab}
      idPrefix="commit"
      panelId="commit-tabpanel"
      onChange={next => {
        setActiveTab(next);
        location.hash = next === "Revision Tree" ? "commit/revisions" : "commit";
      }}
      label={tr("Commit sections")}
      variant="underline"
    />
      {!trial && activeTab === "Candidate Diff & Commit" && <div class="commit-tx-actions" role="region" aria-label={tr("Transaction controls")}>
      <div class="inline-actions">
        <Badge tone={candidateLocked ? "amber" : "green"} dot>
          {candidateLocked
            ? (active?.candidate_lock_owner ? `${tr("Locked by")} ${active.candidate_lock_owner}` : tr("Locked"))
            : tr("Unlocked")}
        </Badge>
        {operator && !candidateLocked && (
          <button
            type="button"
            class="button sm"
            disabled={!canWrite}
            title={!canWrite ? txActionDisabledReason : undefined}
            onClick={() => {
              void actions.run(() => request("lock", { instance, body: { ttl_s: lockTtl } }), "Candidate locked.");
            }}
          >
            <Lock size={12} aria-hidden="true" />
            <span>{tr("Lock")}</span>
          </button>
        )}
        {operator && candidateLocked && (
          <>
            <button
              type="button"
              class="button sm"
              disabled={!(canManageLock && (isAdmin || !lockedByOtherEarly))}
              title={!(canManageLock && (isAdmin || !lockedByOtherEarly)) ? txActionDisabledReason : undefined}
              onClick={() => {
                void actions.run(() => request("unlock", { instance, body: {} }), "Candidate unlocked.");
              }}
            >
              <Unlock size={12} aria-hidden="true" />
              <span>{tr("Unlock")}</span>
            </button>
            {isAdmin && (
              <button
                type="button"
                class="button sm danger"
                disabled={!canManageLock}
                title={!canManageLock ? txActionDisabledReason : undefined}
                onClick={() => confirm({
                  title: "Unlock and discard dirty candidate?",
                  detail: "Releases the candidate lock and discards all uncommitted changes in the shared candidate (Admin).",
                  label: "Unlock & discard",
                  run: () => {
                    void actions.run(
                      () => request("unlock", { instance, body: { discard_dirty: true } }),
                      "Candidate unlocked and dirty edits discarded.",
                    );
                  },
                })}
              >
                {tr("Unlock & discard")}
              </button>
            )}
          </>
        )}
      </div>
        <span class="commit-tx-divider" aria-hidden="true" />
      <div class="inline-actions">
        {operator && review && !preparing && !trial && !recoveryLock && (
          <>
            <button
              type="button"
              class="button sm"
              disabled={!canWrite || !hasChanges}
              title={!canWrite || !hasChanges ? txActionDisabledReason : undefined}
              onClick={runValidate}
            >
              <ShieldCheck size={12} aria-hidden="true" />
              <span>{validated === generation ? tr("Validated") : tr("Validate")}</span>
            </button>
            {hasChanges && (
              <button
                type="button"
                class="button sm danger"
                disabled={!canWrite}
                title={!canWrite ? txActionDisabledReason : undefined}
                onClick={() => mutate(
                  "discard",
                  "Discard candidate?",
                  "Replace the shared candidate with the current running policy.",
                  "Discard",
                )}
              >
                {tr("Discard Candidate")}
              </button>
            )}
            <button
              type="button"
              class="button sm primary"
              disabled={!canWrite || !hasChanges}
              title={!canWrite || !hasChanges ? txActionDisabledReason : undefined}
              onClick={() => setCommitDrawerOpen(true)}
            >
              <GitCommitHorizontal size={12} aria-hidden="true" />
              <span>{tr("Commit / Commit-Confirm")}</span>
            </button>
          </>
        )}
        {!operator && <span class="muted">{tr("Observer access is read-only.")}</span>}
      </div>
    </div>}
    </div>
    <Notice notice={actions.notice} />
    <div id="commit-tabpanel" role="tabpanel" aria-labelledby={`commit-tab-${activeTab === "Revision Tree" ? 1 : 0}`} class="operational-tabpanel">
    {error && review && (
      <p class="notice" data-tone="red" role="alert">
        {error}{readAt && ` Last read ${date.format(readAt)}.`}
      </p>
    )}

    {/* 4-Step Transaction Stepper */}
    {(hasChanges || trial || preparing || saving || recovery === "restoring") && activeTab === "Candidate Diff & Commit" && (
      <ol class="commit-stepper" aria-label={tr("Commit transaction workflow")}>
        <li data-state={hasChanges || trial || preparing || saving || validated === generation ? "done" : "current"}><span>1</span>{tr("Review Diff")}</li>
        <li data-state={validated === generation || trial || preparing || saving ? "done" : hasChanges ? "current" : "pending"}><span>2</span>{tr("Validate")}</li>
        <li data-state={(trial && probeReady) || saving ? "done" : (trial || preparing) ? "current" : "pending"}><span>3</span>{tr("Trial & Probe")}</li>
        <li data-state={saving || (trial && probeReady && !expired) ? "current" : "pending"}><span>4</span>{tr("Confirm")}</li>
      </ol>
    )}

    {/* Commit-Confirm Active Banner */}
    {(trial || preparing) && (
      <div class="confirm-banner" role="status">
        <div class="inline-actions">
          <Clock3 size={15} aria-hidden="true" />
          <strong>{preparing ? tr("Preparing commit-confirm trial…") : tr("Commit-Confirm Trial Active")}</strong>
          <TrialCountdown
            deadlineMs={deadlineMs}
            remainingSec={confirmRemainingSec}
            active={trial}
            onExpire={() => setTrialExpired(true)}
          />
          <Badge tone={probeTone} dot>
            {tr("TCP Probe")}: {probeStatusLabel}
          </Badge>
        </div>

        <div class="inline-actions">
          {operator && trial && probeFetchable && (
            <button
              type="button"
              class="button sm"
              disabled={probeVisible ? false : (actions.busy || probeLoading || expired)}
              onClick={toggleProbeDetails}
            >
              <RadioTower size={12} aria-hidden="true" />
              <span>{probeVisible ? tr("Hide probe") : tr("Probe details")}</span>
            </button>
          )}
          {operator && preparing && (
            <button
              type="button"
              class="button sm danger"
              disabled={!canRecover || active?.commit_preparation === "cancelling"}
              title={rollbackDisabledReason || undefined}
              onClick={() => mutate(
                "cancel-commit",
                "Cancel trial preparation?",
                "Stop the daemon request before trial activation.",
                "Cancel preparation",
                activePersistId ? { persist_id: activePersistId } : {},
              )}
            >
              {tr("Cancel preparation")}
            </button>
          )}
          {operator && trial && (
            <>
              <button
                type="button"
                class="button sm primary"
                disabled={confirmDisabled}
                title={confirmDisabledReason || confirmCliCmd}
                onClick={() => mutate(
                  "confirm",
                  "Confirm trial?",
                  "Make the active trial policy persistent.",
                  "Confirm",
                  activePersistId ? { persist_id: activePersistId } : {},
                )}
              >
                <CheckCircle2 size={12} aria-hidden="true" />
                <span>{tr("Confirm Now")}</span>
              </button>
              <button
                type="button"
                class="button sm danger"
                disabled={rollbackDisabled}
                title={rollbackDisabledReason || rollbackCliCmd}
                onClick={() => mutate(
                  "rollback",
                  "Roll back trial?",
                  "Restore the policy that preceded this trial.",
                  "Rollback",
                  activePersistId ? { persist_id: activePersistId } : {},
                )}
              >
                <RotateCcw size={12} aria-hidden="true" />
                <span>{tr("Cancel / Rollback")}</span>
              </button>
              {trialActionReason && (
                <span class="muted text-[11px]" role="status">
                  {trialActionReason}
                </span>
              )}
            </>
          )}
        </div>
      </div>
    )}

    {activeTab === "Candidate Diff & Commit" ? (
      <div class="commit-columns">
        <Panel
          className="commit-comparison"
          title={trialDiff ? tr("Trial changes") : tr("Effective vs Candidate")}
          icon={<GitCommitHorizontal size={16} aria-hidden="true" />}
          action={review && <div class="inline-actions">
            <span class="panel-count mono">
              {tr("Rev")} {review.running.revision} · {tr("Run")} {runningGen || "—"} · {tr("Draft")} {generation}
            </span>
          </div>}
        >
          {review ? (
            diff.length || trialDiff?.length ? (
              <Diff
                diff={trialDiff ?? diff}
                before={trialDiff ? "Before trial" : "Effective"}
                after={trialDiff ? "Trial policy" : "Candidate"}
              />
            ) : hasChanges ? (
              <Empty>{tr("Candidate differs from running policy (authoritative diff reports pending changes).")}</Empty>
            ) : (
              <EmptyState
                variant="armed-clear"
                icon={<CheckCircle2 size={20} />}
                illustration="sync-check"
      title="Running and candidate policies are in sync"
                description="No uncommitted candidate changes to validate or deploy."
                facts={review ? [
                  { label: "Revision", value: `#${review.running.revision}`, tone: "blue" },
                  { label: "Lock", value: candidateLocked ? tr("Locked") : tr("Unlocked"), tone: candidateLocked ? "amber" : "green" },
                ] : undefined}
                primaryAction={{ label: "Policy", href: "#policy" }}
                secondaryAction={{ label: "ACL", href: "#acl" }}
              />
            )
          ) : (
            <Empty>{loading ? tr("Reading policy candidate…") : error || tr("Candidate unavailable")}</Empty>
          )}
        </Panel>

        <aside class="commit-rail" aria-label={tr("Commit summary and controls")}>
          <SummaryCard
            title={postCommitReport ? `${tr("Post-Commit Status")} (${tr(postCommitReport.action)})` : tr("Transaction & Capacity Summary")}
            items={postCommitReport ? [
              ...capacityItems,
              { label: "Last Transaction", value: `${tr(postCommitReport.action)} · gen ${postCommitReport.generation}`, mono: true },
              { label: "Recorded", value: date.format(postCommitReport.timestamp), mono: true },
            ] : capacityItems}
          />

          <Panel
            title={tr("Candidate Lock (RFC 6241)")}
            icon={candidateLocked ? <Lock size={16} aria-hidden="true" /> : <Unlock size={16} aria-hidden="true" />}
            action={candidateLocked ? <Badge tone="amber">{tr("Locked")}</Badge> : undefined}
          >
            <div class="panel-form form-stack">
              {candidateLocked && (
                <p class="muted">
                  {`${tr("Candidate is currently locked.")}${active?.candidate_lock_owner ? ` Owner: ${active.candidate_lock_owner}.` : ""}`}
                </p>
              )}
              {operator && !candidateLocked && (
                <div class="form-row">
                  <label>{tr("Lease TTL (s)")}
                    <input
                      type="number"
                      min={10}
                      max={3600}
                      value={lockTtlInput}
                      disabled={!canWrite}
                      onInput={event => setLockTtlInput(event.currentTarget.value)}
                    />
                  </label>
                  <button
                    type="button"
                    class="button sm"
                    disabled={!canWrite}
                    title={!canWrite ? txActionDisabledReason : undefined}
                    onClick={() => {
                      void actions.run(() => request("lock", { instance, body: { ttl_s: lockTtl } }), "Candidate locked.");
                    }}
                  >
                    <Lock size={13} aria-hidden="true" />
                    <span>{tr("Lock candidate")}</span>
                  </button>
                </div>
              )}
            </div>
          </Panel>

          <Panel title={tr("TCP Confirm Probe")} icon={<RadioTower size={16} aria-hidden="true" />}>
            <div class="panel-form form-stack">
              <Badge tone={probeTone} dot>
                {probeStatusLabel}
              </Badge>
              {operator && trial && (
                <label>{tr("Persist ID")}
                  <input
                    type="text"
                    maxLength={32}
                    value={confirmPersistId}
                    placeholder={tr("Auto-filled if required")}
                    disabled={!canWrite || recoveryLock}
                    onInput={event => setConfirmPersistId(event.currentTarget.value)}
                  />
                </label>
              )}
              {trial && !expired && probeLoading && !probe && (
                <p class="muted">{tr("Fetching TCP confirm probe details…")}</p>
              )}
              {trial && !expired && probeError && !probe && (
                <p class="notice" data-tone="amber" role="status">{probeError}</p>
              )}
              {trial && !expired && probeVisible && probe && (
                <>
                  <dl class="review-facts">
                    <div><dt>{tr("Endpoint")}</dt><dd class="mono">{probeEndpoint}</dd></div>
                    <div><dt>{tr("Token")}</dt><dd class="mono break-word">{probe.token || "—"}</dd></div>
                    <div><dt>{tr("Status")}</dt><dd>{probeStatusLabel}</dd></div>
                    <div><dt>{tr("Verified")}</dt><dd>{probe.verified === "1" ? tr("Yes") : tr("No")}</dd></div>
                  </dl>
                  {probeNcCmd && (
                    <div class="inline-actions">
                      <button
                        type="button"
                        class="button sm"
                        title={probeNcCmd}
                        onClick={() => void copyNcCommand()}
                      >
                        {copiedNc ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
                        <span>{copiedNc ? tr("Copied nc command") : tr("Copy nc command")}</span>
                      </button>
                    </div>
                  )}
                </>
              )}
              <p class="muted">
                {tr("Protected service probe") + ": "}
                <span class="mono">
                  {serviceProbe?.available && serviceProbe.total_requested > 0
                    ? `${format(serviceProbe.overall_sr_pct)}% · ${serviceProbe.freshness}`
                    : "—"}
                </span>
              </p>
            </div>
          </Panel>
        </aside>
      </div>
    ) : (
      review && (
        <Revisions
          review={review}
          runningGen={runningGen}
          canAdminAction={canAdminRevisionAction}
          disabledReason={revisionActionDisabledReason}
          load={loadRevision}
          remove={deleteRevision}
        />
      )
    )}
    </div>

    {/* Commit / Commit-Confirm Right Slide-Over Drawer */}
    {commitDrawerOpen && operator && review && !preparing && !trial && !recoveryLock && (
      <Modal
        drawer
        title="Commit / Commit-Confirm Trial"
        description={`Stage and activate candidate generation ${generation} (${diff.length} pending changes).`}
        onClose={() => setCommitDrawerOpen(false)}
        footer={
          <>
            <button type="button" class="button" onClick={() => setCommitDrawerOpen(false)}>
              {tr("Cancel")}
            </button>
            <button
              type="button"
              class="button"
              disabled={!canWrite || !hasChanges}
              title={!canWrite || !hasChanges ? txActionDisabledReason : undefined}
              onClick={runValidate}
            >
              <ShieldCheck size={13} aria-hidden="true" />
              <span>{validated === generation ? tr("Validated") : tr("Validate candidate")}</span>
            </button>
            <button
              type="submit"
              form="lapis-commit-trial-form"
              class="button primary"
              disabled={!canWrite || !hasChanges || validated !== generation}
              title={(!canWrite || !hasChanges) ? txActionDisabledReason : validated !== generation ? tr("Validate before starting trial") : undefined}
            >
              <GitCommitHorizontal size={13} aria-hidden="true" />
              <span>{tr("Start trial")}</span>
            </button>
          </>
        }
      >
        <form id="lapis-commit-trial-form" class="form-stack" onSubmit={startTrial}>
          <div class="inline-actions">
            <Badge tone={validated === generation ? "green" : "amber"} dot>
              {validated === generation ? tr("Validation passed") : tr("Validate before starting trial")}
            </Badge>
            <Badge tone="amber">{diff.length} {tr("changes")}</Badge>
          </div>

          <label>{tr("Confirmation window (seconds)")}
            <input
              name="seconds"
              type="number"
              min={1}
              max={3600}
              step={1}
              value={trialSecondsInput}
              required
              disabled={!canWrite}
              onInput={e => setTrialSecondsInput(e.currentTarget.value)}
            />
          </label>

          <label>{tr("Commit description / Revision note")}
            <input
              name="label"
              maxLength={95}
              pattern="[^|]*"
              value={trialLabel}
              placeholder={tr("Optional change description")}
              disabled={!canWrite}
              onInput={e => setTrialLabel(e.currentTarget.value)}
            />
          </label>

          <label>{tr("Persist ID (optional)")}
            <input
              name="persist_id"
              maxLength={32}
              pattern="[A-Za-z0-9._-]*"
              value={trialPersistId}
              placeholder={tr("Optional (e.g. change-123)")}
              disabled={!canWrite}
              onInput={e => setTrialPersistId(e.currentTarget.value)}
            />
          </label>

          <dl class="review-facts">
            <div><dt>{tr("Effective rev")}</dt><dd class="mono">{review.running.revision}</dd></div>
            <div><dt>{tr("Draft generation")}</dt><dd class="mono">{generation}</dd></div>
            <div><dt>{tr("Auto-revert")}</dt><dd class="mono">{trialSeconds}s</dd></div>
          </dl>

        </form>
      </Modal>
    )}

    {dialog}
  </div>;
}
