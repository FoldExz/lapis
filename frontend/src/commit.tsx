import { tr } from "./language";
import { Clock3, GitCommitHorizontal, GitFork, RadioTower } from "lucide-preact";
import { useEffect, useState } from "preact/hooks";
import { format, policyDiff, request, stage, useQuery, type Config, type FieldMap, type Revision, type Service } from "./api";
import type { DashboardView, Review, Status } from "./dashboard";
import { Badge, Empty, Notice, Panel, formValues, useConfirm, useOperation } from "./ui";

const date = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short" });

export function policyLocked(status?: Status) {
  return Boolean(status?.pending_confirm || status?.commit_preparing || ["writing", "finishing", "retrying"].includes(status?.persistence ?? "") ||
    ["saving", "restoring", "unknown"].includes(status?.confirm_recovery ?? ""));
}

function Diff({ diff, before = "Effective", after = "Candidate" }: {
  diff: ReturnType<typeof policyDiff>; before?: string; after?: string;
}) {
  return diff.length ? <div class="table-scroll"><table class="diff-table">
    <thead><tr><th>{tr("Setting")}</th><th>{tr(before)}</th><th>{tr(after)}</th></tr></thead>
    {["Settings", "Services", "Permanent rules"].map(group => {
      const entries = diff.filter(row => row.group === group);
      return entries.length > 0 && <tbody key={group}>
        <tr class="diff-group"><th scope="rowgroup" colSpan={3}>{group}</th></tr>
        {entries.map(row => <tr key={row.id} data-draft="true"><th scope="row">{row.label}</th>
          <td class="mono">{row.before ?? "Absent"}</td><td class="mono">{row.after ?? "Absent"}</td></tr>)}
      </tbody>;
    })}
  </table></div> : <Empty>{tr("Effective and candidate values match.")}</Empty>;
}

function revisionTree(revisions: Revision[]) {
  const ids = new Set(revisions.map(revision => revision.revision));
  const parents = new Map<string, Revision[]>();
  for (const revision of revisions) {
    const key = revision.parent_rev && ids.has(revision.parent_rev) ? revision.parent_rev : "";
    const group = parents.get(key) ?? [];
    group.push(revision);
    parents.set(key, group);
  }
  const seen = new Set<string>();
  const ordered: { node: Revision; depth: number }[] = [];
  function visit(node: Revision, depth: number) {
    if (seen.has(node.revision)) return;
    seen.add(node.revision);
    ordered.push({ node, depth });
    for (const child of parents.get(node.revision) ?? []) visit(child, depth + 1);
  }
  for (const root of parents.get("") ?? []) visit(root, 0);
  for (const orphan of revisions) visit(orphan, 0);
  return ordered;
}

function Revisions({ review, canLoad, load }: { review: Review; canLoad: boolean; load: (revision: string) => void }) {
  const [selected, setSelected] = useState("");
  const selection = useQuery<{ config: Config; services: Service[]; meta: Revision }>(`revision?rev=${encodeURIComponent(selected)}`, { enabled: Boolean(selected) });
  return <>
    <Panel title={tr("Revision Tree")} icon={<GitFork size={17} />}
      action={<span class="panel-count">{tr("Candidate base") + " "}<b class="mono">{review.candidate_base_revision || "—"}</b></span>}>
      {review.revisions_supported && review.revisions.length ? <div class="table-scroll"><table>
        <thead><tr><th>{tr("Revision")}</th><th>{tr("Parent")}</th><th>{tr("Saved")}</th><th>{tr("Note")}</th></tr></thead>
        <tbody>{revisionTree(review.revisions).map(({ node, depth }) => <tr key={node.revision}>
          <th scope="row"><button type="button" class="revision-node mono" aria-pressed={selected === node.revision}
            onClick={() => setSelected(selected === node.revision ? "" : node.revision)}>
            {Array.from({ length: Math.min(depth, 8) }, (_, index) => <i key={index} aria-hidden="true" />)}
            <GitCommitHorizontal size={16} />{node.revision}
            {node.revision === review.running.revision && <Badge tone="green">{tr("Effective revision")}</Badge>}
          </button></th>
          <td class="mono">{node.parent_rev || "—"}</td><td>{node.mtime ? date.format(node.mtime * 1000) : "—"}</td><td>{node.label || "—"}</td>
        </tr>)}</tbody>
      </table></div> : <Empty>{review.revisions_supported ? tr("No saved revisions") : tr("Revision history unavailable")}</Empty>}
    </Panel>
    {selected && <Panel title={`Compare saved revision ${selected}`} icon={<GitCommitHorizontal size={17} />}
      action={canLoad && selection.data && <button type="button" class="button" onClick={() => load(selected)}>{tr("Load into candidate")}</button>}>
      {selection.data ? <Diff diff={policyDiff(review.running, selection.data.config, review.running_services, selection.data.services)} after="Saved revision" />
        : <Empty>{selection.error || tr("Loading revision…")}</Empty>}
    </Panel>}
  </>;
}

export function CommitPage({ review, status, statusStartedAt, statusReceivedAt,
  loading, error, statusError, readAt, reviewStartedAt, reviewReceivedAt, serviceProbe, operator, onChange }: {
  review: Review | null; status?: Status; loading: boolean; error: string; statusError: boolean; readAt: number | null;
  statusStartedAt: number | null; statusReceivedAt: number | null;
  reviewStartedAt: number | null; reviewReceivedAt: number | null;
  serviceProbe: DashboardView["serviceProbe"]; operator: boolean; onChange: () => void;
}) {
  const actions = useOperation(onChange);
  const instance = status?.instance_id;
  const { confirm, dialog } = useConfirm(instance);
  const [validated, setValidated] = useState("");
  const [probeReply, setProbe] = useState<{ generation?: string; values: FieldMap } | null>(null);
  const [trialReview, setTrialReview] = useState<{
    candidateGeneration: string; previousBundle?: string; diff: ReturnType<typeof policyDiff>;
  } | null>(null);
  const active = status?.available ? status : review?.status;
  const trial = active?.pending_confirm === true;
  const preparing = active?.commit_preparing === true;
  const recovery = active?.confirm_recovery;
  const probeState = active?.confirm_probe;
  const saving = recovery === "saving" || ["writing", "finishing", "retrying"].includes(active?.persistence ?? "");
  const recoveryLock = saving || recovery === "restoring" || recovery === "unknown";
  const [, setClock] = useState(0);
  const [visibleSince, setVisibleSince] = useState<number | null>(null);
  useEffect(() => {
    const visibilityChanged = (event: Event) => {
      if (!document.hidden) setVisibleSince(event.timeStamp);
    };
    document.addEventListener("visibilitychange", visibilityChanged);
    return () => document.removeEventListener("visibilitychange", visibilityChanged);
  }, []);
  useEffect(() => {
    if (!trial && !preparing) return;
    const timer = window.setInterval(() => setClock(performance.now()), 250);
    return () => window.clearInterval(timer);
  }, [trial, preparing]);
  useEffect(() => { setProbe(null); }, [trial, active?.running_gen, operator, instance]);
  const clock = performance.now();
  const sampledAt = status?.available ? statusStartedAt : reviewStartedAt;
  const receivedAt = status?.available ? statusReceivedAt : reviewReceivedAt;
  const sampleAge = status?.available ? status.sample_age_ms ?? 0 : 0;
  const deadline = sampledAt === null ? clock : sampledAt - sampleAge + (active?.confirm_remaining_s || 0) * 1000;
  const secondsLeft = Math.max(0, Math.ceil((deadline - clock) / 1000));
  const expired = trial && secondsLeft === 0;
  useEffect(() => { if (expired) setProbe(null); }, [expired]);
  const probe = trial && !expired && operator && probeReply?.generation === active?.running_gen ? probeReply?.values : null;

  if (!review && !preparing && !trial) {
    return <Panel title={tr("Commit")} action={<a class="button" href="#commit/operations">{tr("Operation journal")}</a>}>
      <Empty>{loading ? tr("Reading policy candidate…") : error || tr("Candidate unavailable")}</Empty>
    </Panel>;
  }

  const generation = review?.candidate.generation ?? "";
  const diff = review ? policyDiff(review.running, review.candidate, review.running_services, review.candidate_services) : [];
  const trialDiff = trial && trialReview?.candidateGeneration === generation &&
    active?.running_gen && active.running_gen !== trialReview.previousBundle ? trialReview.diff : null;
  const freshStatus = !statusError && status?.available === true && Boolean(instance) && statusStartedAt !== null &&
    statusReceivedAt !== null && clock - statusReceivedAt <= 8000 &&
    (visibleSince === null || statusStartedAt >= visibleSince);
  const reviewing = loading || !review || reviewReceivedAt === null || !instance || review.status?.instance_id !== instance ||
    (visibleSince !== null && (reviewStartedAt === null || reviewStartedAt < visibleSince)) ||
    ((trial || preparing) && (reviewReceivedAt === null || clock - reviewReceivedAt > 8000)) ||
    Boolean(status?.running_gen && status.running_gen !== review?.status?.running_gen);
  const canWrite = operator && freshStatus && !actions.busy && !error && !reviewing;
  const recoveryGeneration = status?.candidate_generation;
  const canRecover = operator && freshStatus && !actions.busy && !recoveryLock &&
    Boolean(recoveryGeneration && /^[0-9]{1,20}$/.test(recoveryGeneration));
  const checking = !freshStatus || (!trial && !preparing && Boolean(review) && reviewing);
  const probeReady = probeState === "verified" || probeState === "not_required";
  const preparationResult = active?.commit_preparation;
  const phase = checking ? "Waiting for current daemon status"
    : preparing ? preparationResult === "cancelling" ? "Cancelling preparation" : "Preparing trial"
    : saving ? active?.persistence === "retrying" ? "Retrying configuration persistence" : "Saving configuration"
    : recovery === "restoring" ? "Restoring prior policy"
    : recovery === "unknown" ? "Waiting for recovery status"
    : trial ? secondsLeft > 0 ? "Trial active" : "Waiting for daemon after trial deadline"
    : active?.persistence === "failed" ? "Persistence failed"
    : preparationResult === "failed" ? "Preparation failed"
    : preparationResult === "timeout" ? "Preparation timed out"
    : preparationResult === "cancelled" ? "Preparation cancelled"
    : diff.length ? "Candidate ready for review" : "No active trial";

  function mutate(path: string, title: string, detail: string, label: string) {
    const isRecovery = path === "rollback" || path === "cancel-commit";
    const expectedGeneration = isRecovery ? recoveryGeneration : generation;
    if (!(isRecovery ? canRecover : canWrite) || !expectedGeneration) return;
    confirm({
      title, detail, label,
      run: () => { void actions.run(() => request<{ persistence?: string; recovery?: string; journal_available?: boolean }>(
        path, { instance, body: { generation: expectedGeneration } }), result => {
          const message = result.recovery === "pending" ? "Rollback accepted. Restoring the prior policy."
            : result.persistence === "pending" ? "Trial confirmed. Saving configuration is pending." : `${label} requested.`;
          return result.journal_available === false ? `${tr(message)} ${tr("The WebUI journal is unavailable.")}` : message;
        }).then(result => {
        if (result) setValidated("");
      }); },
    });
  }

  function loadRevision(saved: string) {
    if (!canWrite || !/^\d+$/.test(saved)) return;
    confirm({
      title: `Load saved revision ${saved} into candidate?`,
      detail: "This replaces the shared candidate settings and services. The effective policy continues until a trial starts.",
      label: "Load into candidate",
      run: () => { void actions.run(() => stage(instance ?? "", generation, [`SET restore ${saved}`]), "Saved revision staged in candidate.").then(result => {
        if (result) setValidated("");
      }); },
    });
  }

  function startTrial(event: SubmitEvent) {
    const data = formValues(event);
    if (!canWrite || validated !== generation || !diff.length) return;
    const seconds = Number(data.get("seconds"));
    const label = String(data.get("label")).trim();
    confirm({
      title: "Start policy trial?",
      detail: `Activate generation ${generation} for up to ${seconds} seconds. An unconfirmed trial reverts automatically.`,
      label: "Start trial",
      run: () => { void actions.run(() => request("commit", { instance, body: { generation, seconds, label } }), "Trial requested. Watch preparation and TCP probe status.").then(result => {
        if (result) {
          setTrialReview({ candidateGeneration: String(BigInt(generation) + 1n), previousBundle: active?.running_gen, diff });
          setValidated("");
        }
      }); },
    });
  }

  return <div class="operational-page">
    <div class="page-summary"><div><h2>{tr("Candidate review")}</h2><p>{tr("Review changes, start a reversible trial, and confirm the policy.")}</p></div>
      <div class="inline-actions"><a class="button" href="#commit/operations">{tr("Operation journal")}</a>
      <span role="status"><Badge tone={checking || error || trial || preparing || recoveryLock || diff.length ? "amber" : "gray"} dot>{tr(phase)}</Badge></span></div></div>
    <Notice notice={actions.notice} />
    {error && review && <p class="notice" data-tone="red" role="alert">{error}{readAt && ` Last read ${date.format(readAt)}.`}</p>}
    <div class="commit-columns">
      <Panel className="commit-comparison" title={trialDiff ? tr("Trial changes") : tr("Effective vs Candidate")}
        icon={<GitCommitHorizontal size={17} />}
        action={review && <span class="panel-count mono">{tr("Effective rev") + " "}{review.running.revision}{" " + tr("· Draft gen") + " "}{generation}</span>}>
        {review ? <Diff diff={trialDiff ?? diff} before={trialDiff ? "Before trial" : "Effective"}
          after={trialDiff ? "Trial policy" : "Candidate"} />
          : <Empty>{loading ? tr("Reading policy candidate…") : error || tr("Candidate unavailable")}</Empty>}
      </Panel>
      <div class="commit-side">
        <Panel title={tr("Trial Timer")} icon={<Clock3 size={17} />}>
          <div class="panel-form form-stack">
            {trial && secondsLeft > 0 && <span class="mono">{secondsLeft}{" " + tr("s remaining")}</span>}
            {operator && review && !preparing && !trial && !recoveryLock && <form class="form-stack" onSubmit={startTrial}>
              <label>{tr("Confirmation window (seconds)")}<input name="seconds" type="number" min={1} max={3600} step={1} defaultValue={60} required disabled={!canWrite} /></label>
              <label>{tr("Revision note")}<input name="label" maxLength={95} pattern="[^|]*" placeholder={tr("Optional")} disabled={!canWrite} /></label>
              <div class="inline-actions">
                <button type="button" class="button" disabled={!canWrite || !diff.length} onClick={() => {
                  setValidated("");
                  void actions.run(() => request<{ generation: string }>("validate", { body: { generation } }), "Candidate validation passed.")
                    .then(result => { if (result?.generation === generation) setValidated(result.generation); });
                }}>{validated === generation ? tr("Validated") : tr("Validate candidate")}</button>
                <button type="submit" class="button primary" disabled={!canWrite || !diff.length || validated !== generation}>{tr("Start trial")}</button>
                <button type="button" class="button danger" disabled={!canWrite || !diff.length} onClick={() => mutate("discard",
                  "Discard candidate?", "Replace the shared candidate with the current running policy.", "Discard")}>{tr("Discard")}</button>
              </div>
            </form>}
            {operator && preparing && <button type="button" class="button" disabled={!canRecover || active?.commit_preparation === "cancelling"}
              onClick={() => mutate("cancel-commit", "Cancel trial preparation?", "Stop the daemon request before trial activation.", "Cancel preparation")}>{tr("Cancel preparation")}</button>}
            {operator && trial && <div class="inline-actions">
              <button type="button" class="button primary" disabled={!canWrite || recoveryLock || !secondsLeft || !probeReady}
                onClick={() => mutate("confirm", "Confirm trial?", "Make the active trial policy persistent.", "Confirm")}>{tr("Confirm")}</button>
              <button type="button" class="button danger" disabled={!canRecover}
                onClick={() => mutate("rollback", "Roll back trial?", "Restore the policy that preceded this trial.", "Rollback")}>{tr("Rollback")}</button>
            </div>}
            {!operator && <p class="muted">{tr("Observer access is read-only.")}</p>}
          </div>
        </Panel>
        <Panel title={tr("TCP Confirm Probe")} icon={<RadioTower size={17} />}>
          <div class="panel-form form-stack">
            <Badge tone={probeState === "verified" ? "green" : probeState === "waiting" ? "amber" : "gray"} dot>{probeState || tr("Unknown")}</Badge>
            <p class="muted">{tr("During a trial, open this TCP endpoint from the management client, enter the token on its own line, and wait for OK.")}</p>
            {operator && trial && (probeState === "waiting" || probeState === "verified") && <div class="inline-actions">
              <button type="button" class="button" disabled={actions.busy || !freshStatus || !secondsLeft} onClick={() => {
                if (probe) { setProbe(null); return; }
                void actions.run(() => request<{ probe: FieldMap }>("confirm-probe")).then(result => { if (result?.probe.tx_id && result.probe.tx_id === active?.running_gen) {
                  setProbe({ generation: result.probe.tx_id, values: result.probe });
                } });
              }}>{probe ? tr("Hide probe details") : tr("Show probe details")}</button>
            </div>}
            {trial && secondsLeft > 0 && probe && <dl class="review-facts">
              <div><dt>{tr("Endpoint")}</dt><dd class="mono">{probe.address}:{probe.port}</dd></div>
              <div><dt>{tr("Token")}</dt><dd class="mono break-word">{probe.token || "—"}</dd></div>
              <div><dt>{tr("Verified")}</dt><dd>{probe.verified === "1" ? tr("Yes") : tr("No")}</dd></div>
            </dl>}
            <p>{tr("Protected service probe") + " "}{serviceProbe?.available && serviceProbe.total_requested > 0
              ? `${format(serviceProbe.overall_sr_pct)}% · ${serviceProbe.freshness}` : "—"}</p>
          </div>
        </Panel>
      </div>
      {review && <div class="commit-revisions">
        <Revisions review={review} canLoad={Boolean(canWrite && !policyLocked(active))} load={loadRevision} />
      </div>}
    </div>
    {dialog}
  </div>;
}
