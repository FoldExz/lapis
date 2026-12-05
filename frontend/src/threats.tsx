import { tr } from "./language";
import { Plus, Search, ShieldAlert, Trash2 } from "lucide-preact";
import { useState } from "preact/hooks";
import { currentSearch, format, request, ruleSelector, stage } from "./api";
import { threatTone } from "./command-center";
import { unblockBody, type ThreatRow } from "./threat-data";
import type { Review } from "./dashboard";
import { Badge, Empty, Modal, Notice, Panel, formValues, useConfirm, useOperation } from "./ui";

const filters = ["All", "Block", "Probation"] as const;
type Filter = typeof filters[number];
type NormalizedRule = { ip: string; dst: string; protocol: string; ports: string; ttl: number };
const blankSelector = { ip: "any", dst: "", ports: "any", ttl: 60 };

export function ThreatsPage({ rows, available, partial, error, operator, instance, attached, review, locked, onChange, permanentView, mode }: {
  rows: ThreatRow[]; available: boolean; partial: boolean; error: string; operator: boolean;
  instance?: string; attached: boolean; review: Review | null; locked: boolean; onChange: () => void; permanentView: boolean; mode?: string;
}) {
  const [selectedId, setSelectedId] = useState("");
  const vector = currentSearch().get("vector") ?? "";
  const [filter, setFilter] = useState<Filter>("All");
  const [search, setSearch] = useState("");
  const [drawerScope, setDrawerScope] = useState<string | null>(null);
  const drawer = drawerScope !== null && drawerScope === instance;
  const [kind, setKind] = useState("timed");
  const [protocol, setProtocol] = useState("tcp");
  const [selector, setSelector] = useState(blankSelector);
  const [preview, setPreview] = useState<{ rule: NormalizedRule; generation?: string } | null>(null);
  const actions = useOperation(onChange);
  const { confirm, dialog } = useConfirm(instance);
  const canStage = operator && Boolean(instance && review?.status?.instance_id === instance) && !locked;
  const canBlock = operator && Boolean(instance) && attached;
  const previewStale = kind === "permanent" && preview?.generation !== review?.candidate.generation;
  const shown = rows.filter(row => (permanentView ? row.kind === "permanent" :
    row.kind !== "permanent" && (filter === "All" || row.kind === filter.toLowerCase())) &&
    (!vector || row.protocol?.toLowerCase() === vector) &&
    [row.source, row.destination, row.protocol, row.ports, row.origin].filter(Boolean).join(" ").toLowerCase().includes(search.trim().toLowerCase()));

  const selected = shown.find(row => row.id === selectedId);

  function close() { setDrawerScope(null); setPreview(null); }
  function open() {
    actions.clear();
    setKind(canStage && (permanentView || !canBlock) ? "permanent" : "timed");
    setProtocol("tcp");
    setSelector(blankSelector);
    setPreview(null);
    setDrawerScope(instance ?? null);
  }

  async function prepare(event: SubmitEvent) {
    const form = formValues(event);
    const body = {
      ip: String(form.get("ip")).trim(), dst: String(form.get("dst")).trim(), protocol,
      ports: protocol === "icmp-echo" ? "any" : String(form.get("ports")).trim(),
      ttl: kind === "permanent" ? 60 : Number(form.get("ttl")),
    };
    setSelector(body);
    const result = await actions.run(() => request<{ rule: NormalizedRule }>("block-preview", { body }));
    if (result) setPreview({ rule: result.rule, generation: review?.candidate.generation });
  }

  async function apply(rule: NormalizedRule) {
    if ((kind === "permanent" && (!canStage || previewStale)) || (kind === "timed" && !canBlock)) return;
    const result = await actions.run(() => kind === "permanent" && review
      ? stage(instance ?? "", review.candidate.generation, [`SET block add ${ruleSelector(rule)}`])
      : request("block", { instance, body: rule }), kind === "permanent" ? "Permanent rule staged. Open Commit to review." : "Timed block applied.");
    if (result) close();
  }

  function remove(row: ThreatRow) {
    const rule = row.manual;
    const selector = [row.source, row.protocol, row.destination, row.ports].filter(Boolean).join(" · ");
    if (row.kind === "permanent" && canStage && review && rule?.ip) {
      confirm({
        title: "Stage removal of permanent rule?",
        detail: `${selector}. The change goes into the shared candidate for Commit.`,
        label: "Stage removal",
        run: () => { void actions.run(() => stage(instance ?? "", review.candidate.generation, [`SET block delete ${ruleSelector(rule)}`]),
          "Removal staged. Open Commit to review."); },
      });
      return;
    }
    const body = canBlock ? unblockBody(row) : null;
    if (!body) return;
    const effect = "class" in body ? " This can also clear automatic source decisions in the dataplane." : "";
    confirm({
      title: "Remove live block?",
      detail: selector + effect,
      label: "Remove block",
      run: () => { void actions.run(() => request("unblock", { instance, body }), "Block removal accepted. Refreshing inventory."); },
    });
  }

  return <div class="operational-page">
    <div class="page-summary"><div><h2>{tr("Threat inventory")}</h2><p>{tr("Autonomous v5 sources and manual block rules")}</p></div>
      {operator && <button class="button primary" type="button" disabled={!canBlock && !canStage} onClick={open}><Plus size={16} />{tr("Add Block")}</button>}
    </div>
    {!drawer && <Notice notice={actions.notice} />}
    <div class="tabs" role="group" aria-label={tr("Threat view")}>
      <a href="#threats" aria-current={!permanentView ? "page" : undefined}>{tr("Live blocks & probation")}</a>
      <a href="#threats/permanent" aria-current={permanentView ? "page" : undefined}>{tr("Permanent rules")}</a>
    </div>
    {vector && <div class="scope-strip">
      <Badge tone="blue">{vector.toUpperCase()}</Badge>
      <span>{tr("Showing decisions with a recorded match for this class.")}</span>
      <a class="header-link" href={permanentView ? "#threats/permanent" : "#threats"}>{tr("All classes")}</a>
      <a class="header-link" href={`#history?vector=${encodeURIComponent(vector)}`}>{tr("Replay class")}</a>
      <a class="header-link" href={`#policy/budgets/${encodeURIComponent(vector)}`}>{tr("Policy budgets")}</a>
    </div>}
    <Panel title={permanentView ? tr("Permanent rules") : tr("Live blocks & probation")} icon={<ShieldAlert size={17} />}
      action={<span class="panel-count mono">{format(shown.length)}{" " + tr("entries")}</span>}>
      <div class="table-toolbar">
        {!permanentView && <div class="pills" role="group" aria-label={tr("Threat filter")}>
          {filters.map(item => <button type="button" key={item} aria-pressed={filter === item} onClick={() => setFilter(item)}>{item}</button>)}
        </div>}
        <label class="search"><Search size={16} /><input type="search" value={search} placeholder={tr("Search IP, CIDR or protocol")}
          aria-label={tr("Search threats")} onInput={event => setSearch(event.currentTarget.value)} /></label>
      </div>
      {permanentView ? <p class="panel-note">
        {review ? tr("Showing effective and candidate rules.") : tr("Policy comparison unavailable.")} <a class="header-link" href="#commit">{tr("Review Commit")}</a>
      </p> : partial ? <p class="panel-note" role="status">{tr("Partial inventory · one or more sources are unavailable or truncated.")}</p> : null}
      {shown.length ? <div class="table-scroll"><table>
        <thead><tr><th>{tr("Source")}</th><th>{tr("Origin")}</th><th>{tr("Status")}</th><th>{tr("Destination")}</th><th>{tr("Protocol / ports")}</th><th>LODA</th><th>TTL</th>{operator && <th>{tr("Action")}</th>}</tr></thead>
        <tbody>{shown.map(row => {
          const removable = row.kind === "permanent"
            ? Boolean(row.manual?.ip && canStage && row.draft !== "Removal")
            : Boolean(canBlock && unblockBody(row));
          return <tr key={row.id} data-draft={Boolean(row.draft)} data-selected={row.id === selectedId}>
            <th scope="row" class="mono"><button type="button" class="header-link" onClick={() =>
              setSelectedId(row.id === selectedId ? "" : row.id)} aria-pressed={row.id === selectedId}>{row.source}</button></th><td>{row.origin}</td>
            <td><Badge tone={threatTone(row.kind)}>{row.kind}</Badge>{row.draft && <small class="draft-label">{row.draft}{" " + tr("in draft")}</small>}</td>
            <td class="mono">{row.destination || "—"}</td><td class="mono">{row.protocol || "—"}{row.ports && ` / ${row.ports}`}</td>
            <td class="mono">{format(row.score)}</td><td class="mono">{row.kind === "permanent" ? tr("No expiry") : row.ttl === undefined ? "—" : `${format(row.ttl)} s`}</td>
            {operator && <td>{removable && <button type="button" class="icon-button" aria-label={`Remove ${row.source}`} disabled={actions.busy} onClick={() => remove(row)}><Trash2 size={15} /></button>}</td>}
          </tr>;
        })}</tbody>
      </table></div> : <Empty>{permanentView ? review ? tr("No permanent rules match the current filter.") : tr("Policy review unavailable.")
        : error || (available ? tr("No threats match the current filter.") : tr("Threat inventory unavailable."))}</Empty>}
    </Panel>
    {selected && <Panel title={tr("Decision evidence")} icon={<ShieldAlert size={17} />}>
      <dl class="review-facts panel-form">
        <div><dt>{tr("Source")}</dt><dd class="mono">{selected.source}</dd></div>
        <div><dt>{tr("Origin")}</dt><dd>{selected.origin}</dd></div>
        <div><dt>{tr("Scope")}</dt><dd class="mono">{[selected.protocol, selected.destination, selected.ports].filter(Boolean).join(" · ") || tr("Source address")}</dd></div>
        <div><dt>{tr("Decision")}</dt><dd>{selected.kind}</dd></div>
        <div><dt>{tr("Evidence")}</dt><dd>{selected.score === undefined ? tr("Decision inventory") : `LODA ${format(selected.score)}`}</dd></div>
        <div><dt>{tr("Effective mode")}</dt><dd>{mode || tr("Unknown")}</dd></div>
      </dl>
      <p class="panel-note">{tr("A recorded decision can be inspected here. Actual verdicts appear in History.")}</p>
    </Panel>}
    {drawer && <Modal title={tr("Add Block")} description={tr("Review the selector before applying or staging it.")} drawer onClose={() => { if (!actions.busy) close(); }}>
      <Notice notice={actions.notice} />
      {preview ? <div class="form-stack">
        <dl class="review-facts">
          <div><dt>{tr("Source")}</dt><dd class="mono">{preview.rule.ip}</dd></div>
          <div><dt>{tr("Destination")}</dt><dd class="mono">{preview.rule.dst}</dd></div>
          <div><dt>{tr("Protocol / ports")}</dt><dd class="mono">{preview.rule.protocol} / {preview.rule.ports}</dd></div>
          <div><dt>{tr("Lifetime")}</dt><dd>{kind === "timed" ? `${preview.rule.ttl} seconds · applies immediately` : tr("Permanent · applies through Commit")}</dd></div>
        </dl>
        {previewStale && <p class="notice" data-tone="amber" role="status">{tr("The candidate changed. Review the selector again.")}</p>}
        <div class="modal-actions"><button type="button" class="button" disabled={actions.busy} onClick={() => setPreview(null)}>{tr("Edit selector")}</button>
          <button type="button" class="button primary" disabled={actions.busy || (kind === "timed" ? !canBlock : !canStage || previewStale)}
            onClick={() => void apply(preview.rule)}>{kind === "timed" ? tr("Apply block") : tr("Stage block")}</button></div>
      </div> : <form class="form-stack" onSubmit={event => void prepare(event)}>
        <label>{tr("Lifetime")}<select value={kind} onChange={event => setKind(event.currentTarget.value)}>
          {canBlock && <option value="timed">{tr("Timed block")}</option>}{canStage && <option value="permanent">{tr("Permanent rule")}</option>}
        </select></label>
        <label>{tr("Source IPv4 or CIDR")}<input name="ip" required maxLength={32} defaultValue={selector.ip} /></label>
        <label>{tr("Destination IPv4 or CIDR")}<input name="dst" required maxLength={32} defaultValue={selector.dst} placeholder="192.0.2.10" /></label>
        <label>{tr("Protocol")}<select value={protocol} onChange={event => setProtocol(event.currentTarget.value)}>
          <option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp-udp">TCP + UDP</option><option value="icmp-echo">ICMP Echo</option>
        </select></label>
        <label>{tr("Destination ports")}<input name="ports" required disabled={protocol === "icmp-echo"} maxLength={120} defaultValue={selector.ports} placeholder="any or 80,443,8000-8100" /></label>
        {kind === "timed" && <label>{tr("Duration (seconds)")}<input name="ttl" type="number" min="1" max="86400" required defaultValue={selector.ttl} /></label>}
        <div class="modal-actions"><button type="button" class="button" disabled={actions.busy} onClick={close}>{tr("Cancel")}</button>
          <button type="submit" class="button primary" disabled={actions.busy}>{tr("Review block")}</button></div>
      </form>}
    </Modal>}
    {dialog}
  </div>;
}
