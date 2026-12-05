import { tr } from "./language";
import { ClipboardList } from "lucide-preact";
import { currentSearch, useQuery, type OperationRecord } from "./api";
import { Badge, Empty, Panel } from "./ui";

const labels = {
  accepted: "Accepted by engine", rejected: "Rejected", pending: "Awaiting response", unknown: "Outcome unknown",
} as const;

export function OperationJournal({ revision }: { revision: number }) {
  const selected = currentSearch().get("operation") ?? "";
  let browserOperation: string | null = null;
  try { browserOperation = localStorage.getItem("lapis-recent-operation"); } catch { /* Journal entries still load. */ }
  const list = useQuery<{ available: boolean; operations: OperationRecord[] }>("v2/operations", { interval: 5000, revision });
  const entry = useQuery<{ operation: OperationRecord }>(`v2/operations/${encodeURIComponent(selected)}`,
    { enabled: /^[0-9a-f]{32}$/.test(selected), interval: 2500, revision });
  const detail = entry.data?.operation;
  const stamp = (value?: number) => value ? new Date(value).toLocaleString(document.documentElement.lang) : "—";
  const status = (item: OperationRecord) => <Badge tone={item.state === "accepted" ? "green" : item.state === "rejected" ? "red" : "amber"}>
    {tr(labels[item.state])}
  </Badge>;
  return <div class="operational-page">
    <div class="page-summary"><div><h2>{tr("Operation journal")}</h2><p>{tr("Find the engine response even after the browser reconnects.")}</p></div>
      <div class="inline-actions">
        {browserOperation && /^[0-9a-f]{32}$/.test(browserOperation) && browserOperation !== selected &&
          <a class="button" href={`#commit/operations?operation=${browserOperation}`}>{tr("Last browser request")}</a>}
        <a class="button" href="#commit">{tr("Candidate review")}</a>
      </div>
    </div>
    {selected && <Panel title={tr("Operation details")} icon={<ClipboardList size={17} />}>
      {detail ? <div class="form-stack panel-form">
        {status(detail)}
        <dl class="review-facts">
          <div><dt>{tr("Operation ID")}</dt><dd class="mono break-word">{detail.id}</dd></div>
          <div><dt>{tr("Action")}</dt><dd>{detail.action}</dd></div>
          {detail.stage && <div><dt>{tr("Last recorded phase")}</dt><dd>{detail.stage}</dd></div>}
          {detail.actor && <div><dt>{tr("Actor")}</dt><dd>{detail.actor}</dd></div>}
          <div><dt>{tr("Updated")}</dt><dd>{stamp(detail.updated_ms)}</dd></div>
        </dl>
        {detail.state === "unknown" && <p class="muted">{tr("Check the effective configuration or inventory before submitting another change.")}</p>}
        {detail.updated_ms && <a class="button" href={`#history?end=${detail.updated_ms + 300000}`}>{tr("Replay around this operation")}</a>}
      </div> : <Empty>{entry.error || tr("Reading operation…")}</Empty>}
    </Panel>}
    <Panel title={tr("Recent operations")} icon={<ClipboardList size={17} />}>
      {list.data?.operations.length ? <div class="table-scroll"><table>
        <thead><tr><th>{tr("Requested")}</th><th>{tr("Action")}</th><th>{tr("Response")}</th></tr></thead>
        <tbody>{list.data.operations.map(item => <tr key={item.id} data-selected={item.id === selected}>
          <td class="mono">{stamp(item.created_ms)}</td>
          <th scope="row"><a class="header-link" href={`#commit/operations?operation=${item.id}`}>{item.action}</a></th>
          <td>{status(item)}</td>
        </tr>)}</tbody>
      </table></div> : <Empty>{list.error || (list.data?.available === false ? tr("Operation journal unavailable") : tr("No operations recorded"))}</Empty>}
    </Panel>
  </div>;
}
