import { tr } from "./language";
import { ArrowRight, ListChecks, Plus, Settings2, Trash2 } from "lucide-preact";
import { useEffect, useState, type StateUpdater } from "preact/hooks";
import { field, stage, vectors, type Config, type Service } from "./api";
import { isStrict, strictFlags } from "./command-center";
import type { Engine, Review } from "./dashboard";
import { Badge, Empty, Notice, Panel, Tabs, formValues, useConfirm, useOperation } from "./ui";

export type PolicyDraft = { generation: string; edits: Record<string, string[]> };

const tabs = ["Protection & ML", "Vector Budgets", "Services & Zones", "Global Limits"] as const;
const tabPaths = ["protection", "budgets", "services", "limits"];
type Option = [value: string, label: string];
type Control = {
  key: string; label: string; before: string[]; current: string[]; command: (values: string[]) => string;
  options?: Option[]; toggle?: boolean; numeric?: boolean; min?: number; max?: number; ipv4?: boolean;
  parts?: string[];
};
type Group = { title: string; controls: Control[] };
const flags = [
  ["challenge", "TCP challenge", "challenge"],
  ["udp_default_drop", "UDP default drop", "udp-defdrop"],
  ["unsupported_drop", "Drop unsupported IPv4", "drop-unsup"],
  ["strict_sockets", "Strict socket admission", "strict-sockets"],
  ["host_dnat", "Host DNAT", "host-dnat"],
  ["ipv6_guard_l4", "IPv6 transport guard", "ipv6-guard"],
  ["ipv6_multicast", "IPv6 multicast", "ipv6-multicast"],
] as const;
const modes: Option[] = [["observe", "Observe"], ["enforce", "Enforce"]];
const maxUint = 4294967295;
const ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/;

function labelize(value: string) {
  return value.charAt(0).toUpperCase() + value.slice(1).replaceAll("-", " ");
}

function valid(control: Control, values: string[]) {
  return values.every(value => control.options ? control.options.some(([option]) => value === option)
    : control.toggle ? value === "0" || value === "1"
    : control.ipv4 ? ipv4.test(value) && value.split(".").every(part => Number(part) <= 255)
    : !control.numeric || (/^\d+$/.test(value) && Number(value) >= (control.min ?? 0) && Number(value) <= (control.max ?? maxUint)));
}

function scalar(review: Review, key: string, label: string, command: string, spec: Partial<Control> = {}): Control {
  return { key, label, before: [field(review.running, key)], current: [field(review.candidate, key)],
    command: ([value]) => `SET ${command} ${value}`, ...spec };
}

function flagValue(config: Config, key: string) {
  return config.flags_parsed[key] === undefined ? "" : config.flags_parsed[key] ? "1" : "0";
}

function protectGroups(review: Review) {
  const fastPath = flags.map(([key, label, command]) => scalar(review, key, label, `flag ${command}`, {
    before: [flagValue(review.running, key)], current: [flagValue(review.candidate, key)], toggle: true,
  }));
  return [
    { title: "Protection gates", controls: [scalar(review, "mode", "Packet policy", "mode", { options: modes }), ...fastPath] },
    { title: "v5 decision engine", controls: [
      scalar(review, "v5_mode", "Decision mode", "v5-mode", { options: [["macro-only", "Macro only"], ["two-tier", "Two-tier"], ["shadow", "Shadow"]] }),
      scalar(review, "macro_engine", "Macro engine", "macro-engine", { options: [["r-plus", "LAPIS R+"], ["hst", "HST"], ["loda", "LODA"]] }),
      scalar(review, "blind_egress", "Blind egress", "flag blind-egress", { toggle: true }),
      scalar(review, "v5_probation_ttl", "Probation (s)", "ttl v5-probation", { numeric: true, min: 1 }),
      scalar(review, "v5_block_ttl", "Block lifetime (s)", "ttl v5-block", { numeric: true, min: 1 }),
      scalar(review, "v5_ver_host_ttl", "Verified host (s)", "ttl v5-ver-host", { numeric: true, min: 1 }),
    ] },
  ];
}

function bucket(raw: string | undefined, reported?: string) {
  if (!raw) return [];
  const [period, tolerance] = raw.split(",").map(Number);
  if (!period) return ["0", "0"];
  return [reported || String(Math.round(1e9 / period)), String(1 + Math.round(tolerance / period))];
}

function budgets(review: Review, vector: typeof vectors[number]) {
  const id = String(vectors.indexOf(vector));
  const before = review.running.classes.find(row => row.class === id || row.class === vector);
  const current = review.candidate.classes.find(row => row.class === id || row.class === vector);
  const scalars = [
    ["floor", "Detection floor (pps)", `floor ${vector}`],
    ["reserve", "Verified reserve (pps)", `reserve ${vector}`],
    ["hh_min", "Heavy hitter minimum (packets per window)", `hh ${vector} min`],
  ].map(([key, label, command]): Control => ({
    key: `${vector}-${key}`, label, before: [before?.[key] ?? ""], current: [current?.[key] ?? ""],
    command: ([value]) => `SET ${command} ${value}`, numeric: true,
  }));
  const buckets = [["l1v", "l1v"], ["l1u", "l1u"], ["l2", "l2"], ["l3", "l3g"], ["l4", "l4g"]].map(([name, key]): Control => ({
    key: `${vector}-${key}`, label: `${name.toUpperCase()} bucket`,
    before: bucket(before?.[key], name === key ? undefined : before?.[name]),
    current: bucket(current?.[key], name === key ? undefined : current?.[name]),
    parts: ["Rate (pps)", "Burst (packets)"], numeric: true,
    command: values => `SET gcra ${name} ${vector} ${values.join(" ")}`,
  }));
  return [{ title: `${vector.toUpperCase()} vector settings`, controls: [...scalars, ...buckets] }];
}

function zones(review: Review) {
  return [{ title: "Zone addressing", controls: ["protected", "gateway", "outside-net", "outside-mask", "inside-net", "inside-mask"]
    .map(key => scalar(review, key, labelize(key), `ip ${key}`, { ipv4: true })) }];
}

function limits(review: Review) {
  return [
    { title: "Windows and lifetimes", controls: [
      scalar(review, "window_ms", "Decision window (ms)", "window-ms", { numeric: true, min: 100, max: 60000 }),
      scalar(review, "settle_ms", "Settle time (ms)", "settle-ms", { numeric: true }),
      scalar(review, "ttl_ver", "Verified lifetime (s)", "ttl verified", { numeric: true }),
      scalar(review, "block0", "Minimum block (s)", "ttl block-min", { numeric: true }),
      scalar(review, "blockmax", "Maximum block (s)", "ttl block-max", { numeric: true }),
      scalar(review, "probation", "Probation (s)", "ttl probation", { numeric: true }),
      scalar(review, "flow_idle", "Idle flow (s)", "flow-idle", { numeric: true }),
      scalar(review, "escalate", "Escalation windows", "escalate", { numeric: true }),
      scalar(review, "hh_mult", "Heavy hitter multiplier", "hh mult", { numeric: true }),
    ] },
    { title: "Global rate controls", controls: [
      ...["normal", "suspect", "attack"].map(level => scalar(review, `l3_${level}`, `L3 scale · ${level}`, `l3-scale ${level}`, { numeric: true, max: 65535 })),
      { key: "overload", label: "CPU overload sampling", before: [field(review.running, "overload_pps"), field(review.running, "sketch_factor")],
        current: [field(review.candidate, "overload_pps"), field(review.candidate, "sketch_factor")],
        parts: ["Threshold pps (0 disables)", "Sampling factor"], numeric: true,
        command: ([limit, factor]: string[]) => Number(limit) ? `SET overload ${limit} ${factor}` : "SET overload off" },
    ] },
  ];
}

const same = (a: string[], b: string[]) => a.length === b.length && a.every((value, i) => value === b[i]);

function Settings({ groups, edits, change, disabled }: {
  groups: Group[]; edits: Record<string, string[]>; change: (control: Control, values: string[]) => void; disabled: boolean;
}) {
  return <div class="policy-groups">{groups.map(({ title, controls }) => <Panel key={title} title={title} icon={<Settings2 size={17} />}>
    {controls.some(control => control.current[0]) ? <div class="table-scroll"><table class="settings-table">
      <thead><tr><th>{tr("Setting")}</th><th>{tr("Effective")}</th><th>{tr("Candidate")}</th><th>{tr("Status")}</th></tr></thead>
      <tbody>{controls.filter(control => control.current.length && control.current[0] !== "").map(control => {
        const values = edits[control.key] ?? control.current;
        const local = !same(values, control.current);
        const staged = !same(control.current, control.before);
        const format = (input: string[]) => control.toggle ? input[0] === "1" ? "On" : input[0] === "0" ? "Off" : "—"
          : control.options ? control.options.find(([value]) => value === input[0])?.[1] ?? input[0] ?? "—"
          : input.filter(Boolean).join(" / ") || "—";
        return <tr id={`setting-${control.key}`} tabIndex={-1} key={control.key} data-draft={local || staged}>
          <th scope="row">{tr(control.label)}</th><td class="mono">{format(control.before)}</td>
          <td>
            {control.toggle ? <button type="button" class="switch" role="switch" aria-label={control.label}
              aria-checked={values[0] === "1"} disabled={disabled} onClick={() => change(control, [values[0] === "1" ? "0" : "1"])}>
              <span aria-hidden="true" /><b>{values[0] === "1" ? tr("On") : tr("Off")}</b>
            </button> : control.options ? <select aria-label={control.label} value={values[0]} disabled={disabled}
              onChange={event => change(control, [event.currentTarget.value])}>
              {control.options.map(([value, label]) => <option value={value} key={value}>{tr(label)}</option>)}
            </select> : <div class="field-pair">{values.map((value, index) =>
              <label key={index}>
                {control.parts && <span>{tr(control.parts[index])}</span>}
                <input type={control.numeric ? "number" : "text"} value={value} aria-label={control.parts ? `${control.label} · ${control.parts[index]}` : control.label}
                  min={control.numeric ? control.min ?? 0 : undefined} max={control.numeric ? control.max ?? maxUint : undefined}
                  aria-invalid={local && !valid(control, values)} disabled={disabled}
                  onInput={event => change(control, values.map((previous, i) => i === index ? event.currentTarget.value : previous))} />
              </label>
            )}</div>}
          </td>
          <td>{local ? <Badge tone="amber">{tr("Edited")}</Badge> : staged ? <Badge tone="amber">{tr("Staged")}</Badge> : <span class="muted">{tr("In sync")}</span>}</td>
        </tr>;
      })}</tbody>
    </table></div> : <Empty>{tr("Settings unavailable on this daemon.")}</Empty>}
  </Panel>)}</div>;
}

const serviceKey = (service: Service) => [service.ip, service.port, service.proto].join(" ");

function ServiceTable({ review, editable, action }: { review: Review; editable: boolean; action: (commands: string[]) => void }) {
  const before = new Map(review.running_services.map(service => [serviceKey(service), service]));
  const after = new Map(review.candidate_services.map(service => [serviceKey(service), service]));
  const all = [...new Set([...before.keys(), ...after.keys()])];
  return <Panel title={tr("Service endpoints")} icon={<ListChecks size={17} />}>
    {all.length ? <div class="table-scroll"><table><thead><tr><th>IPv4</th><th>{tr("Port")}</th><th>{tr("Transport")}</th><th>{tr("Effective role")}</th><th>{tr("Candidate role")}</th><th>{tr("Action")}</th></tr></thead>
      <tbody>{all.map(key => {
        const running = before.get(key);
        const candidate = after.get(key);
        const row = (candidate ?? running)!;
        return <tr key={key} data-draft={running?.role !== candidate?.role}>
          <td class="mono">{row.ip}</td><td class="mono">{row.port}</td><td>{row.proto.toUpperCase()}</td><td>{running?.role ?? "—"}</td><td>{candidate?.role ?? "—"}</td>
          <td>{candidate && editable && <button type="button" class="icon-button" aria-label={`Stage removal of ${key}`}
            onClick={() => action([`SET service delete ${key}`])}><Trash2 size={15} /></button>}</td>
        </tr>;
      })}</tbody></table></div> : <Empty>{tr("No configured service endpoints")}</Empty>}
    {editable && <form class="form-row" onSubmit={event => {
      const values = formValues(event);
      const ip = String(values.get("ip")).trim();
      const port = Number(values.get("port"));
      action([`SET service add ${ip} ${port} ${values.get("protocol")} ${values.get("role")}`]);
    }}>
      <label>IPv4<input name="ip" required maxLength={15} pattern="[0-9.]{7,15}" placeholder="192.0.2.10" /></label>
      <label>{tr("Port") + " "}<input name="port" type="number" min={0} max={65535} required /></label>
      <label>{tr("Transport")}<select name="protocol"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
      <label>{tr("Role")}<select name="role"><option value="server">{tr("Server")}</option><option value="client">{tr("Client")}</option><option value="both">{tr("Both")}</option><option value="one-way">{tr("One-way")}</option></select></label>
      <button type="submit" class="button"><Plus size={15} />{tr("Stage endpoint")}</button>
    </form>}
  </Panel>;
}

export function PolicyPage({ route, review, loading, error, readAt, engine, operator, locked, onChange, draft, setDraft }: {
  route: string[]; review: Review | null; loading: boolean; error: string; readAt: number | null; engine?: Engine;
  operator: boolean; locked: boolean; onChange: () => void;
  draft: PolicyDraft; setDraft: (update: StateUpdater<PolicyDraft>) => void;
}) {
  const tabIndex = Math.max(0, tabPaths.indexOf(route[0]));
  const vector = vectors.find(name => route[1] === name || route[1]?.startsWith(name + "-")) ?? "tcp";
  const { edits, generation: editGeneration } = draft;
  const [retained, setRetained] = useState<{ generation: string; keys: string[] }>({ generation: "", keys: [] });
  const actions = useOperation(onChange);
  const { confirm, dialog } = useConfirm(review?.status?.instance_id);

  useEffect(() => {
    if (!route[1]) return;
    const row = document.getElementById(`setting-${route[1]}`);
    row?.scrollIntoView({ block: "nearest" });
    row?.focus({ preventScroll: true });
  }, [route[1], Boolean(review)]);

  if (!review) return <Panel title={tr("Policy & ML")}><Empty>{loading ? tr("Reading running and candidate policy…") : error || tr("Policy review unavailable")}</Empty></Panel>;

  const generation = review.candidate.generation;
  const dirty = Object.keys(edits).length;
  const stale = dirty > 0 && editGeneration !== generation;
  const editable = operator && Boolean(review.status?.instance_id) && !locked && !loading && !error && !stale && !actions.busy;
  const protection = protectGroups(review);
  const zoneGroups = zones(review);
  const globalGroups = limits(review);
  const shown = [protection, budgets(review, vector), zoneGroups, globalGroups][tabIndex];
  const all = [...protection, ...vectors.flatMap(name => budgets(review, name)), ...zoneGroups, ...globalGroups].flatMap(group => group.controls);
  const selected = all.filter(control => edits[control.key] && !same(edits[control.key], control.current));
  const retainedKeys = retained.generation === generation ? retained.keys : [];
  const exceedsBudget = vectors.filter(name => {
    const value = (key: string) => {
      const control = all.find(control => control.key === `${name}-${key}`);
      return Number((edits[`${name}-${key}`] ?? control?.current ?? [])[0] || NaN);
    };
    if (![`${name}-l3g`, `${name}-l4g`, `${name}-reserve`].some(key => key in edits)) return false;
    return value("l3g") + value("reserve") > value("l4g");
  });
  const invalid = selected.some(control => !valid(control, edits[control.key])) || exceedsBudget.length > 0;
  const clear = () => setDraft({ generation: "", edits: {} });

  function change(control: Control, value: string[]) {
    setDraft(previous => {
      const next = { ...previous.edits };
      if (same(value, control.current)) delete next[control.key];
      else next[control.key] = value;
      return { generation: Object.keys(previous.edits).length ? previous.generation : generation, edits: next };
    });
  }

  async function apply(commands: string[], reset = false) {
    if (!editable || !commands.length) return;
    const result = await actions.run(() => stage(review?.status?.instance_id ?? "", generation, commands), "Changes staged. Open Commit to review.");
    if (result && reset) clear();
  }

  const presetActive = isStrict(field(review.candidate, "mode"), review.candidate.flags_parsed);
  return <div class="operational-page">
    <div class="page-summary"><div><h2>{tr("Policy editor")}</h2><p>{tr("Compare effective settings and prepare changes for Commit.")}</p></div>
      <a class="button" href="#commit">{tr("Review Commit") + " "}<ArrowRight size={15} /></a></div>
    <div class="scope-strip"><span>{tr("Local edits are yours. Staging updates the shared candidate. Commit starts the trial.")}</span>
      <a class="header-link" href="#commit">{tr("Review changes")}</a></div>
    <Tabs options={tabs} active={tabs[tabIndex]} onChange={value => { location.hash = `policy/${tabPaths[tabs.indexOf(value)]}`; }} label={tr("Policy tabs")} />
    <Notice notice={actions.notice} />
    {error && <p class="notice" data-tone="red" role="alert">{error}{readAt && ` Last read ${new Date(readAt).toLocaleTimeString()}.`}</p>}
    {stale && <Panel title={tr("Review retained edits")}>
      <div class="panel-form form-stack">
        <p>{tr("The shared draft changed. Choose which local edits to keep.")}</p>
        {selected.map(control => <label class="rebase-choice" key={control.key}>
          <input type="checkbox" checked={retainedKeys.includes(control.key)} onChange={event => {
            const checked = event.currentTarget.checked;
            setRetained({ generation, keys: checked ? [...retainedKeys, control.key] : retainedKeys.filter(key => key !== control.key) });
          }} />
          <span>{control.label} <small>{tr("Candidate") + " "}{control.current.join(" / ")}{" " + tr("· Local edit") + " "}{edits[control.key].join(" / ")}</small></span>
        </label>)}
        <button type="button" class="button" disabled={!retainedKeys.length || !operator || loading || Boolean(error)} onClick={() => {
          const keep = selected.filter(control => retainedKeys.includes(control.key));
          setDraft({ generation, edits: Object.fromEntries(keep.map(control => [control.key, edits[control.key]])) });
          setRetained({ generation: "", keys: [] });
        }}>{tr("Keep selected edits")}</button>
      </div>
    </Panel>}
    {operator && <div class="policy-actions">
      <div aria-live="polite">{dirty
        ? <Badge tone="amber">{dirty} {tr(dirty === 1 ? "unstaged edit" : "unstaged edits")}</Badge>
        : tr("No local edits")}</div>
      <div>
        {dirty > 0 && <button type="button" class="button" onClick={clear}>{tr("Clear local edits")}</button>}
        <button type="button" class="button primary" disabled={!editable || !selected.length || selected.length > 40 || invalid}
          onClick={() => void apply(selected.map(control => control.command(edits[control.key])), true)}>{tr("Stage changes")}</button>
      </div>
    </div>}
    {tabIndex === 0 && <p class="policy-context">{tr("Effective model readiness") + " "}{engine?.available && engine.v5_mode === "two-tier"
      ? engine.ml_ready ? tr("Ready") : tr("Warming up") : "—"}</p>}
    {exceedsBudget.length > 0 && <p class="notice" data-tone="amber" role="alert">{tr("L3 rate plus reserve must fit within L4 for") + " "}{exceedsBudget.map(name => name.toUpperCase()).join(", ")}.
    </p>}
    {selected.length > 40 && <p class="notice" data-tone="amber">{tr("Stage up to 40 changes per request.")}</p>}
    {tabIndex === 0 && <div id="setting-strict" tabIndex={-1} class="preset">
      <div><strong>{tr("Strict preset")}</strong><p>{tr("Enforce with TCP challenge, UDP default drop, and unsupported IPv4 drop.")}</p></div>
      <Badge tone={presetActive ? "green" : "gray"}>{presetActive ? tr("Enabled in candidate") : tr("Custom candidate")}</Badge>
      {operator && <button type="button" class="button" disabled={!editable || presetActive} onClick={() => {
        all.filter(control => control.key === "mode" || strictFlags.some(flag => flag === control.key))
          .forEach(control => change(control, [control.key === "mode" ? "enforce" : "1"]));
      }}>{tr("Use preset")}</button>}
    </div>}
    {tabIndex === 1 && <Tabs options={vectors.map(name => name.toUpperCase())} active={vector.toUpperCase()}
      onChange={name => { location.hash = `policy/budgets/${name.toLowerCase()}`; }} label={tr("Vector class")} />}
    {tabIndex === 2 && <ServiceTable review={review} editable={editable && !dirty} action={commands => confirm({
      title: "Stage service change?", detail: "The endpoint change is added to the daemon candidate.", label: "Stage endpoint",
      run: () => void apply(commands),
    })} />}
    <Settings groups={shown} edits={edits} change={change} disabled={!editable} />
    {dialog}
  </div>;
}
