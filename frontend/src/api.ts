import { useEffect, useState } from "preact/hooks";

export const vectors = ["arp", "icmp", "tcp", "udp", "dns"] as const;
export const number = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });
export const format = (value?: number | null) => value != null && Number.isFinite(value) ? number.format(value) : "—";
export const shortTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export type FieldMap = Record<string, string>;
export type Config = Record<string, unknown> & {
  generation: string;
  revision: string;
  flags_parsed: Record<string, boolean>;
  classes: FieldMap[];
  blocks: FieldMap[];
};
export type Service = { ip: string; port: string; proto: string; role: string };
export type Revision = { revision: string; parent_rev?: string; tree_id: string; mtime: number; mode: string; label: string };
export type Interface = {
  name: string; state?: string; xdp_attached?: boolean; role?: string;
  ipv4?: string; prefix?: number; mtu?: number | string; driver?: string; mac?: string;
};
export type Source = { ip: string; action: string; loda_score: number; cusum: number; ttl_rem_s: number };
export type HistoryPoint = { t_rel: number; epoch: number; break_before: boolean; pass: number; drop: number; tx: number };
export type Incident = { t_rel: number; epoch: number; class: string; mode: number; offered: number; would_drop: number; enforce?: 0 | 1 };
export type HistoryData = {
  available: boolean; window_s: number; span_s?: number; tail_limited?: boolean; incident_count?: number;
  series: HistoryPoint[]; incidents: Incident[]; summary: Record<string, number>;
};

export function field(config: Record<string, unknown> | undefined, key: string) {
  const value = config?.[key];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

const metadata = new Set(["ok", "generation", "revision", "parent_revision", "tree_id", "flags", "flags_parsed", "classes", "blocks", "abi", "build_profile"]);
function policyFields(config: Config, services: Service[]) {
  const fields = new Map<string, { label: string; value: string; group: string }>();
  const put = (id: string[], label: string, value: string) =>
    fields.set(JSON.stringify(id), { label, value, group: id[0] === "service" ? "Services" : id[0] === "acl" ? "Permanent rules" : "Settings" });
  for (const key of Object.keys(config)) if (!metadata.has(key)) put(["global", key], key, field(config, key));
  for (const [key, value] of Object.entries(config.flags_parsed)) {
    if (key !== "enforce") put(["flag", key], key.replaceAll("_", " "), value ? "On" : "Off");
  }
  for (const row of config.classes) for (const [key, value] of Object.entries(row)) {
    if (key === "class") continue;
    const label = (vectors[Number(row.class)] || row.class).toUpperCase();
    put(["vector", row.class, key], `${label} / ${key}`, value);
  }
  for (const service of services) {
    const name = `${service.ip}:${service.port}/${service.proto}`;
    put(["service", name], `Service · ${name}`, service.role);
  }
  for (const block of config.blocks) {
    const name = ruleSelector(block);
    put(["acl", name], `ACL · ${name}`, "Present");
  }
  return fields;
}

export function policyDiff(running: Config, candidate: Config, before: Service[], after: Service[]) {
  const active = policyFields(running, before);
  const proposed = policyFields(candidate, after);
  return [...new Set([...active.keys(), ...proposed.keys()])].flatMap(id => {
    const old = active.get(id);
    const next = proposed.get(id);
    if (old?.value === next?.value) return [];
    return [{ id, label: (next ?? old)!.label, group: (next ?? old)!.group, before: old?.value, after: next?.value }];
  }).sort((a, b) => a.label.localeCompare(b.label));
}

export function ruleSelector(rule: Partial<Record<"ip" | "protocol" | "class" | "dst" | "ports" | "dport", string>>) {
  return [rule.ip, rule.protocol || rule.class, rule.dst, rule.ports || rule.dport || "any"].join(" ");
}

const journaledActions = new Set(["stage", "block", "unblock", "attach", "detach", "mode", "commit", "confirm", "rollback",
  "discard", "cancel-commit", "daemon/start", "daemon/stop", "daemon/restart"]);

export type OperationRecord = {
  id: string; action: string; state: "pending" | "unknown" | "accepted" | "rejected";
  stage?: string; created_ms?: number; updated_ms?: number; actor?: string;
};

export function currentSearch() {
  return new URLSearchParams(location.hash.split("?")[1] ?? "");
}

export class ApiError extends Error {
  constructor(message: string, readonly logTail: string[], readonly status?: number, readonly code?: string,
    readonly operationId?: string, readonly journalUnavailable = false) {
    super(message);
  }
}

export async function request<T>(path: string, options: {
  signal?: AbortSignal; body?: object; partial?: boolean; timeoutMs?: number; instance?: string;
} = {}): Promise<T> {
  const { signal, body, partial, timeoutMs = 10000, instance = "" } = options;
  const journaled = body !== undefined && journaledActions.has(path);
  if (journaled && !path.startsWith("daemon/") && !/^[0-9a-f]{32}$/.test(instance)) {
    throw new ApiError("Reload the daemon status before making a change.", [], 409, "instance_required");
  }
  const operationId = journaled
    ? Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, "0")).join("")
    : undefined;
  const payload = operationId ? { id: operationId, action: path, instance, arguments: body } : body;
  if (operationId) {
    try { localStorage.setItem("lapis-recent-operation", operationId); } catch { /* The journal remains available. */ }
  }
  const timeout = AbortSignal.timeout(timeoutMs);
  let response: Response;
  let data;
  try {
    response = await fetch(`/api/${journaled ? "v2/operations" : path}`, {
      cache: "no-store",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      ...(body === undefined ? {} : {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Requested-With": "lapis-webui" },
        body: JSON.stringify(payload),
      }),
    });
    if (response.status === 401) location.reload();
    data = await response.json();
  } catch (error) {
    if (body === undefined) throw error;
    throw new ApiError("The operation result is unknown. Refresh engine status before retrying.", [], undefined, "outcome_unknown", operationId);
  }
  const journalUnavailable = journaled && data.journal_available === false;
  const noJournalRecord = journalUnavailable || data.code === "journal_unavailable" || data.code === "instance_required";
  if (operationId && noJournalRecord) {
    try {
      if (localStorage.getItem("lapis-recent-operation") === operationId) localStorage.removeItem("lapis-recent-operation");
    } catch { /* Browser storage is optional. */ }
  }
  const journalId = noJournalRecord ? undefined : operationId;
  if (journaled && (data.operation?.state === "unknown" || data.operation?.state === "pending")) {
    throw new ApiError("Operation outcome unavailable.", [], response.status, "outcome_unknown", journalId, journalUnavailable);
  }
  if (!response.ok || (!partial && data.ok !== true) || (journaled && data.operation?.state === "rejected")) {
    throw new ApiError(data.error || data.data || (journaled && data.operation?.state === "rejected"
      ? "The previous request was rejected." : `HTTP ${response.status}`), data.log_tail ?? [], response.status,
      data.code || (body !== undefined && response.status >= 500 ? "outcome_unknown" : undefined), journalId, journalUnavailable);
  }
  return data as T;
}

export const signOut = () => request("logout", { body: {} });
export const stage = (instance: string, generation: string, commands: string[]) =>
  request("stage", { instance, body: { generation, commands } });

type QueryState<T> = { path: string; data: T | null; error: string; loading: boolean; revision: number; readAt: number | null; startedAt: number | null; receivedAt: number | null };

export function useQuery<T>(path: string, { enabled = true, interval = 0, partial = false, revision = 0 } = {}) {
  const [state, setState] = useState<QueryState<T>>({ path, data: null, error: "", loading: enabled, revision, readAt: null, startedAt: null, receivedAt: null });
  useEffect(() => {
    if (!enabled) return;
    const abort = new AbortController();
    let running = false;

    async function load() {
      if (running || document.hidden) return;
      running = true;
      setState(prev => prev.path === path && prev.data ? prev : { path, data: null, error: "", loading: true, revision, readAt: null, startedAt: null, receivedAt: null });
      try {
        const startedAt = performance.now();
        const data = await request<T>(path, { signal: abort.signal, partial });
        const receivedAt = performance.now();
        if (!abort.signal.aborted) setState({ path, data, error: "", loading: false, revision,
          readAt: Date.now(), startedAt, receivedAt });
      } catch (error) {
        if (!abort.signal.aborted) {
          const message = error instanceof Error ? error.message : "Request failed";
          setState(prev => ({ path, data: prev.path === path ? prev.data : null, error: message, loading: false,
            revision, readAt: prev.path === path ? prev.readAt : null,
            startedAt: prev.path === path ? prev.startedAt : null, receivedAt: prev.path === path ? prev.receivedAt : null }));
        }
      } finally {
        running = false;
      }
    }

    void load();
    const timer = interval ? window.setInterval(() => void load(), interval) : undefined;
    const resume = () => { if (!document.hidden) void load(); };
    document.addEventListener("visibilitychange", resume);
    return () => {
      abort.abort();
      document.removeEventListener("visibilitychange", resume);
      clearInterval(timer);
    };
  }, [path, enabled, interval, partial, revision]);
  return enabled && state.path === path ? { ...state, loading: state.loading || state.revision !== revision }
    : { path, data: null, error: "", loading: enabled, revision, readAt: null, startedAt: null, receivedAt: null };
}
