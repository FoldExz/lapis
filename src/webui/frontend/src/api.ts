import { useCallback, useEffect, useState } from "preact/hooks";

export const vectors = ["arp", "icmp", "tcp", "udp", "dns"] as const;
export const number = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });
export const format = (value?: number | null) => value != null && Number.isFinite(value) ? number.format(value) : "—";
export const shortTime = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export type FieldMap = Record<string, string>;
export type TcpCpsRule = { dst: string; port: number | string; rate: number | string; burst: number | string };
export type Config = Record<string, unknown> & {
  generation: string;
  revision: string;
  flags_parsed: Record<string, boolean>;
  classes: FieldMap[];
  blocks: FieldMap[];
  tcp_cps_rules?: (TcpCpsRule | string)[];
};
export type Service = { ip: string; port: string; proto: string; role: string };
export type Revision = { revision: string; parent_rev?: string; tree_id: string; mtime: number; mode: string; label: string };
export type Interface = {
  name: string; state?: string; xdp_attached?: boolean; role?: string;
  ipv4?: string; prefix?: number; mtu?: number | string; driver?: string; mac?: string;
};
export type Source = { ip: string; action: string; loda_score: number; cusum: number; ttl_rem_s: string };
export type HistoryPoint = { t_rel: number; epoch: number; break_before: boolean; pass: number; drop: number; tx: number };
export type Incident = { t_rel: number; epoch: number; class: string; mode: number; offered: number; would_drop: number; enforce?: 0 | 1 };
export type HistoryData = {
  available: boolean; window_s: number; span_s?: number; tail_limited?: boolean; incident_count?: number;
  series: HistoryPoint[]; incidents: Incident[]; summary: Record<string, number>;
};

export type StatusResponse = Record<string, unknown> & {
  ok?: boolean;
  status?: Record<string, unknown>;
  auth_role?: string;
  session_expires_in_s?: number;
};

export type CliCommandSpec = {
  id: string;
  group: string;
  verb: string;
  subverbs: string[];
  usage: string;
  summary: string;
  lifecycle: "read" | "staged" | "live" | "tx" | string;
  auth_tier: "RO" | "OPS" | "ADMIN" | string;
  mutating: boolean;
  destructive: boolean;
  sensitive?: boolean;
  arg_hints: string[];
  allowed_for_role?: boolean;
};

export type CliCatalogResponse = {
  ok: boolean;
  schema_version?: string;
  version?: string;
  groups: string[];
  commands: CliCommandSpec[];
};

export type CliExecuteRequest = {
  command: string;
  dry_run?: boolean;
  confirm_destructive?: boolean;
  generation?: string | number;
};

export type CliExecuteResponse = {
  ok: boolean;
  dry_run?: boolean;
  state_changed?: boolean;
  cli_equivalent?: string;
  wire_command?: string;
  group?: string;
  verb?: string;
  lifecycle?: string;
  auth_tier?: string;
  mutating?: boolean;
  destructive?: boolean;
  requires_confirm?: boolean;
  output?: string;
  data?: unknown;
};

export type LatencySummary = Record<string, unknown> & {
  ok?: boolean;
  available?: boolean;
  p50_ns?: number | string;
  p95_ns?: number | string;
  p99_ns?: number | string;
  max_ns?: number | string;
  samples?: number | string;
  buckets?: Record<string, unknown>[];
};

export interface LatencyServiceStat {
  svc: string;
  status: string;
  sr_pct: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
  max_ms: number | null;
  samples: string;
}

export interface LatencySnapshot {
  ok: boolean;
  passive_samples: string;
  passive_p50_ms: number | null;
  passive_p95_ms: number | null;
  passive_p99_ms: number | null;
  passive_max_ms: number | null;
  active_enabled: boolean;
  active_interval_ms: number | null;
  active_timeout_ms: number | null;
  active_samples: string;
  active_sr_pct: number | null;
  active_p50_ms: number | null;
  active_p95_ms: number | null;
  active_p99_ms: number | null;
  active_max_ms: number | null;
  services: LatencyServiceStat[];
}

export type LatencyHistorySource = "combined" | "passive" | "active";

export interface LatencyHistorySlice {
  t: string;
  buckets: string[];
}

export interface LatencyHistoryResponse {
  ok: boolean;
  source: string;
  count: number;
  slices: LatencyHistorySlice[];
}

export type ProbeStatus = Record<string, unknown> & {
  ok?: boolean;
  available?: boolean;
  freshness?: "fresh" | "stale" | "unknown" | string;
  overall_sr_pct?: number;
  total_requested?: number;
  services?: Record<string, unknown>[];
};

export type TrafficClassName = "arp" | "icmp" | "tcp" | "udp" | "dns" | "other";

export interface TrafficClassCounter {
  pass: string;
  drop: string;
}

export interface TrafficClassesResponse {
  ok: boolean;
  sample_ns: string;
  classes: Record<TrafficClassName, TrafficClassCounter>;
}

export interface TrafficHistoryResponse {
  ok: boolean;
  count: number;
  samples: Array<Record<string, string>>;
}

export interface StorageSubsystemStatus {
  state: "ok" | "warning" | "error" | "unknown" | string;
  write_errors?: string;
  reopen_errors?: string;
  dropped_records?: string;
  rotations?: string;
  bytes?: string;
  available_bytes?: string;
  total_bytes?: string;
  available_inodes?: string;
  total_inodes?: string;
  queued_records?: string;
  queue_capacity?: string;
  worker_lag_ms?: string;
  sample_age_ms?: string;
  persistence_errno?: number;
  persistence_error?: string;
  [key: string]: unknown;
}

export interface StorageStatusResponse {
  ok: boolean;
  state?: "ok" | "warning" | "error" | "unknown" | string;
  event?: StorageSubsystemStatus;
  audit?: StorageSubsystemStatus;
  config?: StorageSubsystemStatus;
  error?: string;
  [key: string]: unknown;
}

export interface ConfirmProbeResponse {
  ok: boolean;
  data?: string;
  probe?: Record<string, string>;
}

export type AclRuleDiff = {
  op: "add" | "mod" | "del" | string;
  acl_id: number | string;
  seq: number | string;
  action?: number | string;
};

export type AclDiffSummary = {
  def_changed?: boolean;
  sets_changed?: boolean;
  fqdns_changed?: boolean;
  schedules_changed?: boolean;
  attaches_changed?: boolean;
  endpoints_changed?: boolean;
  running_rules?: number;
  candidate_rules?: number;
  rule_diffs?: AclRuleDiff[];
};

export type AuthoritativeDiff = {
  running_gen?: string;
  candidate_gen?: string;
  running_revision?: string;
  candidate_base_revision?: string;
  dirty?: boolean;
  config_changes?: { field: string; running: string; candidate: string }[];
  service_changes?: { op: string; ip: string; port: number | string; proto: number | string; role: number | string }[];
  acl_changes?: AclDiffSummary;
};

export type KernelInfo = Record<string, unknown> & {
  ok?: boolean;
  source?: string;
  running?: boolean;
  attached?: boolean;
  version?: string;
  instance_id?: string;
  topology?: string;
  out_if?: string;
  in_if?: string;
  xdp_mode?: string;
  xdp_out?: string;
  xdp_in?: string;
  health?: string;
  bpf_link_id?: string | number;
  prog_tag?: string;
  bpf_map_memory_bytes?: string | number;
  hook_capabilities?: Record<string, unknown> | string[] | string;
  map_full_errors?: string | number;
  ringbuf_drops?: string | number;
  counter_epoch?: string | number;
  counter_reset_mono_ns?: string | number;
  last_switch_mono_ns?: string | number;
  ops_blocks_high_watermark_alerts?: string | number;
};

export function field(config: Record<string, unknown> | undefined, key: string) {
  const value = config?.[key];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

export function fieldAny(config: Record<string, unknown> | undefined, ...keys: string[]) {
  for (const key of keys) {
    const value = field(config, key);
    if (value !== "") return value;
  }
  return "";
}

export function parseTcpCpsRules(config: Config | undefined): TcpCpsRule[] {
  if (!config) return [];
  const raw = config.tcp_cps_rules;
  if (Array.isArray(raw)) {
    return raw.flatMap(entry => {
      if (typeof entry === "string") {
        const [dst, port, rate, burst] = entry.split(",");
        return dst && port ? [{ dst, port, rate: rate ?? "0", burst: burst ?? "0" }] : [];
      }
      if (entry && typeof entry === "object" && "dst" in entry && "port" in entry) {
        return [{
          dst: String(entry.dst),
          port: String(entry.port),
          rate: String(entry.rate ?? "0"),
          burst: String(entry.burst ?? "0"),
        }];
      }
      return [];
    });
  }
  const single = field(config, "tcp_cps");
  if (single) {
    const [dst, port, rate, burst] = single.split(",");
    if (dst && port) return [{ dst, port, rate: rate ?? "0", burst: burst ?? "0" }];
  }
  return [];
}

const metadata = new Set([
  "ok", "generation", "revision", "parent_revision", "tree_id", "flags", "flags_parsed",
  "classes", "blocks", "tcp_cps_rules", "version", "build_profile",
]);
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
  for (const rule of parseTcpCpsRules(config)) {
    const name = `${rule.dst}:${rule.port}`;
    put(["tcp_cps", name], `TCP CPS · ${name}`, `${rule.rate} cps / burst ${rule.burst}`);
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

const journaledActions = new Set([
  "stage", "validate", "block", "unblock", "attach", "detach", "mode", "commit", "confirm", "rollback",
  "discard", "cancel-commit", "revision-delete", "lock", "unlock",
  "daemon/start", "daemon/stop", "daemon/restart",
  "net/probe",
  "acl/stage", "acl/validate", "acl/commit", "acl/confirm", "acl/rollback",
  "acl/ep-session", "acl/sched-mask", "acl/import-json",
]);

export type OperationState = "pending" | "running" | "unknown" | "accepted" | "succeeded" | "rejected" | "failed" | "rolled_back";
export type OperationRecord = {
  id: string; action: string; state: OperationState;
  stage?: string; created_ms?: number; updated_ms?: number; actor?: string;
  summary?: string; cli?: string;
};

const terminalSuccessStates = new Set<string>(["accepted", "succeeded"]);
const terminalFailureStates = new Set<string>(["rejected", "failed", "rolled_back"]);

export function currentSearch() {
  return new URLSearchParams(location.hash.split("?")[1] ?? "");
}

const problemEnvelopeKeys = new Set([
  "ok", "type", "title", "status", "detail", "instance", "code", "correlation_id",
  "error", "log_tail", "current_etag", "operation", "journal_available",
]);

function extractProblemDetails(
  data: Record<string, unknown>,
  response?: Response,
): { extra?: Record<string, unknown>; retryAfter?: number } {
  const extra: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data)) {
    if (!problemEnvelopeKeys.has(key) && value !== undefined) {
      extra[key] = value;
    }
  }
  let retryAfter: number | undefined;
  const rawBodyRetry = data.retry_after;
  if (typeof rawBodyRetry === "number" && Number.isFinite(rawBodyRetry)) {
    retryAfter = rawBodyRetry;
  } else if (typeof rawBodyRetry === "string" && rawBodyRetry.trim() !== "") {
    const parsed = Number(rawBodyRetry);
    if (Number.isFinite(parsed)) retryAfter = parsed;
  }
  if (retryAfter === undefined && response) {
    const headerVal = response.headers.get("Retry-After");
    if (headerVal && headerVal.trim() !== "") {
      const parsed = Number(headerVal);
      if (Number.isFinite(parsed)) retryAfter = parsed;
    }
  }
  if (retryAfter !== undefined && extra.retry_after === undefined) {
    extra.retry_after = retryAfter;
  }
  return {
    extra: Object.keys(extra).length > 0 ? extra : undefined,
    retryAfter,
  };
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly logTail: string[],
    readonly status?: number,
    readonly code?: string,
    readonly operationId?: string,
    readonly journalUnavailable = false,
    readonly currentEtag?: string,
    readonly extra?: Record<string, unknown>,
    readonly retryAfter?: number,
  ) {
    super(message);
  }
}

export function buildCandidateEtag(instanceId?: string, generation?: string, headerEtag?: string | null) {
  if (headerEtag && headerEtag.startsWith('"') && headerEtag.endsWith('"')) return headerEtag;
  if (instanceId && generation) return `"${instanceId}:${generation}"`;
  return "";
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(new DOMException("Aborted", "AbortError"));
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      window.clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const timer = window.setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const LOGOUT_STORAGE_KEY = "lapis-last-logout";

function clearBrowserSessionState() {
  try {
    localStorage.removeItem("lapis-recent-operation");
    localStorage.removeItem("lapis-cli-history");
  } catch { /* Storage can be disabled. */ }
}

export function endBrowserSession() {
  clearBrowserSessionState();
  try { localStorage.setItem(LOGOUT_STORAGE_KEY, String(Date.now())); } catch { /* Optional cross-tab signal. */ }
  location.replace("/");
}

export function syncBrowserLogout(event: StorageEvent) {
  if (event.key !== LOGOUT_STORAGE_KEY || !event.newValue) return;
  clearBrowserSessionState();
  location.replace("/");
}

async function pollOperationLocation(
  locationUrl: string,
  operationId: string | undefined,
  journalUnavailable: boolean,
  signal: AbortSignal | undefined,
  maxWaitMs: number,
) {
  const url = new URL(locationUrl, location.origin);
  if (url.origin !== location.origin || !/^\/api\/v1\/operations\/[0-9a-f]{32}$/.test(url.pathname)) {
    throw new ApiError("Invalid operation location.", [], 202, "outcome_unknown", operationId, journalUnavailable);
  }
  const timeout = AbortSignal.timeout(maxWaitMs);
  const pollSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const deadline = performance.now() + maxWaitMs;
  let delay = 350;
  while (performance.now() < deadline) {
    if (signal?.aborted) throw new DOMException("Aborted", "AbortError");
    await abortableSleep(Math.min(delay, deadline - performance.now()), signal);
    delay = Math.min(1200, Math.round(delay * 1.35));
    try {
      const resp = await fetch(url.pathname, { cache: "no-store", signal: AbortSignal.any([pollSignal, AbortSignal.timeout(6000)]) });
      if (resp.status === 429 || resp.status === 503) {
        const value = resp.headers.get("Retry-After");
        const seconds = value ? Number(value) : NaN;
        const retryMs = Number.isFinite(seconds) ? seconds * 1000 : (value ? Date.parse(value) - Date.now() : NaN);
        if (Number.isFinite(retryMs)) delay = Math.max(delay, Math.min(retryMs, deadline - performance.now()));
        continue;
      }
      if (resp.status === 401) {
        endBrowserSession();
        return new Promise<never>(() => {});
      }
      const body = await resp.json();
      const op: OperationRecord | undefined = body.operation;
      const state = op?.state;
      if (state && terminalSuccessStates.has(state)) {
        return { ...body, ok: body.ok ?? true };
      }
      if (state && terminalFailureStates.has(state)) {
        const { extra, retryAfter } = extractProblemDetails(body, resp);
        throw new ApiError(
          body.detail || body.error || body.data || `Operation ${state}.`,
          body.log_tail ?? [],
          resp.status >= 400 ? resp.status : 409,
          body.code || `operation_${state}`,
          operationId,
          journalUnavailable,
          undefined,
          extra,
          retryAfter,
        );
      }
      if (state === "unknown") {
        throw new ApiError("Operation outcome unavailable.", [], resp.status, "outcome_unknown", operationId, journalUnavailable);
      }
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (signal?.aborted) throw error;
    }
  }
  throw new ApiError("Operation outcome unavailable.", [], 202, "outcome_unknown", operationId, journalUnavailable);
}

export async function requestWithMeta<T>(path: string, options: {
  signal?: AbortSignal; body?: object; partial?: boolean; timeoutMs?: number; instance?: string;
} = {}): Promise<{ data: T; etag: string | null }> {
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
  let data: Record<string, unknown>;
  try {
    response = await fetch(`/api/v1/${journaled ? "operations" : path}`, {
      cache: "no-store",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      ...(body === undefined ? {} : {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "lapis-webui",
          ...(operationId ? { "Idempotency-Key": `"${operationId}"` } : {}),
        },
        body: JSON.stringify(payload),
      }),
    });
    if (response.status === 401) {
      endBrowserSession();
      return new Promise<never>(() => {});
    }
    data = await response.json();
  } catch (error) {
    if (body === undefined) throw error;
    throw new ApiError("The operation result is unknown. Refresh engine status before retrying.", [], undefined, "outcome_unknown", operationId);
  }
  const etag = response.headers.get("ETag");
  const journalUnavailable = journaled && data.journal_available === false;
  const noJournalRecord = journalUnavailable || data.code === "journal_unavailable" || data.code === "instance_required";
  if (operationId && noJournalRecord) {
    try {
      if (localStorage.getItem("lapis-recent-operation") === operationId) localStorage.removeItem("lapis-recent-operation");
    } catch { /* Browser storage is optional. */ }
  }
  const journalId = noJournalRecord ? undefined : operationId;
  const op = data.operation as OperationRecord | undefined;
  const opState = op?.state;

  if (journaled && (response.status === 202 || opState === "pending" || opState === "running")) {
    const locationHeader = response.headers.get("Location");
    const pollUrl = locationHeader || (journalId ? `/api/v1/operations/${encodeURIComponent(journalId)}` : null);
    if (pollUrl && (opState === "pending" || opState === "running" || (response.status === 202 && !opState && data.ok !== true))) {
      const settled = await pollOperationLocation(pollUrl, journalId, journalUnavailable, signal, Math.max(timeoutMs, 30000));
      return { data: { ...data, ...settled } as T, etag };
    }
    if (response.status === 202 && data.ok === true && (!opState || terminalSuccessStates.has(opState))) {
      return { data: data as T, etag };
    }
    throw new ApiError("Operation outcome unavailable.", [], response.status, "outcome_unknown", journalId, journalUnavailable);
  }

  if (journaled && opState === "unknown") {
    throw new ApiError("Operation outcome unavailable.", [], response.status, "outcome_unknown", journalId, journalUnavailable);
  }
  if (!response.ok || (!partial && data.ok !== true) || (journaled && opState && terminalFailureStates.has(opState))) {
    const { extra, retryAfter } = extractProblemDetails(data, response);
    throw new ApiError(
      String(data.detail || data.error || data.data || (journaled && opState && terminalFailureStates.has(opState)
        ? "The previous request was rejected." : `HTTP ${response.status}`)),
      Array.isArray(data.log_tail) ? (data.log_tail as string[]) : [],
      response.status,
      (typeof data.code === "string" ? data.code : undefined) || (body !== undefined && response.status >= 500 ? "outcome_unknown" : undefined),
      journalId,
      journalUnavailable,
      typeof data.current_etag === "string" ? data.current_etag : undefined,
      extra,
      retryAfter,
    );
  }
  return { data: data as T, etag };
}

export async function request<T>(path: string, options: {
  signal?: AbortSignal; body?: object; partial?: boolean; timeoutMs?: number; instance?: string;
} = {}): Promise<T> {
  const { data } = await requestWithMeta<T>(path, options);
  return data;
}

export async function fetchCliCatalog(signal?: AbortSignal): Promise<CliCatalogResponse> {
  return request<CliCatalogResponse>("cli/catalog", { signal });
}

export async function executeCli(req: CliExecuteRequest, signal?: AbortSignal): Promise<CliExecuteResponse> {
  const timeout = AbortSignal.timeout(15000);
  const response = await fetch("/api/v1/cli/execute", {
    method: "POST",
    cache: "no-store",
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "lapis-webui",
    },
    body: JSON.stringify(req),
  });
  if (response.status === 401) {
    endBrowserSession();
    return new Promise<never>(() => {});
  }
  let data: Record<string, unknown> = {};
  try {
    const parsed = await response.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    data = {};
  }
  if (!response.ok || data.ok !== true) {
    const { extra, retryAfter } = extractProblemDetails(data, response);
    throw new ApiError(
      String(data.detail || data.error || data.data || `HTTP ${response.status}`),
      Array.isArray(data.log_tail) ? (data.log_tail as string[]) : [],
      response.status,
      typeof data.code === "string" ? data.code : undefined,
      undefined,
      false,
      typeof data.current_etag === "string" ? data.current_etag : undefined,
      extra,
      retryAfter,
    );
  }
  return data as CliExecuteResponse;
}

export const signOut = () => request("auth/logout", { body: {} });
export const stage = (instance: string, generation: string, commands: string[]) =>
  request("stage", { instance, body: { generation, commands } });
export const getKernel = () => request<KernelInfo>("kernel");
export const getDiff = () => request<{ ok: boolean; diff?: AuthoritativeDiff } & AuthoritativeDiff>("diff");
export const getLatency = (signal?: AbortSignal) =>
  request<LatencySnapshot>("latency", { signal });
export const getLatencyHistory = (source?: LatencyHistorySource, signal?: AbortSignal) =>
  request<LatencyHistoryResponse>(
    source ? `latency/history?source=${encodeURIComponent(source)}` : "latency/history",
    { signal },
  );
export const getTrafficClasses = (signal?: AbortSignal) =>
  request<TrafficClassesResponse>("traffic/classes", { signal });
export const getTrafficHistory = (signal?: AbortSignal) =>
  request<TrafficHistoryResponse>("traffic/history", { signal });
export const getStorageStatus = (signal?: AbortSignal) =>
  request<StorageStatusResponse>("storage", { signal });
export const getConfirmProbe = (signal?: AbortSignal) =>
  request<ConfirmProbeResponse>("confirm-probe", { signal });
export const getAclPolicy = (view: "running" | "candidate" | "effective" = "running") =>
  request<{ ok: boolean; view: string; policy: Record<string, unknown> }>(`acl/policy?view=${view}`);
export const getAclStats = (offset = 0, limit = 256) =>
  request<{
    ok: boolean; slot: number; total: number; offset?: number; limit?: number; truncated?: boolean;
    counter_epoch?: string; counter_reset_mono_ns?: string; rules: Record<string, unknown>[];
  }>(`acl/stats?offset=${offset}&limit=${limit}`);
export const getAclLogs = (limit = 100, afterSeq = "0") =>
  request<{
    ok: boolean; after_seq: string; next_seq: string; gap_detected: boolean; has_more: boolean;
    logs: Record<string, unknown>[]; count: number; acl_log_dropped?: string;
  }>(`acl/logs?after_seq=${encodeURIComponent(afterSeq)}&limit=${limit}`);
export type AclAnalyzeResult = {
  ok: boolean;
  view?: string;
  compile_ok?: boolean;
  compile_error?: string;
  metrics?: Record<string, number | string>;
  findings?: Record<string, unknown>[];
  total_rules?: number;
  total_matched_packets?: string;
  total_rl_drops?: string;
  zero_hit_rules?: number[];
};
export const getAclAnalyze = (view: "candidate" | "running" = "candidate") =>
  request<AclAnalyzeResult>(`acl/analyze?view=${view}`);
export const aclStage = (instance: string, generation: string, commands: string[]) =>
  request("acl/stage", { instance, body: { generation, commands } });


export type StartupConfig = {
  ok?: boolean;
  topology: "standby" | "host" | "inline";
  out_if: string;
  in_if: string;
  xdp_mode: "auto" | "native" | "generic";
  error?: string;
  managed?: boolean;
  exists: boolean;
  writable: boolean;
};

export type StartupConfigSavePayload = {
  topology: "standby" | "host" | "inline";
  out_if?: string;
  in_if?: string;
  xdp_mode?: "auto" | "native" | "generic";
  restart?: boolean;
};

export type StartupConfigSaveResult = {
  ok: boolean;
  saved: boolean;
  restarting?: boolean;
  startup_config?: StartupConfig;
  lifecycle?: Record<string, unknown>;
};

export async function postDaemonStartupConfig(payload: StartupConfigSavePayload, timeoutMs = 37000): Promise<StartupConfigSaveResult> {
  const timeout = AbortSignal.timeout(timeoutMs);
  const response = await fetch("/api/v1/daemon/startup-config", {
    method: "POST",
    cache: "no-store",
    signal: timeout,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "lapis-webui",
    },
    body: JSON.stringify(payload),
  });
  if (response.status === 401) {
    endBrowserSession();
    return new Promise<never>(() => {});
  }
  let data: Record<string, unknown> = {};
  try {
    const parsed = await response.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    data = {};
  }
  if (!response.ok || data.ok === false) {
    const { extra, retryAfter } = extractProblemDetails(data, response);
    throw new ApiError(
      String(data.detail || data.error || `HTTP ${response.status}`),
      Array.isArray(data.log_tail) ? (data.log_tail as string[]) : [],
      response.status,
      typeof data.code === "string" ? data.code : undefined,
      undefined,
      false,
      undefined,
      extra,
      retryAfter,
    );
  }
  return data as StartupConfigSaveResult;
}

export async function postDaemonLifecycle(action: "start" | "stop" | "restart", timeoutMs = 5000) {
  const timeout = AbortSignal.timeout(timeoutMs);
  const response = await fetch("/api/v1/daemon/lifecycle", {
    method: "POST",
    cache: "no-store",
    signal: timeout,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "lapis-webui",
    },
    body: JSON.stringify({ action }),
  });
  if (response.status === 401) {
    endBrowserSession();
    return new Promise<never>(() => {});
  }
  let data: Record<string, unknown> = {};
  try {
    const parsed = await response.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    data = {};
  }
  if (!response.ok || data.ok === false) {
    const { extra, retryAfter } = extractProblemDetails(data, response);
    throw new ApiError(
      String(data.detail || data.error || `HTTP ${response.status}`),
      Array.isArray(data.log_tail) ? (data.log_tail as string[]) : [],
      response.status,
      typeof data.code === "string" ? data.code : undefined,
      undefined,
      false,
      undefined,
      extra,
      retryAfter,
    );
  }
  return data;
}

export async function patchCandidate<T = { ok: boolean; generation?: string; commands_applied?: number; data?: string }>(
  patch: object | unknown[],
  etag: string,
  mediaType: "application/merge-patch+json" | "application/json-patch+json" = "application/merge-patch+json",
): Promise<{ data: T; etag: string | null }> {
  if (!etag) {
    throw new ApiError("Candidate ETag unavailable. Reloading policy review.", [], 412, "etag_mismatch");
  }
  let response: Response;
  try {
    response = await fetch("/api/v1/config/candidate", {
      signal: AbortSignal.timeout(10000),
      method: "PATCH",
      cache: "no-store",
      headers: {
        "Content-Type": mediaType,
        "If-Match": etag,
        "X-Requested-With": "lapis-webui",
      },
      body: JSON.stringify(patch),
    });
  } catch {
    throw new ApiError("The candidate change could not be verified. Reloading policy review.", [], undefined, "outcome_unknown");
  }
  if (response.status === 401) {
    endBrowserSession();
    return new Promise<never>(() => {});
  }
  let data: Record<string, unknown> = {};
  try {
    const parsed = await response.json();
    if (parsed && typeof parsed === "object") data = parsed as Record<string, unknown>;
  } catch {
    data = {};
  }
  if (!response.ok || data.ok !== true) {
    const { extra, retryAfter } = extractProblemDetails(data, response);
    throw new ApiError(
      String(data.detail || data.error || `HTTP ${response.status}`),
      [],
      response.status,
      (typeof data.code === "string" ? data.code : undefined) || (response.status === 412 ? "etag_mismatch" : undefined),
      undefined,
      false,
      typeof data.current_etag === "string" ? data.current_etag : undefined,
      extra,
      retryAfter,
    );
  }
  return { data: data as T, etag: response.headers.get("ETag") };
}

type QueryState<T> = {
  path: string; data: T | null; etag: string | null; error: string; loading: boolean; refreshing: boolean;
  revision: number; readAt: number | null; startedAt: number | null; receivedAt: number | null;
};

export function useQuery<T>(path: string, { enabled = true, interval = 0, partial = false, revision = 0 } = {}) {
  const [reloadTick, setReloadTick] = useState(0);
  const reload = useCallback(() => setReloadTick(n => n + 1), []);
  const [state, setState] = useState<QueryState<T>>({
    path, data: null, etag: null, error: "", loading: enabled, refreshing: false,
    revision, readAt: null, startedAt: null, receivedAt: null,
  });
  useEffect(() => {
    if (!enabled) return;
    const abort = new AbortController();
    let running = false;

    async function load() {
      if (running || document.hidden) return;
      running = true;
      setState(prev => {
        if (prev.path === path && (prev.data !== null || prev.error !== "")) {
          return { ...prev, loading: false, refreshing: true };
        }
        return {
          path, data: null, etag: null, error: "", loading: true, refreshing: false,
          revision, readAt: null, startedAt: null, receivedAt: null,
        };
      });
      try {
        const startedAt = performance.now();
        const { data, etag } = await requestWithMeta<T>(path, { signal: abort.signal, partial });
        const receivedAt = performance.now();
        if (!abort.signal.aborted) setState({
          path, data, etag, error: "", loading: false, refreshing: false, revision,
          readAt: Date.now(), startedAt, receivedAt,
        });
      } catch (error) {
        if (!abort.signal.aborted) {
          const message = error instanceof Error ? error.message : "Request failed";
          setState(prev => ({
            path, data: prev.path === path ? prev.data : null, etag: prev.path === path ? prev.etag : null,
            error: message, loading: false, refreshing: false, revision,
            readAt: prev.path === path ? prev.readAt : null,
            startedAt: prev.path === path ? prev.startedAt : null,
            receivedAt: prev.path === path ? prev.receivedAt : null,
          }));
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
  }, [path, enabled, interval, partial, revision, reloadTick]);

  if (enabled && state.path === path) {
    const initialLoading = state.data === null && state.error === "" && state.loading;
    const refreshing = !initialLoading && (state.refreshing || state.revision !== revision);
    return { ...state, loading: initialLoading, refreshing, reload };
  }
  return {
    path, data: null, etag: null, error: "", loading: enabled, refreshing: false,
    revision, readAt: null, startedAt: null, receivedAt: null, reload,
  };
}
