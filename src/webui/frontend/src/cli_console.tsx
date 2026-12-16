import { endBrowserSession } from "./api";
import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  AlertTriangle, Check, ChevronsUpDown, Copy, Maximize2, Minimize2,
  PanelBottom, PanelRight, Plus, Terminal, Trash2, X,
} from "lucide-preact";
import { tr } from "./language";
import type { OpenWebCliDetail } from "./cli_bridge";
import { CliStartupBanner, renderAnsiText, type CliBannerState } from "./cli_banner";
import { CliLiveTui, CliTuiSnapshot, type CliTuiDescriptor } from "./cli_live_tui";

const HISTORY_KEY = "lapis-cli-history";
const MAX_HISTORY = 100;
const MAX_TRANSCRIPT = 80;
const MIN_HEIGHT = 180;
const LAPIS_GROUPS = ["inspect", "ddos", "acl", "net", "block", "tx"];

type CatalogEntry = {
  id: string;
  group: string;
  verb: string;
  subverbs?: string[];
  usage: string;
  summary: string;
  lifecycle: string;
  auth_tier: string;
  mutating?: boolean;
  destructive?: boolean;
  sensitive?: boolean;
  arg_hints?: string[];
  allowed_for_role?: boolean;
};

type CatalogResponse = {
  ok: boolean;
  schema_version?: string;
  version?: string;
  groups?: string[];
  commands?: CatalogEntry[];
};

type CliExecuteSuccess = {
  ok: true;
  executor?: "lapisctl";
  exit_code?: number;
  dry_run: boolean;
  state_changed: boolean;
  cli_equivalent: string;
  wire_command: string;
  group?: string;
  verb?: string;
  lifecycle?: string;
  auth_tier?: string;
  mutating?: boolean;
  destructive?: boolean;
  requires_confirm?: boolean;
  output?: string;
  data?: unknown;
  tui?: CliTuiDescriptor;
};

type CliProblem = {
  status?: number;
  code?: string;
  title?: string;
  detail?: string;
  error?: string;
  executor?: "lapisctl";
  exit_code?: number;
  type?: string;
  cli_equivalent?: string;
  wire_command?: string;
  destructive?: boolean;
};

type PendingConfirmation = {
  command: string;
  cliEquivalent: string;
  wireCommand: string;
  detail: string;
};

type TranscriptItem = {
  id: string;
  timestamp: string;
  command: string;
  ok: boolean;
  dryRun: boolean;
  stateChanged: boolean;
  executor?: "lapisctl";
  exitCode?: number;
  authTier?: string;
  lifecycle?: string;
  destructive?: boolean;
  cliEquivalent?: string;
  wireCommand?: string;
  outputText: string;
  tuiMode?: CliTuiDescriptor["mode"];
  tuiData?: unknown;
  errorStatus?: number;
  errorCode?: string;
  errorTitle?: string;
  errorDetail?: string;
};

type ActiveTuiSession = {
  descriptor: CliTuiDescriptor;
  initialData: unknown;
};

type Suggestion = {
  insertText: string;
  usage: string;
  summary: string;
  authTier: string;
  lifecycle: string;
  destructive: boolean;
  allowed: boolean;
};

export type CliConsoleDrawerProps = {
  open: boolean;
  onOpenBrowserSsh?: () => void;
  onClose: () => void;
  role: string;
  onStateChanged: () => void;
  prefill?: OpenWebCliDetail;
  dock?: "right" | "bottom";
  onToggleDock?: () => void;
  paneWidth?: number;
  paneHeight?: number;
  onResizeWidth?: (width: number) => void;
  onResizeHeight?: (height: number) => void;
  fullscreen?: boolean;
  onToggleFullscreen?: () => void;
  onExitFullscreen?: () => void;
  expanded?: boolean;
  onToggleExpand?: () => void;
  daemonOffline?: boolean;
};

function loadHistory(): string[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((v): v is string => typeof v === "string" && v.trim().length > 0).slice(0, MAX_HISTORY);
  } catch {
    return [];
  }
}

function isSensitiveCliCommand(cmd: string, catalog: CatalogEntry[] = []): boolean {
  const norm = cmd.trim().replace(/^(?:sudo\s+)?(?:lapisctl|lapis)\s+/i, "").toLowerCase();
  if (/\b(?:management|mgmt[-_][a-z0-9_-]+|persist[-_]id|persist)\b/.test(norm)) return true;
  const tokens = norm.split(/\s+/);
  if (tokens[0] === "tx" && ["commit", "confirm", "rollback", "cancel", "cancel-commit"].includes(tokens[1]) &&
      tokens.length > 2) return true;
  if (catalog.some(entry => entry.sensitive && entry.group.startsWith(tokens[0] ?? "") &&
      Boolean(tokens[1]) && entry.verb.startsWith(tokens[1]))) return true;
  return tokens.some((word, i) => "ddos".startsWith(word) &&
    Boolean(tokens[i + 1]) && "management".startsWith(tokens[i + 1]));

}

function saveHistory(items: string[]) {
  try {
    const filtered = items.filter(c => !isSensitiveCliCommand(c)).slice(0, MAX_HISTORY);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(filtered));
  } catch {
    // Storage quota or private mode; ignore silently.
  }
}

function formatOutput(res: CliExecuteSuccess): string {
  const raw = typeof res.output === "string" ? res.output : "";
  const trimmed = raw.trim();
  if (trimmed) {
    if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2);
      } catch {
        // Keep raw text.
      }
    }
    return raw;
  }
  if (res.data !== undefined && res.data !== null && typeof res.data === "object") {
    try {
      return JSON.stringify(res.data, null, 2);
    } catch {
      // Ignore serialization error.
    }
  }
  return res.ok ? "OK" : "";
}

function inContext(catalog: CatalogEntry[], input: string, context: string) {
  if (!context) return input;
  const tokens = input.trim().split(/\s+/);
  const first = tokens[0];
  if (first === "sudo" || first === "lapisctl" || first === "lapis" ||
      LAPIS_GROUPS.includes(first) || catalog.some(entry => entry.group === first)) return input;
  if (first === "help" || first === "?") {
    const args = tokens.slice(1);
    return LAPIS_GROUPS.includes(args[0]) || catalog.some(entry => entry.group === args[0])
      ? `help ${args.join(" ")}` : `help ${context} ${args.join(" ")}`.trimEnd();
  }
  if (catalog.some(entry => entry.group === context && entry.verb.startsWith(first)) ||
      !catalog.some(entry => entry.group.startsWith(first))) {
    return `${context} ${input}`;
  }
  return input;
}

function suggestionFor(entry: CatalogEntry, insertText: string): Suggestion {
  return {
    insertText, usage: entry.usage, summary: entry.summary, authTier: entry.auth_tier,
    lifecycle: entry.lifecycle, destructive: !!entry.destructive,
    allowed: entry.allowed_for_role !== false,
  };
}

function buildSuggestions(catalog: CatalogEntry[], rawInput: string, context: string, caret = rawInput.length): Suggestion[] {
  const front = rawInput.slice(0, caret);
  if (!front.trim()) return [];
  const full = inContext(catalog, rawInput, context);
  const offset = full === rawInput ? 0 : full.endsWith(rawInput) ? full.length - rawInput.length : -1;
  if (offset < 0) return [];
  const prefixed = full.match(/^\s*(?:sudo\s+)?(?:lapisctl|lapis)\s+/)?.[0] ?? "";
  const command = full.slice(prefixed.length);
  const index = caret + offset - prefixed.length;
  if (index < 0) return [];
  const before = command.slice(0, index);
  const tokens = before.trim().split(/\s+/).filter(Boolean);
  const editing = !/\s$/.test(before);
  const partial = editing ? tokens.pop() ?? "" : "";
  const endOfToken = command.slice(index).match(/^\S*/)?.[0].length ?? 0;
  if (partial.startsWith("'") || partial.startsWith('"')) return [];
  const entries = catalog.filter(item => item.allowed_for_role !== false);
  let matches: { word: string; entry: CatalogEntry }[] = [];
  if (!tokens.length) {
    matches = entries.map(entry => ({ word: entry.group, entry }));
  } else {
    const groups = [...new Set(entries.map(item => item.group))].filter(group => group.startsWith(tokens[0]));
    const group = groups.includes(tokens[0]) ? tokens[0] : groups.length === 1 ? groups[0] : undefined;
    const groupEntries = entries.filter(item => item.group === group);
    if (tokens.length === 1) {
      matches = groupEntries.map(entry => ({ word: entry.verb, entry }));
    } else {
      const verbs = groupEntries.filter(item => item.verb.startsWith(tokens[1]));
      const exact = verbs.find(item => item.verb === tokens[1]);
      const entry = exact ?? (verbs.length === 1 ? verbs[0] : undefined);
      if (entry) {
        const words = tokens.length === 2 && !partial.startsWith("-")
          ? entry.subverbs ?? [] : (entry.arg_hints ?? []).filter(word => word.startsWith("--") && !word.includes(" "));
        matches = words.map(word => ({ word, entry }));
      }
    }
  }
  const seen = new Set<string>();
  return matches.filter(({ word }) => {
    if (!word.startsWith(partial) || seen.has(word)) return false;
    seen.add(word);
    return true;
  }).slice(0, 8).map(({ word, entry }) => {
    const suffix = command.slice(index + endOfToken);
    const prefix = (offset ? "" : prefixed) + before.slice(offset ? offset : 0, before.length - partial.length);
    return suggestionFor(entry, prefix + word + suffix);
  });
}

const MAX_TERMINALS = 5;

export function CliConsoleDrawer(props: CliConsoleDrawerProps) {
  const [tabs, setTabs] = useState([1]);
  const [active, setActive] = useState(1);
  const [prefill, setPrefill] = useState<{ tab: number; detail: OpenWebCliDetail }>();
  const nextId = useRef(2);

  useEffect(() => {
    if (props.prefill) setPrefill({ tab: active, detail: props.prefill });
  }, [props.prefill]);

  function newTab() {
    if (tabs.length >= MAX_TERMINALS) return;
    const id = nextId.current++;
    setTabs([...tabs, id]);
    setActive(id);
  }

  function closeTab(id: number) {
    const rest = tabs.filter(tab => tab !== id);
    if (!rest.length) {
      const next = nextId.current++;
      setTabs([next]);
      setActive(next);
      props.onClose();
    } else {
      setTabs(rest);
      if (active === id) setActive(rest[Math.max(0, tabs.indexOf(id) - 1)]);
    }
  }

  const tabStrip = <>
    <div class="cli-term-tabs" role="tablist" aria-label={tr("Terminal sessions")}>
      {tabs.map(id => (
        <div class="cli-term-tab-wrap" key={id}>
          <button type="button" role="tab" aria-selected={id === active} aria-controls={`lapis-terminal-${id}`}
            id={`lapis-terminal-tab-${id}`} tabIndex={id === active ? 0 : -1}
            class="cli-term-tab" onClick={() => setActive(id)} onKeyDown={event => {
              if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
              event.preventDefault();
              const next = tabs[(tabs.indexOf(id) + tabs.length + (event.key === "ArrowRight" ? 1 : -1)) % tabs.length];
              setActive(next);
              window.requestAnimationFrame(() => document.getElementById(`lapis-terminal-tab-${next}`)?.focus());
            }}>
            <span class={`cli-term-dot${props.daemonOffline ? " offline" : ""}`} aria-hidden="true" />
            <span>lapisctl {id}</span>
          </button>
          {tabs.length > 1 && <button type="button" class="cli-term-icon cli-tab-close"
            aria-label={`${tr("Close terminal")} ${id}`} onClick={() => closeTab(id)}><X size={12} /></button>}
        </div>
      ))}
    </div>
    <button type="button" class="cli-term-icon" disabled={tabs.length >= MAX_TERMINALS}
      aria-label={tr("New terminal")} title={tr("New terminal")} onClick={newTab}><Plus size={15} /></button>
  </>;

  return <>{tabs.map(id => <CliTerminalSession key={id} {...props}
    current={id === active} tabId={id} tabStrip={tabStrip}
    prefill={prefill?.tab === id ? prefill.detail : undefined}
    onExitSession={() => closeTab(id)} />)}</>;
}

function CliTerminalSession({
  open, current, tabId, tabStrip, onExitSession, onOpenBrowserSsh,
  onClose, role, onStateChanged, prefill, dock = "right", onToggleDock,
  paneWidth = 520, paneHeight = 340, onResizeWidth, onResizeHeight,
  fullscreen = false, onToggleFullscreen, onExitFullscreen,
  expanded = false, onToggleExpand, daemonOffline = false,
}: CliConsoleDrawerProps & { current: boolean; tabId: number; tabStrip: ComponentChildren; onExitSession: () => void }) {
  const visible = open && current;
  const [context, setContext] = useState("");
  const [completionIndex, setCompletionIndex] = useState(-1);
  const [caret, setCaret] = useState(0);
  const [input, setInput] = useState("");
  const [dryRun, setDryRun] = useState(false);
  const [running, setRunning] = useState(false);
  const [catalog, setCatalog] = useState<CatalogEntry[]>([]);
  const [catalogError, setCatalogError] = useState("");
  const [banner, setBanner] = useState<CliBannerState | null>(null);
  const [bannerRev, setBannerRev] = useState(0);
  const [activeTui, setActiveTui] = useState<ActiveTuiSession | null>(null);
  const [transcript, setTranscript] = useState<TranscriptItem[]>([]);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirmation | null>(null);
  const [history, setHistory] = useState<string[]>(() => loadHistory());
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [draftBeforeHistory, setDraftBeforeHistory] = useState("");
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const inputRef = useRef<HTMLInputElement>(null);
  const transcriptRef = useRef<HTMLDivElement>(null);
  const scrollTopRef = useRef<number | undefined>(undefined);
  const followOutputRef = useRef(true);
  const mountedRef = useRef(true);
  const catalogRoleRef = useRef<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const onStateChangedRef = useRef(onStateChanged);
  onStateChangedRef.current = onStateChanged;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Stop live TUI when drawer closes
  useEffect(() => {
    if (!open) setActiveTui(null);
  }, [open]);

  // Fetch /api/v1/cli/catalog when opened or when role changes
  useEffect(() => {
    if (!visible) return;
    if (catalogRoleRef.current === role && catalog.length > 0) return;

    const abort = new AbortController();
    (async () => {
      try {
        const resp = await fetch("/api/v1/cli/catalog", {
          cache: "no-store",
          signal: abort.signal,
        });
        if (resp.status === 401) endBrowserSession();
        const data: CatalogResponse = await resp.json().catch(() => ({ ok: false }));
        if (!abort.signal.aborted && mountedRef.current) {
          if (resp.ok && Array.isArray(data.commands)) {
            setCatalog(data.commands);
            setCatalogError("");
            catalogRoleRef.current = role;
          } else {
            setCatalogError(tr("Failed to load CLI catalog."));
          }
        }
      } catch (err) {
        if (!abort.signal.aborted && mountedRef.current) {
          setCatalogError(err instanceof Error ? err.message : tr("Failed to load CLI catalog."));
        }
      }
    })();

    return () => abort.abort();
  }, [visible, role]);

  // Fetch /api/v1/cli/banner when opened or when role / daemonOffline / state changes
  useEffect(() => {
    if (!visible) return;

    const abort = new AbortController();
    (async () => {
      try {
        const resp = await fetch("/api/v1/cli/banner", {
          cache: "no-store",
          signal: abort.signal,
        });
        if (resp.status === 401) {
          endBrowserSession();
          return;
        }
        const data = (await resp.json().catch(() => null)) as CliBannerState | null;
        if (!abort.signal.aborted && mountedRef.current && resp.ok && data) {
          setBanner(data);
        }
      } catch {
        // Keep last known banner or fallback inside CliStartupBanner.
      }
    })();

    return () => abort.abort();
  }, [visible, role, daemonOffline, bannerRev]);

  // Focus input whenever drawer opens
  useEffect(() => {
    if (!visible || activeTui) return;
    const raf = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [visible, activeTui]);

  useEffect(() => {
    if (!prefill) return;
    setActiveTui(null);
    setContext("");
    setInput(prefill.command);
    setCaret(prefill.command.length);
    if (typeof prefill.dryRun === "boolean") setDryRun(prefill.dryRun);
    setHistoryIdx(-1);
    setShowSuggestions(false);
    setPendingConfirm(null);
    const raf = window.requestAnimationFrame(() => inputRef.current?.focus());
    return () => window.cancelAnimationFrame(raf);
  }, [prefill]);

  const suggestions = useMemo(
    () => (showSuggestions ? buildSuggestions(catalog, input, context, caret) : []),
    [catalog, input, showSuggestions, context, caret],
  );

  useEffect(() => {
    const output = transcriptRef.current;
    if (!output || !visible || activeTui) return;
    if (followOutputRef.current) output.scrollTop = output.scrollHeight;
    else if (scrollTopRef.current !== undefined) output.scrollTop = scrollTopRef.current;
  }, [visible, transcript, pendingConfirm, running, activeTui]);

  function handleConsoleKeyDown(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "f") {
      if (onToggleFullscreen) {
        event.preventDefault();
        event.stopPropagation();
        onToggleFullscreen();
      }
      return;
    }

    if (event.key !== "Escape") return;
    event.preventDefault();
    event.stopPropagation();

    // 1. Live TUI active -> exit Live TUI
    if (activeTui) {
      setActiveTui(null);
      window.requestAnimationFrame(() => inputRef.current?.focus());
      return;
    }
    // 2. pendingConfirm or suggestions open -> dismiss them
    if (pendingConfirm || suggestions.length > 0) {
      if (pendingConfirm) setPendingConfirm(null);
      else {
        setShowSuggestions(false);
        setCompletionIndex(-1);
      }
      inputRef.current?.focus();
      return;
    }
    // 3. Fullscreen active -> exit fullscreen (do NOT close drawer)
    if (fullscreen && onExitFullscreen) {
      onExitFullscreen();
      inputRef.current?.focus();
      return;
    }
    // 4. Otherwise -> close drawer
    onClose();
  }

  function pushHistory(cmd: string) {
    const trimmed = cmd.trim();
    if (!trimmed || isSensitiveCliCommand(trimmed, catalog)) return;
    setHistory(prev => {
      const next = prev[0] === trimmed ? prev : [trimmed, ...prev.filter(x => x !== trimmed)].slice(0, MAX_HISTORY);
      saveHistory(next);
      return next;
    });
    setHistoryIdx(-1);
    setDraftBeforeHistory("");
  }

  async function executeCommand(rawCmd: string, opts?: { dryRunOverride?: boolean; confirmDestructive?: boolean }) {
    const trimmed = rawCmd.trim();
    if (!trimmed || running) return;
    followOutputRef.current = true;

    const useDryRun = opts?.dryRunOverride ?? dryRun;
    const confirmDestructive = !!opts?.confirmDestructive;

    setRunning(true);
    setShowSuggestions(false);
    setPendingConfirm(null);
    pushHistory(trimmed);

    const timestamp = new Date().toLocaleTimeString("en-GB", { hour12: false });
    const entryId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    try {
      const resp = await fetch("/api/v1/cli/execute", {
        signal: AbortSignal.timeout(15000),
        method: "POST",
        cache: "no-store",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "lapis-webui",
        },
        body: JSON.stringify({
          command: trimmed,
          dry_run: useDryRun,
          confirm_destructive: confirmDestructive,
        }),
      });
      if (resp.status === 401) {
        endBrowserSession();
        return;
      }

      const retryAfter = resp.headers.get("Retry-After");
      const body = (await resp.json().catch(() => ({}))) as CliExecuteSuccess & CliProblem;
      if (resp.status === 429 && retryAfter && !body.detail) {
        body.detail = `${tr("Rate limit exceeded. Retry after")} ${retryAfter}s.`;
      }
      if (!mountedRef.current) {
        if (resp.ok && body.state_changed) onStateChangedRef.current();
        return;
      }

      if (resp.status === 409 && body.code === "confirmation_required") {
        setPendingConfirm({
          command: trimmed,
          cliEquivalent: body.cli_equivalent || `lapisctl ${trimmed}`,
          wireCommand: body.wire_command || "",
          detail: body.detail || tr("Destructive command requires explicit confirmation."),
        });
        return;
      }

      if (!resp.ok || body.ok !== true) {
        setTranscript(prev => [...prev.slice(-(MAX_TRANSCRIPT - 1)),
          {
            id: entryId,
            timestamp,
            command: trimmed,
            ok: false,
            dryRun: useDryRun,
            stateChanged: false,
            outputText: "",
            executor: body.executor,
            exitCode: body.exit_code,
            errorStatus: body.status ?? resp.status,
            errorCode: body.code || `http_${resp.status}`,
            errorTitle: body.title || tr("Command failed"),
            errorDetail: body.detail || body.error || `HTTP ${resp.status}`,
          },
        ]);
        return;
      }

      if (body.tui?.live === true) {
        setActiveTui({
          descriptor: body.tui,
          initialData: body.data,
        });
        return;
      }

      const isTuiSnapshot = Boolean(body.tui && !body.tui.live);

      setTranscript(prev => [...prev.slice(-(MAX_TRANSCRIPT - 1)),
        {
          id: entryId,
          timestamp,
          command: trimmed,
          ok: true,
          dryRun: !!body.dry_run,
          stateChanged: !!body.state_changed,
          executor: body.executor,
          exitCode: body.exit_code,
          authTier: body.auth_tier,
          lifecycle: body.lifecycle,
          destructive: !!body.destructive,
          cliEquivalent: body.cli_equivalent,
          wireCommand: body.wire_command,
          outputText: formatOutput(body),
          tuiMode: isTuiSnapshot ? body.tui?.mode : undefined,
          tuiData: isTuiSnapshot ? body.data : undefined,
        },
      ]);

      if (body.state_changed === true) {
        setBannerRev(rev => rev + 1);
        onStateChangedRef.current();
      }
    } catch (err) {
      if (!mountedRef.current) return;
      setTranscript(prev => [...prev.slice(-(MAX_TRANSCRIPT - 1)),
        {
          id: entryId,
          timestamp,
          command: trimmed,
          ok: false,
          dryRun: useDryRun,
          stateChanged: false,
          outputText: "",
          errorCode: "network_error",
          errorTitle: tr("Network error"),
          errorDetail: err instanceof Error ? err.message : tr("Request failed"),
        },
      ]);
    } finally {
      if (mountedRef.current) {
        setRunning(false);
        window.requestAnimationFrame(() => inputRef.current?.focus());
      }
    }
  }

  function handleSubmit(event: Event) {
    event.preventDefault();
    if (completionIndex >= 0 && suggestions[completionIndex]) {
      applySuggestion(suggestions[completionIndex]);
      return;
    }
    const trimmed = input.trim();
    if (!trimmed || trimmed.startsWith("#")) return;
    setInput("");
    setCaret(0);
    setCompletionIndex(-1);
    setShowSuggestions(false);
    setHistoryIdx(-1);
    if (trimmed === "clear" || trimmed === "cls") {
      setTranscript([]);
      setPendingConfirm(null);
      return;
    }
    if (trimmed === ".." || (trimmed === "exit" && context)) {
      setContext("");
      return;
    }
    if (trimmed === "exit" || trimmed === "quit") {
      onExitSession();
      return;
    }

    const groups = catalog.length
      ? [...new Set(catalog.map(entry => entry.group))].filter(group => group !== "help")
      : LAPIS_GROUPS;
    const use = /^use(?:\s+(\S+))?$/.exec(trimmed);
    const matches = (use ? groups.filter(group => group.startsWith(use[1] ?? ""))
      : !context ? groups.filter(group => group.startsWith(trimmed)) : []);
    const exact = groups.includes(use?.[1] ?? trimmed) ? use?.[1] ?? trimmed : undefined;
    if (use || exact || matches.length) {
      if (exact || matches.length === 1) {
        setContext(exact ?? matches[0]);
        pushHistory(`use ${exact ?? matches[0]}`);
      } else {
        const message = matches.length ? `Choose a group: ${matches.join(", ")}.` : tr("Unknown command group.");
        setTranscript(prev => [...prev.slice(-(MAX_TRANSCRIPT - 1)), {
          id: `${Date.now()}-context`, timestamp: new Date().toLocaleTimeString(),
          command: trimmed, ok: false, dryRun: false, stateChanged: false, outputText: "",
          errorDetail: message,
        }]);
      }
      return;
    }
    void executeCommand(inContext(catalog, trimmed, context));
  }

  function applySuggestion(suggestion: Suggestion) {
    const next = suggestion.insertText;
    const suffix = input.slice(caret).match(/^\S*/)?.[0] ?? "";
    const remainder = input.slice(caret + suffix.length);
    const pos = Math.max(0, next.length - remainder.length);
    const text = pos === next.length ? `${next} ` : next;
    const nextCaret = pos === next.length ? pos + 1 : pos;
    setInput(text);
    setCaret(nextCaret);
    setCompletionIndex(-1);
    setShowSuggestions(false);
    window.requestAnimationFrame(() => inputRef.current?.setSelectionRange(nextCaret, nextCaret));
  }

  function handleInputKeyDown(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "l") {
      event.preventDefault();
      setTranscript([]);
      setPendingConfirm(null);
      return;
    }
    if (event.ctrlKey && !event.metaKey && event.key.toLowerCase() === "c") {
      const sel = window.getSelection();
      const field = inputRef.current;
      if (!sel?.toString() && field?.selectionStart === field?.selectionEnd) {
        event.preventDefault();
        if (input.trim()) {
          const ts = new Date().toLocaleTimeString("en-GB", { hour12: false });
          setTranscript(prev => [...prev.slice(-(MAX_TRANSCRIPT - 1)), {
            id: `${Date.now()}-sigint`,
            timestamp: ts,
            command: `${input}^C`,
            ok: true,
            dryRun: false,
            stateChanged: false,
            outputText: "",
          }]);
        }
        setInput("");
        setCaret(0);
        setHistoryIdx(-1);
        setCompletionIndex(-1);
        setShowSuggestions(false);
        setPendingConfirm(null);
        return;
      }
    }
    if (event.key === "Tab" && !event.shiftKey && input.trim()) {
      const candidates = buildSuggestions(catalog, input, context, caret);
      if (candidates.length) {
        event.preventDefault();
        if (candidates.length === 1) applySuggestion(candidates[0]);
        else {
          setShowSuggestions(true);
          setCompletionIndex(index => (index + 1) % candidates.length);
        }
      }
      return;
    }

    if ((event.key === "ArrowUp" || event.key === "ArrowDown") && completionIndex >= 0 && suggestions.length) {
      event.preventDefault();
      const delta = event.key === "ArrowUp" ? -1 : 1;
      setCompletionIndex(index => (index + suggestions.length + delta) % suggestions.length);
      return;
    }

    if (event.shiftKey && (event.key === "PageUp" || event.key === "PageDown")) {
      event.preventDefault();
      const view = transcriptRef.current;
      if (view) view.scrollTop += view.clientHeight * (event.key === "PageUp" ? -1 : 1);
      return;
    }

    if (event.ctrlKey && !event.altKey && !event.metaKey && ["a", "e", "k", "w"].includes(event.key.toLowerCase())) {
      event.preventDefault();
      const key = event.key.toLowerCase();
      const pos = inputRef.current?.selectionStart ?? input.length;
      const start = key === "w" ? input.slice(0, pos).replace(/\S+\s*$/, "").length : pos;
      const nextPos = key === "a" ? 0 : key === "e" ? input.length : start;
      if (key === "k") setInput(input.slice(0, pos));
      if (key === "w") setInput(input.slice(0, start) + input.slice(pos));
      setCaret(nextPos);
      setCompletionIndex(-1);
      setShowSuggestions(false);
      window.requestAnimationFrame(() => inputRef.current?.setSelectionRange(nextPos, nextPos));
      return;
    }

    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (history.length === 0) return;
      if (historyIdx === -1) {
        setDraftBeforeHistory(input);
        setHistoryIdx(0);
        setInput(history[0]);
        setCaret(history[0].length);
      } else if (historyIdx + 1 < history.length) {
        const nextIdx = historyIdx + 1;
        setHistoryIdx(nextIdx);
        setInput(history[nextIdx]);
        setCaret(history[nextIdx].length);
      }
      setShowSuggestions(false);
      return;
    }

    if (event.ctrlKey && !event.metaKey && !event.altKey && (event.key === "u" || event.key === "U")) {
      event.preventDefault();
      setInput("");
      setCaret(0);
      setCompletionIndex(-1);
      setShowSuggestions(false);
      return;
    }

    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (historyIdx === -1) return;
      if (historyIdx === 0) {
        setHistoryIdx(-1);
        setInput(draftBeforeHistory);
        setCaret(draftBeforeHistory.length);
      } else {
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setInput(history[nextIdx]);
        setCaret(history[nextIdx].length);
      }
      setShowSuggestions(false);
      return;
    }
  }

  const resizeCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => () => {
    resizeCleanupRef.current?.();
    resizeCleanupRef.current = null;
  }, []);

  function startResize(event: PointerEvent) {
    if (fullscreen) return;
    event.preventDefault();
    resizeCleanupRef.current?.();
    const startX = event.clientX;
    const startY = event.clientY;
    const startW = paneWidth;
    const startH = event.currentTarget instanceof HTMLElement
      ? event.currentTarget.parentElement?.getBoundingClientRect().height ?? paneHeight
      : paneHeight;

    const onMove = (moveEvent: PointerEvent) => {
      if (dock === "right") {
        const maxW = Math.min(960, Math.floor(window.innerWidth * 0.62));
        const nextW = Math.min(maxW, Math.max(360, startW + (startX - moveEvent.clientX)));
        if (onResizeWidth) onResizeWidth(nextW);
      } else {
        const maxH = Math.min(860, Math.max(MIN_HEIGHT, Math.floor(window.innerHeight * 0.72)));
        const nextH = Math.min(maxH, Math.max(MIN_HEIGHT, startH + (startY - moveEvent.clientY)));
        if (onResizeHeight) onResizeHeight(nextH);
      }
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      resizeCleanupRef.current = null;
    };
    resizeCleanupRef.current = onUp;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  }

  async function copyTranscriptOutput(item: TranscriptItem) {
    const text = item.ok
      ? item.outputText
      : `error[${item.errorStatus ?? "cli"}] ${item.errorCode ?? ""}: ${item.errorDetail ?? ""}`.trim();
    try {
      const clean = text.replace(/(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|[\x1b\x80-\x9f]/g, "");
      await navigator.clipboard.writeText(clean);
      if (mountedRef.current) {
        setCopiedId(item.id);
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => {
          if (mountedRef.current) setCopiedId(null);
        }, 1500);
      }
    } catch {
      // Clipboard unavailable.
    }
  }

  function focusPromptIfNotSelecting(event: MouseEvent) {
    if (event.target instanceof Element && event.target.closest("button, input")) return;
    if (!window.getSelection()?.toString()) inputRef.current?.focus();
  }

  if (!visible) return null;

  return (
    <aside
      class={`cli-console-drawer cli-dock-${dock}${fullscreen ? " cli-fullscreen" : ""}`}
      data-dock={dock}
      data-fullscreen={fullscreen ? "true" : undefined}
      data-expanded={!fullscreen && dock === "bottom" && expanded ? "true" : undefined}
      onKeyDown={handleConsoleKeyDown}
      aria-label={tr("LAPIS Web CLI Console")}
    >
      {!fullscreen && (
        <div
          class={`cli-console-resize cli-resize-${dock}`}
          role="separator"
          aria-orientation={dock === "right" ? "vertical" : "horizontal"}
          aria-label={tr("Resize CLI console")}
          onPointerDown={startResize}
        />
      )}

      <header class="cli-console-header">
        <div class="cli-term-left">
          <div class="cli-term-brand">
            <span class="cli-term-badge" aria-hidden="true">
              <Terminal size={13} />
            </span>
            <span class="cli-term-name">{tr("Web CLI Console")}</span>
          </div>

          {tabStrip}
          <span class="cli-term-role" title={tr("Web CLI role")}>{role}</span>

          {onOpenBrowserSsh && (
            <button type="button" class="cli-ssh-link" onClick={onOpenBrowserSsh}>
              {tr("Linux terminal (SSH)")}
            </button>
          )}
          {catalogError && <span class="cli-term-err-tag">{catalogError}</span>}
        </div>

        <div class="cli-term-controls">
          <button
            type="button"
            class={`cli-term-pill${dryRun ? " active" : ""}`}
            aria-pressed={dryRun}
            onClick={() => setDryRun(v => !v)}
            title={tr("Toggle --dry-run preview mode")}
          >
            <span class="cli-term-pill-dot" aria-hidden="true" />
            <span>--dry-run</span>
          </button>

          {onToggleDock && (
            <button
              type="button"
              class="cli-term-icon"
              aria-label={dock === "right" ? tr("Dock CLI to bottom") : tr("Dock CLI to right")}
              title={fullscreen ? tr("Exit fullscreen and switch dock") : (dock === "right" ? tr("Dock bottom") : tr("Dock right"))}
              onClick={() => {
                if (fullscreen) onExitFullscreen?.();
                onToggleDock();
              }}
            >
              {dock === "right" ? <PanelBottom size={14} aria-hidden="true" /> : <PanelRight size={14} aria-hidden="true" />}
            </button>
          )}

          {dock === "bottom" && !fullscreen && onToggleExpand && (
            <button
              type="button"
              class={`cli-term-icon${expanded ? " active" : ""}`}
              aria-pressed={expanded}
              aria-label={expanded ? tr("Restore terminal height") : tr("Expand terminal height")}
              title={expanded ? tr("Restore height") : tr("Expand height")}
              onClick={onToggleExpand}
            >
              <ChevronsUpDown size={14} aria-hidden="true" />
            </button>
          )}

          {onToggleFullscreen && (
            <button
              type="button"
              class={`cli-term-icon${fullscreen ? " active" : ""}`}
              aria-pressed={fullscreen}
              aria-label={fullscreen ? tr("Exit fullscreen (Esc)") : tr("Fullscreen console (Ctrl+Shift+F)")}
              title={fullscreen ? tr("Exit fullscreen (Esc)") : tr("Fullscreen (Ctrl+Shift+F)")}
              onClick={onToggleFullscreen}
            >
              {fullscreen ? <Minimize2 size={14} aria-hidden="true" /> : <Maximize2 size={14} aria-hidden="true" />}
            </button>
          )}

          <button
            type="button"
            class="cli-term-icon"
            onClick={() => { setTranscript([]); setPendingConfirm(null); setActiveTui(null); inputRef.current?.focus(); }}
            disabled={transcript.length === 0 && !pendingConfirm && !activeTui}
            aria-label={tr("Clear terminal (Ctrl+L)")}
            title={tr("Clear (Ctrl+L)")}
          >
            <Trash2 size={13} aria-hidden="true" />
          </button>

          <button
            type="button"
            class="cli-term-icon"
            aria-label={tr("Close CLI console")}
            title={tr("Close (Esc)")}
            onClick={onClose}
          >
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      </header>

      {activeTui ? (
        <div key="cli-tui-viewport" class="cli-console-output cli-tui-viewport" role="tabpanel"
          id={`lapis-terminal-${tabId}`} aria-labelledby={`lapis-terminal-tab-${tabId}`}>
          <CliLiveTui
            key={`${activeTui.descriptor.mode}:${activeTui.descriptor.stream_url}`}
            descriptor={activeTui.descriptor}
            initialData={activeTui.initialData}
            daemonOffline={daemonOffline}
            onExit={() => {
              setActiveTui(null);
              window.requestAnimationFrame(() => inputRef.current?.focus());
            }}
          />
        </div>
      ) : (
        <div
          key="cli-transcript"
          role="tabpanel"
          id={`lapis-terminal-${tabId}`}
          aria-labelledby={`lapis-terminal-tab-${tabId}`}
          ref={transcriptRef}
          class="cli-console-output cli-transcript"
          onClick={focusPromptIfNotSelecting}
          onScroll={event => {
            const view = event.currentTarget;
            scrollTopRef.current = view.scrollTop;
            followOutputRef.current = view.scrollHeight - view.scrollTop - view.clientHeight < 12;
          }}
        >
          <CliStartupBanner
            banner={banner}
            role={role}
            daemonOffline={daemonOffline}
            dryRun={dryRun}
          />

          {transcript.map(item => (
            <article key={item.id} class="cli-console-entry">
              <div class="cli-cmd-line">
                <div class="cli-cmd-main">
                  <span class="cli-console-prompt">
                    <span class="cli-prompt-user">lapis</span>
                    {item.dryRun && <span class="cli-prompt-ctx"> (dry-run)</span>}
                    <span class="cli-prompt-sigil">&gt;</span>
                  </span>
                  <span class="cli-cmd-text">{item.command}</span>
                  {item.stateChanged && <span class="cli-ansi-tag ok">[applied]</span>}
                  {item.destructive && <span class="cli-ansi-tag err">[destructive]</span>}
                </div>
                <div class="cli-cmd-meta">
                  {item.executor === "lapisctl" && item.exitCode !== undefined &&
                    <span class="cli-cmd-ts">lapisctl exit {item.exitCode}</span>}
                  <span class="cli-cmd-ts">{item.timestamp}</span>
                  <button
                    type="button"
                    class="cli-copy-btn"
                    onClick={e => { e.stopPropagation(); void copyTranscriptOutput(item); }}
                    title={tr("Copy output")}
                    aria-label={tr("Copy output")}
                  >
                    {copiedId === item.id ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
                  </button>
                </div>
              </div>

              {item.dryRun && item.wireCommand && (
                <div class="cli-wire-trace"># wire: {item.wireCommand}</div>
              )}

              {item.ok ? (
                item.tuiMode && item.tuiData !== undefined ? (
                  <CliTuiSnapshot mode={item.tuiMode} data={item.tuiData} />
                ) : item.outputText ? (
                  <pre class="cli-stdout">{renderAnsiText(item.outputText)}</pre>
                ) : null
              ) : (
                <div role="alert" class="cli-stderr">
                  <div>
                    <span class="cli-stderr-prefix">
                      error{item.errorStatus ? `[${item.errorStatus}]` : ""}
                      {item.errorCode ? ` ${item.errorCode}` : ""}:
                    </span>{" "}
                    <span class="cli-stderr-msg">
                      {item.errorDetail || item.errorTitle || tr("Command failed")}
                    </span>
                  </div>
                  {(item.errorStatus === 503 && ["daemon_error", "daemon_unavailable"].includes(item.errorCode ?? "")) && (
                    <div class="cli-stderr-hint">
                      {tr("Check the daemon service and socket on the host.")}
                    </div>
                  )}
                </div>
              )}
            </article>
          ))}

          {/* Destructive 409 confirmation inline inside terminal */}
          {pendingConfirm && (
            <div role="alert" class="cli-console-confirm-bar">
              <div class="cli-confirm-text">
                <AlertTriangle size={13} aria-hidden="true" />
                <span>
                  <strong>{tr("Confirm destructive command")}:</strong>{" "}
                  <code class="mono">{pendingConfirm.cliEquivalent}</code> — {pendingConfirm.detail}
                </span>
              </div>
              {pendingConfirm.wireCommand && <code class="cli-wire-trace">{pendingConfirm.wireCommand}</code>}
              <div class="inline-actions">
                <button
                  type="button"
                  class="cli-confirm-danger"
                  disabled={running}
                  onClick={() => void executeCommand(pendingConfirm.command, { dryRunOverride: false, confirmDestructive: true })}
                >
                  {tr("Confirm & Execute")}
                </button>
                <button
                  type="button"
                  class="cli-confirm-cancel"
                  disabled={running}
                  onClick={() => setPendingConfirm(null)}
                >
                  {tr("Cancel")}
                </button>
              </div>
            </div>
          )}

          {running ? (
            <div class="cli-term-running">
              <span class="cli-term-dim" role="status">{tr("Running lapisctl…")}</span>
            </div>
          ) : (
            <form class="cli-inline-prompt" onSubmit={handleSubmit} onFocusOut={event => {
              if (!(event.relatedTarget instanceof Node && event.currentTarget.contains(event.relatedTarget))) {
                setShowSuggestions(false);
              }
            }}>
              <span class="cli-console-prompt">
                <span class="cli-prompt-user">lapis{context ? `/${context}` : ""}</span>
                {banner?.pending_confirm && !dryRun && !daemonOffline ? (
                  <span class="cli-prompt-ctx warn"> [confirm!]</span>
                ) : null}
                {dryRun ? (
                  <span class="cli-prompt-ctx"> (dry-run)</span>
                ) : daemonOffline ? (
                  <span class="cli-prompt-ctx offline"> (offline)</span>
                ) : null}
                <span class="cli-prompt-sigil">&gt;</span>
              </span>
              <input
                ref={inputRef}
                type="text"
                class="cli-prompt-input"
                value={input}
                disabled={running}
                autoComplete="off"
                autoCapitalize="none"
                spellcheck={false}
                aria-label={tr("CLI command input")}
                onInput={e => {
                  setInput(e.currentTarget.value);
                  setCaret(e.currentTarget.selectionStart ?? e.currentTarget.value.length);
                  setHistoryIdx(-1);
                  setCompletionIndex(-1);
                  setShowSuggestions(true);
                }}
                onFocus={() => {
                  if (input.trim()) setShowSuggestions(true);
                }}
                onSelect={e => setCaret(e.currentTarget.selectionStart ?? e.currentTarget.value.length)}
                onKeyUp={e => setCaret(e.currentTarget.selectionStart ?? e.currentTarget.value.length)}
                onClick={e => setCaret(e.currentTarget.selectionStart ?? e.currentTarget.value.length)}
                onKeyDown={handleInputKeyDown}
              />
              {suggestions.length > 0 && (
                <div class="cli-console-autocomplete" role="group" aria-label={tr("CLI command suggestions")}>
                  {suggestions.map((s, index) => (
                    <button
                      key={s.insertText}
                      type="button"
                      aria-current={index === completionIndex ? "true" : undefined}
                      class={index === completionIndex ? "is-active" : undefined}
                      onMouseDown={e => e.preventDefault()}
                      onClick={() => applySuggestion(s)}
                    >
                      <span class="cli-ac-left">
                        <strong class="cli-ac-usage">{s.usage}</strong>
                        <span class="cli-ac-summary">{s.summary}</span>
                      </span>
                      <span class="cli-ac-tags">
                        <span class={`cli-ansi-tag ${s.authTier === "ADMIN" ? "err" : s.authTier === "OPS" ? "warn" : "info"}`}>{s.authTier}</span>
                        <span class="cli-ansi-tag dim">{s.lifecycle}</span>
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </form>
          )}
        </div>
      )}
    </aside>
  );
}
