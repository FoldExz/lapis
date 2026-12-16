import { createContext } from "preact";
import { useCallback, useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  AlertCircle,
  AlertTriangle,
  Bell,
  Check,
  CheckCircle2,
  Info,
  X,
} from "lucide-preact";
import { tr } from "./language";

export type NotificationSeverity = "critical" | "warning" | "info" | "success";
export type NotificationCategory = "system" | "event";

export interface NotificationAction {
  labelKey: string;
  href?: string;
  onClick?: () => void;
}

export interface NotificationInput {
  fingerprint: string;
  category: NotificationCategory;
  severity: NotificationSeverity;
  titleKey: string;
  detailKey?: string;
  detailText?: string;
  action?: NotificationAction;
  inhibitedBy?: string;
  coalesceWindowMs?: number;
}

export interface NotificationItem extends NotificationInput {
  id: string;
  firstSeenAt: number;
  lastSeenAt: number;
  occurrences: number;
  status: "active" | "resolved";
  read: boolean;
}

export interface ToastInput {
  severity: NotificationSeverity;
  titleKey: string;
  detailKey?: string;
  detailText?: string;
  action?: NotificationAction;
  sticky?: boolean;
}

export interface ToastItem extends ToastInput {
  id: string;
  createdAt: number;
  sticky: boolean;
}

const MAX_ITEMS = 50;
const MAX_TOASTS = 3;
const MAX_READ_FINGERPRINTS = 100;
const DEFAULT_TOAST_MS = 4500;
const STORAGE_PREFIX = "lapis.notifications.read.v1";

type ToastListener = (toast: ToastInput) => void;
const toastListeners = new Set<ToastListener>();

/** Imperative bridge so hooks like useAction() can push toasts without prop drilling. */
export function notifyToast(input: ToastInput): void {
  for (const listener of toastListeners) {
    listener(input);
  }
}

function storageKey(scope: string): string {
  return `${STORAGE_PREFIX}:${scope || "default"}`;
}

function loadReadSet(scope: string): Set<string> {
  try {
    const raw = sessionStorage.getItem(storageKey(scope));
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return new Set();
    return new Set(parsed.filter((x): x is string => typeof x === "string").slice(-MAX_READ_FINGERPRINTS));
  } catch {
    return new Set();
  }
}

function saveReadSet(scope: string, set: Set<string>): void {
  try {
    const arr = Array.from(set).slice(-MAX_READ_FINGERPRINTS);
    sessionStorage.setItem(storageKey(scope), JSON.stringify(arr));
  } catch {
    // Ignore storage quota or private-mode errors
  }
}

/** Call inside logout handler before redirecting so shared workstations never leak read state. */
export function clearNotificationStorage(): void {
  try {
    const toRemove: string[] = [];
    for (let i = 0; i < sessionStorage.length; i += 1) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith(STORAGE_PREFIX)) toRemove.push(k);
    }
    for (const k of toRemove) sessionStorage.removeItem(k);
  } catch {
    // Ignore storage errors
  }
}

interface NotificationContextValue {
  items: NotificationItem[];
  visibleItems: NotificationItem[];
  toasts: ToastItem[];
  unreadCount: number;
  hasCriticalUnread: boolean;
  popoverOpen: boolean;
  setPopoverOpen: (open: boolean | ((prev: boolean) => boolean)) => void;
  pushEvent: (input: NotificationInput) => void;
  pushToast: (input: ToastInput) => void;
  syncSystemAlerts: (activeAlerts: NotificationInput[]) => void;
  dismissToast: (id: string) => void;
  markRead: (id: string) => void;
  markAllRead: () => void;
  clearResolved: () => void;
}

const NotificationContext = createContext<NotificationContextValue | null>(null);

function severityRank(s: NotificationSeverity): number {
  if (s === "critical") return 0;
  if (s === "warning") return 1;
  if (s === "info") return 2;
  return 3;
}

function trimItems(list: NotificationItem[]): NotificationItem[] {
  if (list.length <= MAX_ITEMS) return list;
  const activeCritical = list.filter(i => i.status === "active" && i.severity === "critical").slice(0, MAX_ITEMS);
  const rest = list
    .filter(i => !(i.status === "active" && i.severity === "critical"))
    .sort((a, b) => {
      if (a.status !== b.status) return a.status === "active" ? -1 : 1;
      return b.lastSeenAt - a.lastSeenAt;
    });
  return [...activeCritical, ...rest.slice(0, Math.max(0, MAX_ITEMS - activeCritical.length))];
}

function formatRelativeAge(ts: number, now: number): string {
  const sec = Math.max(0, Math.floor((now - ts) / 1000));
  if (sec < 10) return tr("just now");
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h`;
  return `${Math.floor(hr / 24)}d`;
}

function SeverityIcon({ severity, size = 14 }: { severity: NotificationSeverity; size?: number }) {
  if (severity === "critical") return <AlertCircle size={size} class="notif-sev-icon" data-sev="critical" aria-hidden="true" />;
  if (severity === "warning") return <AlertTriangle size={size} class="notif-sev-icon" data-sev="warning" aria-hidden="true" />;
  if (severity === "success") return <CheckCircle2 size={size} class="notif-sev-icon" data-sev="success" aria-hidden="true" />;
  return <Info size={size} class="notif-sev-icon" data-sev="info" aria-hidden="true" />;
}

export function NotificationProvider({
  roleScope = "default",
  children,
}: {
  roleScope?: string;
  children: preact.ComponentChildren;
}) {
  const [items, setItems] = useState<NotificationItem[]>([]);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [popoverOpen, setPopoverOpen] = useState(false);
  const readSetRef = useRef<Set<string>>(loadReadSet(roleScope));
  const fingerprintsRef = useRef(new Set<string>());
  const timersRef = useRef<Map<string, number>>(new Map());
  const seqRef = useRef(0);

  useEffect(() => {
    readSetRef.current = loadReadSet(roleScope);
    fingerprintsRef.current = new Set();
  }, [roleScope]);

  useEffect(() => () => {
    for (const timer of timersRef.current.values()) {
      window.clearTimeout(timer);
    }
    timersRef.current.clear();
  }, []);

  const dismissToast = useCallback((id: string) => {
    const t = timersRef.current.get(id);
    if (t !== undefined) {
      window.clearTimeout(t);
      timersRef.current.delete(id);
    }
    setToasts(prev => prev.filter(item => item.id !== id));
  }, []);

  const pushEvent = useCallback((input: NotificationInput) => {
    const now = Date.now();
    const windowMs = input.coalesceWindowMs ?? 10000;
    setItems(prev => {
      const idx = prev.findIndex(
        item => item.fingerprint === input.fingerprint && item.status === "active" && (now - item.lastSeenAt) <= windowMs,
      );
      if (idx >= 0) {
        const next = prev.slice();
        const existing = next[idx];
        next[idx] = {
          ...existing,
          ...input,
          lastSeenAt: now,
          occurrences: existing.occurrences + 1,
          read: false,
        };
        return next;
      }
      seqRef.current += 1;
      const created: NotificationItem = {
        ...input,
        id: `notif-${now}-${seqRef.current}`,
        firstSeenAt: now,
        lastSeenAt: now,
        occurrences: 1,
        status: "active",
        read: false,
      };
      return trimItems([created, ...prev]);
    });
  }, []);

  const pushToast = useCallback((input: ToastInput) => {
    const now = Date.now();
    seqRef.current += 1;
    const id = `toast-${now}-${seqRef.current}`;
    const sticky = Boolean(input.sticky || input.severity === "critical" || input.action);
    const toast: ToastItem = {
      ...input,
      id,
      createdAt: now,
      sticky,
    };

    setToasts(prev => {
      let next = [toast, ...prev];
      if (next.length > MAX_TOASTS) {
        // Evict oldest non-critical toast first so critical errors are never pushed out by info/success
        let evictIdx = -1;
        for (let i = next.length - 1; i >= 0; i -= 1) {
          if (next[i].severity !== "critical") {
            evictIdx = i;
            break;
          }
        }
        if (evictIdx < 0) evictIdx = next.length - 1;
        const removed = next[evictIdx];
        const t = timersRef.current.get(removed.id);
        if (t !== undefined) {
          window.clearTimeout(t);
          timersRef.current.delete(removed.id);
        }
        next = next.filter((_, i) => i !== evictIdx);
      }
      return next;
    });

    if (!sticky) {
      const handle = window.setTimeout(() => {
        timersRef.current.delete(id);
        setToasts(prev => prev.filter(item => item.id !== id));
      }, DEFAULT_TOAST_MS);
      timersRef.current.set(id, handle);
    }

    // Record in Events history so auto-dismissed toasts remain inspectable (Carbon/PatternFly rule)
    pushEvent({
      fingerprint: `action:${input.severity}:${input.titleKey}:${input.detailText || input.detailKey || ""}`,
      category: "event",
      severity: input.severity,
      titleKey: input.titleKey,
      detailKey: input.detailKey,
      detailText: input.detailText,
      action: input.action,
      coalesceWindowMs: 4000,
    });
  }, [pushEvent]);

  useEffect(() => {
    toastListeners.add(pushToast);
    return () => {
      toastListeners.delete(pushToast);
    };
  }, [pushToast]);

  const syncSystemAlerts = useCallback((activeAlerts: NotificationInput[]) => {
    const now = Date.now();
    const activeMap = new Map(activeAlerts.map(a => [a.fingerprint, a]));
    setItems(prev => {
      let changed = false;
      const seen = new Set<string>();
      const next: NotificationItem[] = prev.map(item => {
        if (item.category !== "system") return item;
        const incoming = activeMap.get(item.fingerprint);
        if (incoming) {
          seen.add(item.fingerprint);
          const sameContent = item.status === "active"
            && item.severity === incoming.severity
            && item.titleKey === incoming.titleKey
            && item.detailKey === incoming.detailKey
            && item.detailText === incoming.detailText
            && item.inhibitedBy === incoming.inhibitedBy
            && item.action?.href === incoming.action?.href
            && item.action?.labelKey === incoming.action?.labelKey;
          if (sameContent) return item;
          changed = true;
          return {
            ...item,
            ...incoming,
            status: "active",
            lastSeenAt: now,
            read: item.status === "resolved" ? false : item.read,
          };
        }
        if (item.status === "active") {
          changed = true;
          return { ...item, status: "resolved", lastSeenAt: now };
        }
        return item;
      });

      for (const incoming of activeAlerts) {
        if (seen.has(incoming.fingerprint)) continue;
        changed = true;
        seqRef.current += 1;
        next.unshift({
          ...incoming,
          id: `sys-${now}-${seqRef.current}`,
          firstSeenAt: now,
          lastSeenAt: now,
          occurrences: 1,
          status: "active",
          read: readSetRef.current.has(incoming.fingerprint),
        });
      }

      return changed ? trimItems(next) : prev;
    });
  }, []);

  const markRead = useCallback((id: string) => {
    setItems(prev => {
      let updated = false;
      const next = prev.map(item => {
        if (item.id !== id || item.read) return item;
        updated = true;
        readSetRef.current.add(item.fingerprint);
        return { ...item, read: true };
      });
      if (updated) saveReadSet(roleScope, readSetRef.current);
      return updated ? next : prev;
    });
  }, [roleScope]);

  const markAllRead = useCallback(() => {
    setItems(prev => {
      let updated = false;
      const next = prev.map(item => {
        if (item.read) return item;
        updated = true;
        readSetRef.current.add(item.fingerprint);
        return { ...item, read: true };
      });
      if (updated) saveReadSet(roleScope, readSetRef.current);
      return updated ? next : prev;
    });
  }, [roleScope]);

  useEffect(() => {
    const live = new Set(items.map(item => item.fingerprint));
    let updated = false;
    for (const fingerprint of fingerprintsRef.current) {
      if (!live.has(fingerprint)) updated = readSetRef.current.delete(fingerprint) || updated;
    }
    fingerprintsRef.current = live;
    if (updated) saveReadSet(roleScope, readSetRef.current);
  }, [items, roleScope]);

  const clearResolved = useCallback(() => {
    setItems(prev => prev.filter(item => item.category === "system" && item.status === "active"));
  }, []);

  // Inhibition: suppress child alerts whose parent fingerprint is currently active
  const visibleItems = useMemo(() => {
    const activeFingerprints = new Set(
      items.filter(i => i.status === "active").map(i => i.fingerprint),
    );
    return items
      .filter(i => !(i.inhibitedBy && activeFingerprints.has(i.inhibitedBy)))
      .sort((a, b) => {
        if (a.status !== b.status) return a.status === "active" ? -1 : 1;
        const r = severityRank(a.severity) - severityRank(b.severity);
        if (r !== 0) return r;
        return b.lastSeenAt - a.lastSeenAt;
      });
  }, [items]);

  const unreadCount = useMemo(
    () => visibleItems.filter(i => !i.read && (i.status === "active" || i.category === "event")).length,
    [visibleItems],
  );
  const hasCriticalUnread = useMemo(
    () => visibleItems.some(i => !i.read && i.status === "active" && i.severity === "critical"),
    [visibleItems],
  );

  const value = useMemo<NotificationContextValue>(() => ({
    items,
    visibleItems,
    toasts,
    unreadCount,
    hasCriticalUnread,
    popoverOpen,
    setPopoverOpen,
    pushEvent,
    pushToast,
    syncSystemAlerts,
    dismissToast,
    markRead,
    markAllRead,
    clearResolved,
  }), [
    items, visibleItems, toasts, unreadCount, hasCriticalUnread, popoverOpen,
    pushEvent, pushToast, syncSystemAlerts, dismissToast, markRead, markAllRead, clearResolved,
  ]);

  return <NotificationContext.Provider value={value}>{children}</NotificationContext.Provider>;
}

export function useNotifications(): NotificationContextValue {
  const ctx = useContext(NotificationContext);
  if (!ctx) {
    throw new Error("useNotifications must be used inside NotificationProvider");
  }
  return ctx;
}

export function NotificationsButton() {
  const {
    visibleItems,
    unreadCount,
    hasCriticalUnread,
    markRead,
    markAllRead,
    clearResolved,
    popoverOpen: open,
    setPopoverOpen: setOpen,
  } = useNotifications();
  const [tab, setTab] = useState<NotificationCategory>("system");
  const [now, setNow] = useState(() => Date.now());
  const wrapRef = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    setNow(Date.now());
    const tick = window.setInterval(() => setNow(Date.now()), 15000);
    function handleOutside(event: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    // Capture-phase Escape so it closes Notifications without cascading to CLI/modals underneath
    function handleEsc(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.stopPropagation();
        event.preventDefault();
        setOpen(false);
        btnRef.current?.focus();
      }
    }
    document.addEventListener("mousedown", handleOutside);
    window.addEventListener("keydown", handleEsc, { capture: true });
    return () => {
      window.clearInterval(tick);
      document.removeEventListener("mousedown", handleOutside);
      window.removeEventListener("keydown", handleEsc, { capture: true });
    };
  }, [open]);

  const systemItems = useMemo(() => visibleItems.filter(i => i.category === "system"), [visibleItems]);
  const eventItems = useMemo(() => visibleItems.filter(i => i.category === "event"), [visibleItems]);
  const shown = tab === "system" ? systemItems : eventItems;
  const hasClearable = visibleItems.some(i => i.category === "event" || i.status === "resolved");

  const ariaLabel = unreadCount > 0
    ? `${tr("Notifications")} (${unreadCount})`
    : tr("Notifications");

  return (
    <div class="notif-wrap" ref={wrapRef}>
      <button
        ref={btnRef}
        type="button"
        class={`icon-button notif-trigger${open ? " active" : ""}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={ariaLabel}
        title={ariaLabel}
        onClick={() => setOpen(v => !v)}
      >
        <Bell size={15} aria-hidden="true" />
        {unreadCount > 0 && (
          <span
            class="notif-badge tabular-nums"
            data-critical={hasCriticalUnread ? "true" : undefined}
            aria-hidden="true"
          >
            {unreadCount > 9 ? "9+" : unreadCount}
          </span>
        )}
      </button>

      {open && (
        <div class="notif-popover" role="dialog" aria-label={tr("Notifications")}>
          <div class="notif-popover-head">
            <div class="notif-popover-title">
              <strong>{tr("Notifications")}</strong>
              {unreadCount > 0 && <span class="notif-head-count tabular-nums">{unreadCount}</span>}
            </div>
            <div class="notif-popover-actions">
              {unreadCount > 0 && (
                <button type="button" class="notif-head-btn" onClick={markAllRead}>
                  <Check size={12} aria-hidden="true" />
                  <span>{tr("Mark all read")}</span>
                </button>
              )}
              {hasClearable && (
                <button type="button" class="notif-head-btn" onClick={clearResolved}>
                  {tr("Clear")}
                </button>
              )}
            </div>
          </div>

          <div class="notif-tabs" role="tablist" aria-label={tr("Notification categories")}>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "system"}
              class="notif-tab"
              onClick={() => setTab("system")}
            >
              <span>{tr("System")}</span>
              {systemItems.filter(i => i.status === "active").length > 0 && (
                <span class="notif-tab-count tabular-nums">
                  {systemItems.filter(i => i.status === "active").length}
                </span>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "event"}
              class="notif-tab"
              onClick={() => setTab("event")}
            >
              <span>{tr("Events")}</span>
              {eventItems.length > 0 && (
                <span class="notif-tab-count tabular-nums">{eventItems.length}</span>
              )}
            </button>
          </div>

          <div class="notif-list" role="tabpanel">
            {shown.length === 0 ? (
              <p class="notif-empty">{tr("All clear — no active notifications.")}</p>
            ) : (
              shown.map(item => {
                const detail = item.detailKey ? tr(item.detailKey) : item.detailText;
                return (
                  <div
                    key={item.id}
                    class={`notif-item${item.read ? " is-read" : ""}${item.status === "resolved" ? " is-resolved" : ""}`}
                    data-sev={item.severity}
                    onClick={() => markRead(item.id)}
                  >
                    <div class="notif-item-row">
                      <SeverityIcon severity={item.status === "resolved" ? "success" : item.severity} size={13} />
                      <span class="notif-item-title">{tr(item.titleKey)}</span>
                      {item.occurrences > 1 && (
                        <span class="notif-item-mult tabular-nums">×{item.occurrences}</span>
                      )}
                      <span class="notif-item-time mono tabular-nums">{formatRelativeAge(item.lastSeenAt, now)}</span>
                    </div>
                    {detail && <p class="notif-item-detail">{detail}</p>}
                    {item.action && (
                      <div class="notif-item-foot">
                        {item.action.href ? (
                          <a
                            class="notif-item-link"
                            href={item.action.href}
                            onClick={() => {
                              markRead(item.id);
                              setOpen(false);
                            }}
                          >
                            {tr(item.action.labelKey)} →
                          </a>
                        ) : (
                          <button
                            type="button"
                            class="notif-item-link"
                            onClick={() => {
                              markRead(item.id);
                              item.action?.onClick?.();
                              setOpen(false);
                            }}
                          >
                            {tr(item.action.labelKey)} →
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function ToastStack({ cliRightOpen = false }: { cliRightOpen?: boolean }) {
  const { toasts, dismissToast, popoverOpen } = useNotifications();
  if (popoverOpen || toasts.length === 0) return null;
  return (
    <div
      class={`toast-stack${cliRightOpen ? " cli-right-shifted" : ""}`}
      aria-label={tr("Notifications")}
    >
      {toasts.map(toast => {
        const detail = toast.detailKey ? tr(toast.detailKey) : toast.detailText;
        const assertive = toast.severity === "critical" || toast.severity === "warning";
        return (
          <div
            key={toast.id}
            class="toast-card"
            data-sev={toast.severity}
            role={assertive ? "alert" : "status"}
            aria-live={assertive ? "assertive" : "polite"}
          >
            <SeverityIcon severity={toast.severity} size={14} />
            <div class="toast-body">
              <div class="toast-title">{tr(toast.titleKey)}</div>
              {detail && <div class="toast-detail">{detail}</div>}
              {toast.action && (
                toast.action.href ? (
                  <a
                    class="toast-action"
                    href={toast.action.href}
                    onClick={() => dismissToast(toast.id)}
                  >
                    {tr(toast.action.labelKey)} →
                  </a>
                ) : (
                  <button
                    type="button"
                    class="toast-action"
                    onClick={() => {
                      toast.action?.onClick?.();
                      dismissToast(toast.id);
                    }}
                  >
                    {tr(toast.action.labelKey)} →
                  </button>
                )
              )}
            </div>
            <button
              type="button"
              class="toast-close"
              aria-label={tr("Dismiss notification")}
              onClick={() => dismissToast(toast.id)}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
