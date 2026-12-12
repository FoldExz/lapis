import { tr } from "./language";
import { notifyToast } from "./notifications";
import type { ComponentChildren, VNode } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { Settings, X } from "lucide-preact";
import { ApiError } from "./api";

export type Tone = "blue" | "green" | "amber" | "red" | "gray";

export function Badge({ tone = "gray", children, dot = false, className = "" }: {
  tone?: Tone;
  children: ComponentChildren;
  dot?: boolean;
  className?: string;
}) {
  return <span class={`badge${className ? ` ${className}` : ""}`} data-tone={tone}>
    {dot && <i aria-hidden="true" />}
    {children}
  </span>;
}

export function PageHeader({ title, subtitle, badge, actions, className = "" }: {
  title: string;
  subtitle?: string;
  badge?: ComponentChildren;
  actions?: ComponentChildren;
  className?: string;
}) {
  return <header class={`page-header${className ? ` ${className}` : ""}`}>
    <div class="page-header-main">
      <div class="page-header-title-row">
        <h1>{tr(title)}</h1>
        {badge}
      </div>
      {subtitle && <p class="page-header-sub">{tr(subtitle)}</p>}
    </div>
    {actions && <div class="page-header-actions">{actions}</div>}
  </header>;
}

export function Panel({ title, subtitle, icon, dragHandle, action, children, className = "", compact = false }: {
  title: string;
  subtitle?: string;
  icon?: VNode;
  dragHandle?: VNode;
  action?: ComponentChildren;
  children: ComponentChildren;
  className?: string;
  compact?: boolean;
}) {
  const classes = ["panel", compact ? "panel-compact" : "", className].filter(Boolean).join(" ");
  return <section class={classes} aria-label={tr(title)}>
    <header class="panel-heading">
      <div class="panel-heading-title">
        {dragHandle}
        {icon}
        <h2>{tr(title)}</h2>
        {subtitle && <span class="panel-subtitle">{tr(subtitle)}</span>}
      </div>
      {action}
    </header>
    {children}
  </section>;
}

export type SummaryCardItem = {
  label: string;
  value: ComponentChildren;
  mono?: boolean;
};

export function SummaryCard({ title, items, onEdit, editLabel = "Edit", dragHandle, action, className = "" }: {
  title: string;
  items: readonly SummaryCardItem[];
  onEdit?: () => void;
  editLabel?: string;
  dragHandle?: VNode;
  action?: ComponentChildren;
  className?: string;
}) {
  const translatedTitle = tr(title);
  const translatedEdit = tr(editLabel);
  return <section class={`summary-card panel${className ? ` ${className}` : ""}`} aria-label={translatedTitle}>
    <header class="panel-heading">
      <div class="panel-heading-title">{dragHandle}<h2>{translatedTitle}</h2></div>
      {(action || onEdit) && <div class="summary-card-actions">
        {action}
        {onEdit && <button
          type="button"
          class="button summary-edit-btn"
          onClick={onEdit}
          aria-label={`${translatedEdit} ${translatedTitle}`}
        >
          <Settings size={13} aria-hidden="true" />
          <span>{translatedEdit}</span>
        </button>}
      </div>}
    </header>
    <dl class="summary-kv">
      {items.map((item, idx) => <div class="summary-kv-row" key={`${item.label}-${idx}`}>
        <dt>{tr(item.label)}</dt>
        <dd class={item.mono ? "mono" : undefined}>{item.value}</dd>
      </div>)}
    </dl>
  </section>;
}

export type EmptyStateVariant =
  | "armed-clear"
  | "observe-clear"
  | "filtered-empty"
  | "detached"
  | "unavailable"
  | "neutral";

export type EmptyStateAction = {
  label: string;
  onClick?: () => void;
  href?: string;
  variant?: "primary" | "default";
  disabled?: boolean;
  title?: string;
  icon?: VNode;
};

export type EmptyStateFact = {
  label: string;
  value: string;
  tone?: Tone;
};

export type EmptyIllustrationKind =
  | "shield-rules"
  | "tcp-rate"
  | "network-probe"
  | "latency-pulse"
  | "object-graph"
  | "audit-log"
  | "sync-check"
  | "counter-bars";

function EmptyIllustration({ kind, compact }: { kind: EmptyIllustrationKind; compact: boolean }) {
  const w = compact ? 56 : 76;
  const h = compact ? 44 : 60;
  return (
    <svg
      class="security-empty-art"
      width={w}
      height={h}
      viewBox="0 0 76 60"
      fill="none"
      aria-hidden="true"
    >
      {kind === "shield-rules" && (
        <>
          <rect x="6" y="10" width="42" height="10" rx="2.5" class="art-surface" />
          <rect x="11" y="14" width="18" height="2.5" rx="1.2" class="art-muted" />
          <rect x="6" y="25" width="42" height="10" rx="2.5" class="art-surface" />
          <rect x="11" y="29" width="24" height="2.5" rx="1.2" class="art-muted" />
          <rect x="6" y="40" width="32" height="10" rx="2.5" class="art-surface" />
          <path d="M56 14L68 19V30C68 38.5 62.8 45.2 56 48C49.2 45.2 44 38.5 44 30V19L56 14Z" class="art-accent-soft" />
          <path d="M51.5 30.5L54.8 33.8L61 27.2" class="art-accent-stroke" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </>
      )}
      {kind === "tcp-rate" && (
        <>
          <rect x="6" y="12" width="64" height="36" rx="4" class="art-surface" />
          <path d="M14 38C20 38 22 22 28 22C34 22 36 34 42 34C48 34 50 18 56 18C60 18 62 26 64 26" class="art-accent-stroke" strokeWidth="2" strokeLinecap="round" />
          <line x1="14" y1="28" x2="62" y2="28" class="art-dash" strokeWidth="1.2" strokeDasharray="3 3" />
          <circle cx="28" cy="22" r="3" class="art-accent-dot" />
          <circle cx="56" cy="18" r="3" class="art-accent-dot" />
        </>
      )}
      {kind === "network-probe" && (
        <>
          <circle cx="38" cy="30" r="22" class="art-dash" strokeWidth="1.2" strokeDasharray="3 3" />
          <circle cx="38" cy="30" r="13" class="art-surface" />
          <circle cx="38" cy="30" r="4.5" class="art-accent-dot" />
          <circle cx="16" cy="22" r="3.5" class="art-surface" />
          <circle cx="60" cy="20" r="3.5" class="art-surface" />
          <circle cx="57" cy="43" r="3.5" class="art-surface" />
          <line x1="20" y1="23.5" x2="34" y2="28.5" class="art-muted-stroke" strokeWidth="1.3" />
          <line x1="56.5" y1="21.5" x2="42" y2="28.5" class="art-muted-stroke" strokeWidth="1.3" />
          <line x1="54" y1="41" x2="41.5" y2="33" class="art-muted-stroke" strokeWidth="1.3" />
        </>
      )}
      {kind === "latency-pulse" && (
        <>
          <rect x="8" y="10" width="60" height="40" rx="4" class="art-surface" />
          <rect x="14" y="34" width="8" height="10" rx="1.5" class="art-muted" />
          <rect x="25" y="26" width="8" height="18" rx="1.5" class="art-accent-soft" />
          <rect x="36" y="18" width="8" height="26" rx="1.5" class="art-accent-soft" />
          <rect x="47" y="29" width="8" height="15" rx="1.5" class="art-muted" />
          <rect x="58" y="36" width="5" height="8" rx="1.5" class="art-muted" />
          <path d="M14 23H26L30 16L35 28L40 20L44 23H63" class="art-accent-stroke" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        </>
      )}
      {kind === "object-graph" && (
        <>
          <rect x="8" y="10" width="24" height="16" rx="3" class="art-surface" />
          <rect x="44" y="10" width="24" height="16" rx="3" class="art-accent-soft" />
          <rect x="26" y="36" width="24" height="16" rx="3" class="art-surface" />
          <path d="M32 18H44M20 26V32L32 36M56 26V32L44 36" class="art-muted-stroke" strokeWidth="1.5" strokeLinecap="round" />
          <rect x="13" y="16" width="14" height="3" rx="1.5" class="art-muted" />
          <rect x="49" y="16" width="14" height="3" rx="1.5" class="art-accent-dot" />
          <rect x="31" y="42" width="14" height="3" rx="1.5" class="art-muted" />
        </>
      )}
      {kind === "audit-log" && (
        <>
          <rect x="14" y="7" width="48" height="46" rx="4" class="art-surface" />
          <circle cx="23" cy="18" r="2.2" class="art-accent-dot" />
          <rect x="29" y="16.5" width="26" height="3" rx="1.5" class="art-muted" />
          <circle cx="23" cy="29" r="2.2" class="art-muted" />
          <rect x="29" y="27.5" width="22" height="3" rx="1.5" class="art-muted" />
          <circle cx="23" cy="40" r="2.2" class="art-muted" />
          <rect x="29" y="38.5" width="18" height="3" rx="1.5" class="art-muted" />
        </>
      )}
      {kind === "sync-check" && (
        <>
          <rect x="8" y="14" width="26" height="32" rx="3.5" class="art-surface" />
          <rect x="42" y="14" width="26" height="32" rx="3.5" class="art-surface" />
          <rect x="13" y="22" width="16" height="2.5" rx="1.2" class="art-muted" />
          <rect x="13" y="28" width="12" height="2.5" rx="1.2" class="art-muted" />
          <rect x="47" y="22" width="16" height="2.5" rx="1.2" class="art-muted" />
          <rect x="47" y="28" width="12" height="2.5" rx="1.2" class="art-muted" />
          <circle cx="38" cy="30" r="11" class="art-accent-soft" />
          <path d="M33.5 30L36.8 33.2L43 26.8" class="art-accent-stroke" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
        </>
      )}
      {kind === "counter-bars" && (
        <>
          <line x1="10" y1="48" x2="66" y2="48" class="art-muted-stroke" strokeWidth="1.5" strokeLinecap="round" />
          <rect x="14" y="32" width="9" height="16" rx="2" class="art-surface" />
          <rect x="27" y="22" width="9" height="26" rx="2" class="art-accent-soft" />
          <rect x="40" y="14" width="9" height="34" rx="2" class="art-accent-soft" />
          <rect x="53" y="27" width="9" height="21" rx="2" class="art-surface" />
        </>
      )}
    </svg>
  );
}

export function EmptyState({
  variant = "neutral",
  illustration,
  icon,
  title,
  description,
  facts,
  primaryAction,
  secondaryAction,
  compact = false,
  className = "",
}: {
  variant?: EmptyStateVariant;
  illustration?: EmptyIllustrationKind;
  icon?: VNode;
  title: string;
  description?: string;
  facts?: readonly EmptyStateFact[];
  primaryAction?: EmptyStateAction;
  secondaryAction?: EmptyStateAction;
  compact?: boolean;
  className?: string;
}) {
  const renderAction = (act: EmptyStateAction) => {
    const cls = act.variant === "primary" ? "button primary sm" : "button sm";
    if (act.href) {
      return <a class={cls} href={act.href} title={act.title ? tr(act.title) : undefined}>
        {act.icon}
        <span>{tr(act.label)}</span>
      </a>;
    }
    return <button
      type="button"
      class={cls}
      disabled={act.disabled}
      title={act.title ? tr(act.title) : undefined}
      onClick={act.onClick}
    >
      {act.icon}
      <span>{tr(act.label)}</span>
    </button>;
  };

  const statusMeta = variant === "armed-clear"
    ? { metric: "0", tag: "ALL CLEAR", tone: "green" }
    : variant === "observe-clear"
      ? { metric: "0", tag: "OBSERVE", tone: "amber" }
      : variant === "detached"
        ? { metric: "—", tag: "STANDBY", tone: "amber" }
        : variant === "unavailable"
          ? { metric: "!", tag: "UNAVAILABLE", tone: "red" }
          : variant === "filtered-empty"
            ? { metric: "0", tag: "NO MATCH", tone: "gray" }
            : { metric: "0", tag: "EMPTY", tone: "blue" };

  return <div
    class={`security-empty quiet-empty${compact ? " security-empty-compact" : ""}${className ? ` ${className}` : ""}`}
    data-variant={variant}
    data-tone={statusMeta.tone}
    role="status"
  >
    <div class="quiet-empty-copy">
      <span class="quiet-empty-title">{tr(title)}</span>
      {description && <span class="quiet-empty-desc">{tr(description)}</span>}
      {facts && facts.length > 0 && (
        <span class="quiet-empty-facts" aria-label={tr("Current posture")}>
          {facts.map((fact, idx) => (
            <span key={`${fact.label}-${idx}`} class="quiet-empty-fact">
              <span class="quiet-empty-fact-label">{tr(fact.label)}</span>
              <strong class="mono tabular-nums">{fact.value}</strong>
            </span>
          ))}
        </span>
      )}
    </div>
    {(primaryAction || secondaryAction) && (
      <div class="security-empty-actions">
        {primaryAction && renderAction(primaryAction)}
        {secondaryAction && renderAction(secondaryAction)}
      </div>
    )}
  </div>;
}

export function Empty({ children }: { children: ComponentChildren }) {
  return <p class="empty">{children}</p>;
}

export function Tabs<T extends string>({ options, active, onChange, label, variant = "segmented", idPrefix, panelId }: {
  options: readonly T[];
  active: T;
  onChange: (value: T) => void;
  label: string;
  variant?: "segmented" | "underline";
  idPrefix?: string;
  panelId?: string;
}) {
  const isUnderline = variant === "underline";
  const autoId = useId();
  const prefix = idPrefix ?? autoId;
  const btnRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const classes = isUnderline ? "tabs tabs-underline" : "tabs";

  function onTabKeyDown(event: KeyboardEvent, idx: number) {
    if (!isUnderline || options.length === 0) return;
    let nextIdx: number | null = null;
    if (event.key === "ArrowRight") nextIdx = (idx + 1) % options.length;
    else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + options.length) % options.length;
    else if (event.key === "Home") nextIdx = 0;
    else if (event.key === "End") nextIdx = options.length - 1;
    if (nextIdx !== null) {
      event.preventDefault();
      onChange(options[nextIdx]);
      btnRefs.current[nextIdx]?.focus();
    }
  }

  return <div class={classes} role={isUnderline ? "tablist" : "group"} aria-label={label}>
    {options.map((option, idx) => (
      <button
        type="button"
        key={option}
        ref={el => { btnRefs.current[idx] = el; }}
        id={isUnderline ? `${prefix}-tab-${idx}` : undefined}
        role={isUnderline ? "tab" : undefined}
        tabIndex={isUnderline ? (active === option ? 0 : -1) : undefined}
        aria-selected={isUnderline ? active === option : undefined}
        aria-controls={isUnderline ? panelId : undefined}
        aria-pressed={!isUnderline ? active === option : undefined}
        onKeyDown={isUnderline ? event => onTabKeyDown(event, idx) : undefined}
        onClick={() => onChange(option)}
      >
        {tr(option)}
      </button>
    ))}
  </div>;
}

export function Modal({ title, description, onClose, children, drawer = false, footer, wide = false, id }: {
  title: string;
  description?: string;
  onClose: () => void;
  children: ComponentChildren;
  drawer?: boolean;
  footer?: ComponentChildren;
  wide?: boolean;
  id?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const uid = useId();
  const titleId = `${uid}-title`;
  const descId = `${uid}-desc`;

  useEffect(() => {
    const focused = document.activeElement;
    const dialog = ref.current;
    dialog?.showModal();
    return () => {
      dialog?.close();
      if (focused instanceof HTMLElement && focused.isConnected) focused.focus();
    };
  }, []);
  const dialogClass = drawer
    ? `modal slide-over${wide ? " slide-over-wide" : ""}`
    : `modal${wide ? " modal-wide" : ""}`;
  return <dialog
    ref={ref}
    id={id}
    class={dialogClass}
    aria-labelledby={titleId}
    aria-describedby={description ? descId : undefined}
    onCancel={event => { event.preventDefault(); onClose(); }}
    onClick={event => { if (event.target === event.currentTarget) onClose(); }}
  >
    <div class="modal-content">
      <header class="modal-heading">
        <div>
          <h2 id={titleId}>{tr(title)}</h2>
          {description && <p id={descId}>{tr(description)}</p>}
        </div>
        <button type="button" class="icon-button" aria-label={tr("Close dialog")} onClick={onClose}>
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <div class="modal-body">{children}</div>
      {footer && <footer class="modal-footer">{footer}</footer>}
    </div>
  </dialog>;
}

export type Operation = ReturnType<typeof useOperation>;
export function useOperation(onSuccess?: () => void) {
  const locking = useRef(false);
  const mountedRef = useRef(true);
  const onSuccessRef = useRef(onSuccess);
  onSuccessRef.current = onSuccess;

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ text: string; error: boolean; operationId?: string; status?: number; code?: string; retryAfter?: number } | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function run<T>(task: () => Promise<T>, success: string | ((value: T) => string) = ""): Promise<T | undefined> {
    if (locking.current) return undefined;
    locking.current = true;
    if (mountedRef.current) {
      setBusy(true);
      setNotice(null);
    }
    try {
      const result = await task();
      if (mountedRef.current && success) {
        const text = typeof success === "function" ? success(result) : success;
        if (text) {
          const rec = result && typeof result === "object" ? (result as Record<string, unknown>) : null;
          const opObj = rec?.operation && typeof rec.operation === "object" ? (rec.operation as Record<string, unknown>) : null;
          const okOpId = typeof opObj?.id === "string" ? opObj.id : typeof rec?.operation_id === "string" ? rec.operation_id : undefined;
          setNotice({ text, error: false, operationId: okOpId });
          notifyToast({
            severity: "success",
            titleKey: text,
            action: okOpId ? {
              labelKey: "View operation",
              href: `#commit/operations?operation=${encodeURIComponent(okOpId)}`,
            } : undefined,
          });
        }
      }
      onSuccessRef.current?.();
      return result;
    } catch (error) {
      const reconcile = error instanceof ApiError && (error.status === 409 || error.code === "outcome_unknown" ||
        error.message.startsWith("draft "));
      const message = error instanceof ApiError && error.code === "outcome_unknown"
        ? "The operation result is unknown. Refreshing status before a retry."
        : error instanceof Error ? error.message : "Request failed";
      if (mountedRef.current) {
        const errOpId = error instanceof ApiError ? error.operationId : undefined;
        const errText = error instanceof ApiError && error.journalUnavailable
          ? `${tr(message)} ${tr("The WebUI journal is unavailable.")}` : message;
        setNotice({
          text: errText,
          error: true,
          operationId: errOpId,
          status: error instanceof ApiError ? error.status : undefined,
          code: error instanceof ApiError ? error.code : undefined,
          retryAfter: error instanceof ApiError ? error.retryAfter : undefined,
        });
        notifyToast({
          severity: "critical",
          titleKey: errText,
          sticky: true,
          action: errOpId ? {
            labelKey: "View operation",
            href: `#commit/operations?operation=${encodeURIComponent(errOpId)}`,
          } : undefined,
        });
      }
      if (reconcile) onSuccessRef.current?.();
      return undefined;
    } finally {
      locking.current = false;
      if (mountedRef.current) setBusy(false);
    }
  }

  return { busy, notice, run, clear: () => { if (mountedRef.current) setNotice(null); } };
}

export function Notice({ notice, onRetry }: { notice: Operation["notice"]; onRetry?: () => void }) {
  const meta = notice?.error
    ? [
        notice.status ? `HTTP ${notice.status}` : "",
        notice.code ?? "",
        notice.retryAfter ? `${tr("Retry in")} ${notice.retryAfter}s` : "",
      ].filter(Boolean).join(" · ")
    : "";
  return notice && <p class={`notice${notice.error && onRetry ? " notice-with-action" : ""}`} data-tone={notice.error ? "red" : "green"} role={notice.error ? "alert" : "status"}>
    <span>{meta && <strong class="mono">{meta}: </strong>}{tr(notice.text)}{notice.operationId &&
      <> <a class="header-link" href={`#commit/operations?operation=${encodeURIComponent(notice.operationId)}`}>{tr("View operation")}</a></>}</span>
    {notice.error && onRetry && (
      <button type="button" class="button sm notice-retry-btn" onClick={onRetry}>{tr("Retry")}</button>
    )}
  </p>;
}

type ConfirmRequest = { title: string; detail: string; label: string; run: () => void };
export function useConfirm(instance?: string) {
  const [confirmation, set] = useState<(ConfirmRequest & { instance?: string }) | null>(null);
  useEffect(() => { set(previous => previous?.instance === instance ? previous : null); }, [instance]);
  const dialog = confirmation && confirmation.instance === instance && <Modal title={confirmation.title} description={confirmation.detail} onClose={() => set(null)}>
    <div class="modal-actions">
      <button type="button" class="button" autoFocus onClick={() => set(null)}>{tr("Cancel")}</button>
      <button type="button" class="button primary" onClick={() => { set(null); confirmation.run(); }}>{tr(confirmation.label)}</button>
    </div>
  </Modal>;
  return { confirm: (request: ConfirmRequest) => set({ ...request, instance }), dialog };
}

export function formValues(event: SubmitEvent) {
  event.preventDefault();
  return new FormData(event.currentTarget as HTMLFormElement);
}
