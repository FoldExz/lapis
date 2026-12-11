import { tr } from "./language";
import type { ComponentChildren, VNode } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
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

export function Panel({ title, subtitle, icon, action, children, className = "", compact = false }: {
  title: string;
  subtitle?: string;
  icon?: VNode;
  action?: ComponentChildren;
  children: ComponentChildren;
  className?: string;
  compact?: boolean;
}) {
  const classes = ["panel", compact ? "panel-compact" : "", className].filter(Boolean).join(" ");
  return <section class={classes} aria-label={tr(title)}>
    <header class="panel-heading">
      <div class="panel-heading-title">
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

export function SummaryCard({ title, items, onEdit, editLabel = "Edit", action, className = "" }: {
  title: string;
  items: readonly SummaryCardItem[];
  onEdit?: () => void;
  editLabel?: string;
  action?: ComponentChildren;
  className?: string;
}) {
  return <section class={`summary-card panel${className ? ` ${className}` : ""}`} aria-label={tr(title)}>
    <header class="panel-heading">
      <div class="panel-heading-title"><h2>{tr(title)}</h2></div>
      {(action || onEdit) && <div class="summary-card-actions">
        {action}
        {onEdit && <button type="button" class="button summary-edit-btn" onClick={onEdit} aria-label={tr(editLabel)}>
          <Settings size={13} aria-hidden="true" />
          <span>{tr(editLabel)}</span>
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

export function Empty({ children }: { children: ComponentChildren }) {
  return <p class="empty">{children}</p>;
}

export function Tabs<T extends string>({ options, active, onChange, label, variant = "segmented" }: {
  options: readonly T[];
  active: T;
  onChange: (value: T) => void;
  label: string;
  variant?: "segmented" | "underline";
}) {
  const classes = variant === "underline" ? "tabs tabs-underline" : "tabs";
  return <div class={classes} role="group" aria-label={label}>
    {options.map(option => <button type="button" key={option} aria-pressed={active === option}
      onClick={() => onChange(option)}>{tr(option)}</button>)}
  </div>;
}

export function Modal({ title, description, onClose, children, drawer = false, footer, wide = false }: {
  title: string;
  description?: string;
  onClose: () => void;
  children: ComponentChildren;
  drawer?: boolean;
  footer?: ComponentChildren;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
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
  return <dialog ref={ref} class={dialogClass} aria-label={tr(title)}
    onCancel={event => { event.preventDefault(); onClose(); }}
    onClick={event => { if (event.target === event.currentTarget) onClose(); }}>
    <div class="modal-content">
      <header class="modal-heading">
        <div><h2>{tr(title)}</h2>{description && <p>{tr(description)}</p>}</div>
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
  const [notice, setNotice] = useState<{ text: string; error: boolean; operationId?: string } | null>(null);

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
        if (text) setNotice({ text, error: false });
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
        setNotice({
          text: error instanceof ApiError && error.journalUnavailable
            ? `${tr(message)} ${tr("The WebUI journal is unavailable.")}` : message,
          error: true,
          operationId: error instanceof ApiError ? error.operationId : undefined,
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

export function Notice({ notice }: { notice: Operation["notice"] }) {
  return notice && <p class="notice" data-tone={notice.error ? "red" : "green"} role={notice.error ? "alert" : "status"}>{tr(notice.text)}{notice.operationId &&
    <> <a class="header-link" href={`#commit/operations?operation=${notice.operationId}`}>{tr("View operation")}</a></>}</p>;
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
