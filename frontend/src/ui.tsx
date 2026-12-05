import { tr } from "./language";
import type { ComponentChildren, VNode } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { X } from "lucide-preact";
import { ApiError } from "./api";

export type Tone = "blue" | "green" | "amber" | "red" | "gray";

export function Badge({ tone = "gray", children, dot = false }: { tone?: Tone; children: ComponentChildren; dot?: boolean }) {
  return <span class="badge" data-tone={tone}>{dot && <i aria-hidden="true" />}{children}</span>;
}

export function Panel({ title, icon, action, children, className = "" }: {
  title: string; icon?: VNode; action?: ComponentChildren; children: ComponentChildren; className?: string;
}) {
  return <section class={`panel ${className}`} aria-label={tr(title)}>
    <header class="panel-heading"><div>{icon}<h2>{tr(title)}</h2></div>{action}</header>
    {children}
  </section>;
}

export function Empty({ children }: { children: ComponentChildren }) {
  return <p class="empty">{children}</p>;
}

export function Tabs<T extends string>({ options, active, onChange, label }: {
  options: readonly T[]; active: T; onChange: (value: T) => void; label: string;
}) {
  return <div class="tabs" role="group" aria-label={label}>
    {options.map(option => <button type="button" key={option} aria-pressed={active === option}
      onClick={() => onChange(option)}>{tr(option)}</button>)}
  </div>;
}

export function Modal({ title, description, onClose, children, drawer = false }: {
  title: string; description?: string; onClose: () => void; children: ComponentChildren; drawer?: boolean;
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
  return <dialog ref={ref} class={`modal ${drawer ? "slide-over" : ""}`} aria-label={tr(title)}
    onCancel={event => { event.preventDefault(); onClose(); }}
    onClick={event => { if (event.target === event.currentTarget) onClose(); }}>
    <div class="modal-content">
      <header class="modal-heading">
        <div><h2>{tr(title)}</h2>{description && <p>{tr(description)}</p>}</div>
        <button type="button" class="icon-button" aria-label={tr("Close dialog")} onClick={onClose}><X size={18} /></button>
      </header>
      {children}
    </div>
  </dialog>;
}

export type Operation = ReturnType<typeof useOperation>;
export function useOperation(onSuccess?: () => void) {
  const locking = useRef(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ text: string; error: boolean; operationId?: string } | null>(null);

  async function run<T>(task: () => Promise<T>, success: string | ((value: T) => string) = ""): Promise<T | undefined> {
    if (locking.current) return undefined;
    locking.current = true;
    setBusy(true);
    setNotice(null);
    try {
      const result = await task();
      if (success) {
        setNotice({ text: typeof success === "function" ? success(result) : success, error: false });
        onSuccess?.();
      }
      return result;
    } catch (error) {
      const reconcile = error instanceof ApiError && (error.status === 409 || error.code === "outcome_unknown" ||
        error.message.startsWith("draft "));
      const message = error instanceof ApiError && error.code === "outcome_unknown"
        ? "The operation result is unknown. Refreshing status before a retry."
        : error instanceof Error ? error.message : "Request failed";
      setNotice({ text: error instanceof ApiError && error.journalUnavailable
        ? `${tr(message)} ${tr("The WebUI journal is unavailable.")}` : message, error: true,
        operationId: error instanceof ApiError ? error.operationId : undefined });
      if (success && reconcile) onSuccess?.();
      return undefined;
    } finally {
      locking.current = false;
      setBusy(false);
    }
  }

  return { busy, notice, run, clear: () => setNotice(null) };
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
