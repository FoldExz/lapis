import { useEffect, useRef, useState } from "preact/hooks";
import { ExternalLink, Maximize2, Minimize2, Minus, PanelBottom, PanelRight, Terminal, X } from "lucide-preact";
import { tr } from "./language";

type SshTerminalPaneProps = {
  open: boolean;
  url: string;
  network: "public" | "local" | "loopback";
  dock: "bottom" | "right";
  onToggleDock?: () => void;
  onResize: (size: number) => void;
  fullscreen: boolean;
  onToggleFullscreen: () => void;
  onMinimize: () => void;
  onClose: () => void;
};

export function SshTerminalPane({
  open, url, network, dock, onToggleDock, onResize, fullscreen, onToggleFullscreen, onMinimize, onClose,
}: SshTerminalPaneProps) {
  const frame = useRef<HTMLIFrameElement>(null);
  const pane = useRef<HTMLElement>(null);
  const drag = useRef<{ pointer: number; position: number; size: number } | null>(null);
  const [resizing, setResizing] = useState(false);
  useEffect(() => {
    if (open) frame.current?.focus();
  }, [open]);

  const right = dock === "right";
  const DockIcon = right ? PanelBottom : PanelRight;
  const dockLabel = tr(right ? "Dock SSH terminal to bottom" : "Dock SSH terminal to right");
  const screenLabel = fullscreen ? "Restore terminal size" : "Maximize terminal";
  const ScreenIcon = fullscreen ? Minimize2 : Maximize2;
  const position = (event: PointerEvent) => right ? event.clientX : event.clientY;
  const size = () => {
    const bounds = pane.current!.getBoundingClientRect();
    return right ? bounds.width : bounds.height;
  };
  const resize = (next: number) => {
    const min = right ? 360 : 180;
    const max = right ? Math.min(960, window.innerWidth * 0.62) : window.innerHeight - 32;
    onResize(Math.round(Math.min(Math.max(min, max), Math.max(min, next))));
  };
  const stopResize = (event: PointerEvent) => {
    if (drag.current?.pointer !== event.pointerId) return;
    drag.current = null;
    setResizing(false);
  };
  const permissions = ["clipboard-read", "clipboard-write"];
  if (network !== "public") {
    permissions.push(network === "loopback" ? "loopback-network" : "local-network", "local-network-access");
  }
  return (
    <aside ref={pane} class={`cli-console-drawer cli-dock-${dock} ssh-terminal-pane${fullscreen && open ? " cli-fullscreen" : ""}`}
      hidden={!open} data-resizing={resizing || undefined} aria-label={tr("Linux terminal (SSH)")}>
      {open && !fullscreen && (
        <div
          class={`cli-console-resize cli-resize-${dock}`}
          role="separator" tabIndex={0}
          aria-label={tr("Resize SSH terminal")}
          aria-orientation={right ? "vertical" : "horizontal"}
          onPointerDown={event => {
            if (event.button !== 0 || !event.isPrimary) return;
            event.preventDefault();
            event.currentTarget.setPointerCapture(event.pointerId);
            drag.current = { pointer: event.pointerId, position: position(event), size: size() };
            setResizing(true);
          }}
          onPointerMove={event => {
            const start = drag.current;
            if (start?.pointer !== event.pointerId) return;
            const edge = position(event);
            if (edge <= 24 && edge < start.position) {
              stopResize(event);
              onToggleFullscreen();
              return;
            }
            resize(start.size + start.position - edge);
          }}
          onPointerUp={event => {
            const start = drag.current;
            if (start?.pointer !== event.pointerId) return;
            if (start.position !== position(event)) resize(start.size + start.position - position(event));
            stopResize(event);
          }}
          onPointerCancel={stopResize}
          onLostPointerCapture={stopResize}
          onKeyDown={event => {
            const grow = right ? "ArrowLeft" : "ArrowUp";
            const shrink = right ? "ArrowRight" : "ArrowDown";
            if (event.key !== grow && event.key !== shrink) return;
            event.preventDefault();
            resize(size() + (event.key === grow ? 24 : -24));
          }}
        />
      )}
      <header class="ssh-pane-header">
        <div class="ssh-pane-title">
          <Terminal size={15} aria-hidden="true" />
          <strong>{tr("Linux terminal (SSH)")}</strong>
        </div>
        <div class="cli-term-controls">
          <a class="cli-term-icon" href="/terminal/ssh" target="_blank" rel="noopener noreferrer"
            title={tr("Open terminal separately")} aria-label={tr("Open terminal separately")}>
            <ExternalLink size={14} aria-hidden="true" />
          </a>
          {onToggleDock && (
            <button type="button" class="cli-term-icon" title={dockLabel} aria-label={dockLabel} onClick={onToggleDock}>
              <DockIcon size={14} aria-hidden="true" />
            </button>
          )}
          <button type="button" class="cli-term-icon" title={tr(screenLabel)} aria-label={tr(screenLabel)}
            aria-pressed={fullscreen} onClick={onToggleFullscreen}>
            <ScreenIcon size={14} aria-hidden="true" />
          </button>
          <button type="button" class="cli-term-icon" title={tr("Minimize terminal")} aria-label={tr("Minimize terminal")}
            onClick={onMinimize}><Minus size={14} aria-hidden="true" /></button>
          <button type="button" class="cli-term-icon" title={tr("Close SSH session")} aria-label={tr("Close SSH session")}
            onClick={onClose}><X size={14} aria-hidden="true" /></button>
        </div>
      </header>
      <iframe ref={frame} class="ssh-terminal-frame" src={url} title={tr("Linux terminal (SSH)")}
        allow={permissions.join("; ")} referrerPolicy="no-referrer"
        sandbox="allow-scripts allow-same-origin" />
    </aside>
  );
}
