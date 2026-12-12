import { useEffect, useRef, useState } from "preact/hooks";
import { Check, Copy, Play, Terminal } from "lucide-preact";
import { tr } from "./language";

export const OPEN_WEB_CLI_EVENT = "lapis:open-cli";

export type OpenWebCliDetail = {
  command: string;
  dryRun: boolean;
};

export function openWebCli(command: string, options?: { dryRun?: boolean }) {
  window.dispatchEvent(
    new CustomEvent<OpenWebCliDetail>(OPEN_WEB_CLI_EVENT, {
      detail: { command, dryRun: !!options?.dryRun },
    }),
  );
}

function formatLapisctl(cmd: string): string {
  const trimmed = cmd.trim();
  if (!trimmed) return "";
  return trimmed.startsWith("lapisctl ") || trimmed === "lapisctl"
    ? trimmed
    : `lapisctl ${trimmed}`;
}

function stripLapisctl(cmd: string): string {
  const trimmed = cmd.trim();
  return trimmed.startsWith("lapisctl ") ? trimmed.slice("lapisctl ".length).trim() : trimmed;
}

export function CliEquivalent({
  command,
  label,
  compact = false,
}: {
  command: string | string[];
  label?: string;
  compact?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!expanded) return;
    function onOutside(ev: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(ev.target as Node)) {
        setExpanded(false);
      }
    }
    function onEsc(ev: KeyboardEvent) {
      if (ev.key === "Escape") setExpanded(false);
    }
    document.addEventListener("mousedown", onOutside);
    window.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("mousedown", onOutside);
      window.removeEventListener("keydown", onEsc);
    };
  }, [expanded]);

  const rawList = (Array.isArray(command) ? command : [command])
    .map(c => c.trim())
    .filter(Boolean);

  if (rawList.length === 0) return null;

  const formattedLines = rawList.map(formatLapisctl);
  const fullText = formattedLines.join("\n");
  const primaryRunCmd = stripLapisctl(rawList[0]);

  async function handleCopy() {
    let ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(fullText);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      try {
        const area = document.createElement("textarea");
        area.value = fullText;
        area.className = "sr-only";
        area.setAttribute("readonly", "");
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        document.body.removeChild(area);
        ok = true;
      } catch {
        ok = false;
      }
    }
    if (ok && mountedRef.current) {
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopied(false);
      }, 1500);
    }
  }

  return (
    <div ref={wrapRef} class={`cli-equivalent${compact ? " cli-equivalent-compact" : ""}`}>
      <button
        type="button"
        class="cli-equivalent-trigger"
        aria-expanded={expanded}
        onClick={() => setExpanded(v => !v)}
        title={label ? tr(label) : tr("Show CLI equivalent")}
      >
        <Terminal size={13} aria-hidden="true" />
        <span>{label ? tr(label) : tr("CLI")}</span>
      </button>

      {expanded && (
        <div class="cli-equivalent-popover" role="region" aria-label={tr("CLI equivalent")}>
          <pre class="cli-equivalent-code mono">{fullText}</pre>
          <div class="cli-equivalent-pop-actions">
            <button
              type="button"
              class="button sm"
              onClick={() => void handleCopy()}
              title={tr("Copy CLI command")}
            >
              {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
              <span>{copied ? tr("Copied") : tr("Copy")}</span>
            </button>
            <button
              type="button"
              class="button sm primary"
              onClick={() => { setExpanded(false); openWebCli(primaryRunCmd); }}
              title={tr("Run in Web CLI Console")}
            >
              <Play size={12} aria-hidden="true" />
              <span>{tr("Run in Console")}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
