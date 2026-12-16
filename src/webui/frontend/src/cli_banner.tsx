import type { ComponentChildren } from "preact";

export type CliBannerState = {
  ok: boolean;
  version: string;
  sock_path: string;
  connected: boolean;
  role: string;
  topology: string;
  out_if: string;
  in_if: string;
  attached: boolean;
  xdp_mode: string;
  engine_mode: string;
  running_revision: string;
  candidate_state: string;
  pending_confirm: boolean;
};

type LogoPixel = {
  x: number;
  y: number;
  fill: string;
};

// Exact 13x11 pixel grid from src/cli/lapisctl.c:print_repl_banner()
const LOGO_GRID: readonly string[] = [
  "......W......",
  "....WWWWW....",
  "..WWWWWWWWW..",
  ".WWWWWWWWWWW.",
  "...WWWWWWW...",
  ".CC..WWW..CC.",
  "..CCCCCCCCC..",
  ".BB..CCC..BB.",
  "..BBBBBBBBB..",
  "....BBBBB....",
  "......B......",
];

function clampByte(value: number): number {
  if (value < 0) return 0;
  if (value > 255) return 255;
  return value;
}

function toHexByte(value: number): string {
  return clampByte(value).toString(16).padStart(2, "0");
}

// Exact RGB computation from src/cli/lapisctl.c:logo_pixel_rgb(ch, y)
function logoPixelHex(ch: string, y: number): string {
  const t = y / 10.0;
  let r: number;
  let g: number;
  let b: number;

  if (ch === "W") {
    r = 248;
    g = 250;
    b = 252;
  } else if (ch === "C") {
    // Burnt Copper middle layer (#F97316 -> #EA580C)
    r = 249 - Math.floor(t * 15.0 + 0.5);
    g = 132 - Math.floor(t * 34.0 + 0.5);
    b = 36 - Math.floor(t * 18.0 + 0.5);
  } else {
    // Deep Terracotta bottom layer (#9A3412 -> #7C2D12)
    r = 166 - Math.floor(t * 36.0 + 0.5);
    g = 62 - Math.floor(t * 22.0 + 0.5);
    b = 22 - Math.floor(t * 8.0 + 0.5);
  }

  return `#${toHexByte(r)}${toHexByte(g)}${toHexByte(b)}`;
}

const LOGO_PIXELS: readonly LogoPixel[] = (() => {
  const pixels: LogoPixel[] = [];
  for (let y = 0; y < LOGO_GRID.length; y++) {
    const row = LOGO_GRID[y];
    for (let x = 0; x < row.length; x++) {
      const ch = row[x];
      if (ch !== ".") {
        pixels.push({ x, y, fill: logoPixelHex(ch, y) });
      }
    }
  }
  return pixels;
})();

function formatTopologyInterface(banner: CliBannerState): string {
  const topology = banner.topology || "inline";
  const outIf = banner.out_if || "";
  const inIf = banner.in_if || "";

  if (banner.attached && outIf && outIf !== "none") {
    if (topology !== "host" && inIf && inIf !== "none") {
      return `${topology} (${outIf}/${inIf})`;
    }
    return `${topology} (${outIf})`;
  }
  return `${topology} (detached)`;
}

export function CliStartupBanner({
  banner,
  role,
  daemonOffline,
  dryRun,
}: {
  banner: CliBannerState | null;
  role: string;
  daemonOffline: boolean;
  dryRun: boolean;
}) {
  const rawSock = banner?.sock_path || "/run/lapis/lapisd.sock";
  const sockPath = rawSock === "/run/lapis/lapisd.sock" ? rawSock : "lapisd IPC";
  const connected = Boolean(banner && banner.connected && !daemonOffline);
  const displayRole = (banner?.role || role || "observer").toUpperCase();
  const pendingConfirm = Boolean(!dryRun && connected && banner?.pending_confirm);

  const line0 = "LAPIS Control Plane";

  let line1: string;
  let line1Class = "cli-banner-line cli-banner-sock";
  if (dryRun) {
    line1 = `${sockPath} (dry-run)`;
    line1Class += " offline";
  } else if (connected) {
    line1 = `${sockPath} (connected · ${displayRole})`;
    line1Class += " online";
  } else {
    line1 = `${sockPath} (offline)`;
    line1Class += " offline";
  }

  let line2: string;
  if (dryRun) {
    line2 = "Dataplane: dry-run (socket probe skipped)";
  } else if (connected && banner) {
    const topoIf = formatTopologyInterface(banner);
    const xdpMode = banner.xdp_mode || "n/a";
    const engineMode = banner.engine_mode || "n/a";
    line2 = `Dataplane: ${topoIf} · XDP ${xdpMode} · ${engineMode}`;
  } else {
    line2 = "Dataplane: offline";
  }

  const line3 =
    !dryRun && connected && banner
      ? `Revision: ${banner.running_revision || "n/a"} · Candidate: ${banner.candidate_state || "n/a"}`
      : "Revision: n/a · Candidate: n/a";

  const line4 = "'?' help · Tab complete · Ctrl+L clear · Ctrl+Shift+F fullscreen";

  return (
    <div class="cli-banner" role="region" aria-label="LAPIS Control Plane status banner">
      <div class="cli-banner-row">
        <div class="cli-banner-logo">
          <svg
            viewBox="0 0 13 11"
            class="cli-banner-logo-svg"
            shape-rendering="crispEdges"
            aria-hidden="true"
          >
            {LOGO_PIXELS.map((px) => (
              <rect
                key={`${px.x}-${px.y}`}
                x={px.x}
                y={px.y}
                width="1"
                height="1"
                fill={px.fill}
              />
            ))}
          </svg>
        </div>
        <div class="cli-banner-info">
          <div class="cli-banner-line cli-banner-title">{line0}</div>
          <div class={line1Class}>{line1}</div>
          <div class="cli-banner-line cli-banner-dataplane">{line2}</div>
          <div
            class={
              pendingConfirm
                ? "cli-banner-line cli-banner-rev warn"
                : "cli-banner-line cli-banner-rev"
            }
          >
            {line3}
          </div>
          <div class="cli-banner-line cli-banner-hint">{line4}</div>
        </div>
      </div>
      {pendingConfirm ? (
        <div class="cli-banner-tip warn">
          <span class="cli-banner-bar warn">┃</span> Pending confirm active — run 'tx confirm' or 'tx
          rollback'.
        </div>
      ) : (
        <div class="cli-banner-tip">
          <span class="cli-banner-bar">┃</span> Tip: 'ddos' &amp; 'acl' changes are staged — run
          'tx validate' then 'tx commit'.
        </div>
      )}
    </div>
  );
}

type AnsiColorClass =
  | "cli-ansi-red"
  | "cli-ansi-green"
  | "cli-ansi-yellow"
  | "cli-ansi-blue"
  | "cli-ansi-cyan"
  | "cli-ansi-white"
  | null;

type AnsiStyleState = {
  bold: boolean;
  dim: boolean;
  color: AnsiColorClass;
};

function mapRgbToAnsiClass(r: number, g: number, b: number): { color: AnsiColorClass; dim: boolean } {
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const delta = max - min;

  if (delta < 32) {
    if (max >= 200) return { color: "cli-ansi-white", dim: false };
    return { color: null, dim: true };
  }
  if (r >= g && r >= b) {
    if (g >= 140 && b < 120) return { color: "cli-ansi-yellow", dim: false };
    return { color: "cli-ansi-red", dim: false };
  }
  if (g >= r && g >= b) {
    if (b >= 150) return { color: "cli-ansi-cyan", dim: false };
    return { color: "cli-ansi-green", dim: false };
  }
  if (g >= 150) return { color: "cli-ansi-cyan", dim: false };
  return { color: "cli-ansi-blue", dim: false };
}

function applySgrCodes(state: AnsiStyleState, params: string): void {
  const parts = params.length === 0 ? [0] : params.split(";").map((p) => (p === "" ? 0 : Number(p)));

  for (let i = 0; i < parts.length; i++) {
    const code = parts[i];
    if (!Number.isFinite(code)) continue;

    switch (code) {
      case 0:
        state.bold = false;
        state.dim = false;
        state.color = null;
        break;
      case 1:
        state.bold = true;
        break;
      case 2:
        state.dim = true;
        break;
      case 22:
        state.bold = false;
        state.dim = false;
        break;
      case 31:
      case 91:
        state.color = "cli-ansi-red";
        break;
      case 32:
      case 92:
        state.color = "cli-ansi-green";
        break;
      case 33:
      case 93:
        state.color = "cli-ansi-yellow";
        break;
      case 34:
      case 94:
        state.color = "cli-ansi-blue";
        break;
      case 36:
      case 96:
        state.color = "cli-ansi-cyan";
        break;
      case 37:
      case 97:
        state.color = "cli-ansi-white";
        break;
      case 39:
        state.color = null;
        break;
      case 90:
        state.dim = true;
        state.color = null;
        break;
      case 38:
        if (parts[i + 1] === 2 && i + 4 < parts.length) {
          const mapped = mapRgbToAnsiClass(parts[i + 2], parts[i + 3], parts[i + 4]);
          state.color = mapped.color;
          if (mapped.dim) state.dim = true;
          i += 4;
        } else if (parts[i + 1] === 5 && i + 2 < parts.length) {
          i += 2;
        }
        break;
      case 48:
        if (parts[i + 1] === 2 && i + 4 < parts.length) {
          i += 4;
        } else if (parts[i + 1] === 5 && i + 2 < parts.length) {
          i += 2;
        }
        break;
      default:
        break;
    }
  }
}

function buildAnsiClassName(state: AnsiStyleState): string {
  const classes: string[] = [];
  if (state.bold) classes.push("cli-ansi-bold");
  if (state.dim) classes.push("cli-ansi-dim");
  if (state.color) classes.push(state.color);
  return classes.join(" ");
}

const ANSI_CSI_RE = /(?:\x1b\[|\x9b)([0-?]*[ -/]*)([@-~])/g;

export function renderAnsiText(text: string): ComponentChildren {
  if (!text || !/[\x1b\x9b]/.test(text)) {
    return text;
  }

  const state: AnsiStyleState = {
    bold: false,
    dim: false,
    color: null,
  };

  const nodes: ComponentChildren[] = [];
  let lastIndex = 0;
  let segmentKey = 0;

  ANSI_CSI_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ANSI_CSI_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      const chunk = text.slice(lastIndex, match.index);
      const cls = buildAnsiClassName(state);
      nodes.push(cls ? <span key={segmentKey++} class={cls}>{chunk}</span> : chunk);
    }

    const params = match[1];
    const finalByte = match[2];
    if (finalByte === "m") {
      applySgrCodes(state, params);
    }

    lastIndex = ANSI_CSI_RE.lastIndex;
  }

  if (lastIndex < text.length) {
    const tail = text.slice(lastIndex);
    const cls = buildAnsiClassName(state);
    nodes.push(cls ? <span key={segmentKey++} class={cls}>{tail}</span> : tail);
  }

  return nodes;
}
