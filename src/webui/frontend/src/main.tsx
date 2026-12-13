import { clearNotificationStorage, NotificationProvider, NotificationsButton, ToastStack, useNotifications, type NotificationInput } from "./notifications";
import { render, type RefObject } from "preact";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  Activity, ChevronDown, Cpu, FileText, GitCommitHorizontal, Globe2, History, Keyboard, LayoutDashboard, LogOut, Menu,
  Moon, Network, PanelLeftClose, PanelLeftOpen, Radar, RefreshCw, Search, Shield, SlidersHorizontal, Sun,
  Terminal, Timer, User,
} from "lucide-preact";
import { AclPage } from "./acl";
import { policyDiff, request, signOut, useQuery, type Interface, type Source } from "./api";
import { OPEN_WEB_CLI_EVENT, type OpenWebCliDetail } from "./cli_bridge";
import { CliConsoleDrawer } from "./cli_console";
import { SshTerminalPane } from "./ssh_terminal";
import { CommandCenter } from "./command_center";
import { CommitPage, policyLocked } from "./commit";
import { DaemonOfflineBanner, useDaemonLifecycle } from "./daemon";
import {
  canWriteRole, isAdminRole, useDashboard, useEventStream,
  type AuthRole, type Dashboard, type Review, type ShellStatus,
} from "./dashboard";
import { ErrorBoundary } from "./error_boundary";
import { HistoryPage } from "./history";
import { LatencyPanel } from "./latency_panel";
import { savedLanguage, setLanguageContext, tr, type Language } from "./language";
import { NetworkPage } from "./network";
import { OperationJournal } from "./operation_journal";
import { PolicyPage, type PolicyDraft } from "./policy";
import { threatRows } from "./threat_data";
import { ThreatsPage } from "./threats";
import { Modal, Notice, useConfirm, useOperation } from "./ui";
import "uplot/dist/uPlot.min.css";
import "./style.css";

const NAV_GROUPS_KEY = "lapis-nav-groups";

type NavIcon = typeof LayoutDashboard;

type NavSubItem = {
  id: string;
  hash: string;
  label: string;
  icon: NavIcon;
  section: string;
};

type NavPageItem = NavSubItem & {
  chord?: string;
  sub?: readonly NavSubItem[];
};

type NavGroup = {
  key: "monitor" | "protect" | "system";
  label: string;
  crumb: string;
  pages: readonly NavPageItem[];
};

const navigation: readonly NavGroup[] = [
  {
    key: "monitor",
    label: "Monitor",
    crumb: "Monitor",
    pages: [
      {
        id: "command-center",
        hash: "#command-center",
        label: "Overview",
        icon: LayoutDashboard,
        section: "command-center",
        chord: "g d",
      },
      {
        id: "latency",
        hash: "#latency",
        label: "Latency",
        icon: Activity,
        section: "latency",
        chord: "g l",
      },
      {
        id: "history",
        hash: "#history",
        label: "History",
        icon: History,
        section: "history",
        chord: "g h",
      },
    ],
  },
  {
    key: "protect",
    label: "Protect",
    crumb: "Protect",
    pages: [
      {
        id: "threats",
        hash: "#threats",
        label: "Threats",
        icon: Radar,
        section: "threats",
        chord: "g t",
      },
      {
        id: "policy",
        hash: "#policy",
        label: "Policy",
        icon: SlidersHorizontal,
        section: "policy",
        chord: "g p",
      },
      {
        id: "acl",
        hash: "#acl",
        label: "ACL",
        icon: Shield,
        section: "acl",
        chord: "g a",
      },
    ],
  },
  {
    key: "system",
    label: "System",
    crumb: "System",
    pages: [
      {
        id: "network",
        hash: "#network",
        label: "Network",
        icon: Network,
        section: "network",
        chord: "g n",
      },
      {
        id: "network/daemon",
        hash: "#network/daemon",
        label: "Daemon",
        icon: Cpu,
        section: "network",
        chord: "g k",
      },
      {
        id: "commit",
        hash: "#commit",
        label: "Commits",
        icon: GitCommitHorizontal,
        section: "commit",
        chord: "g c",
      },
      {
        id: "commit/operations",
        hash: "#commit/operations",
        label: "Journal",
        icon: FileText,
        section: "commit/operations",
        chord: "g j",
      },
    ],
  },
];

type NavGroupKey = NavGroup["key"];
type NavGroupState = Record<NavGroupKey, boolean>;

const DEFAULT_NAV_GROUPS: NavGroupState = {
  monitor: true,
  protect: true,
  system: true,
};

type ResolvedPage = {
  id: string;
  hash: string;
  label: string;
  icon: NavIcon;
  section: string;
  groupKey: NavGroupKey;
  groupLabel: string;
  groupCrumb: string;
  parentLabel?: string;
  chord?: string;
};

const pages: readonly ResolvedPage[] = navigation.flatMap(group =>
  group.pages.flatMap(item => {
    const entry: ResolvedPage = {
      id: item.id,
      hash: item.hash,
      label: item.label,
      icon: item.icon,
      section: item.section,
      groupKey: group.key,
      groupLabel: group.label,
      groupCrumb: group.crumb,
      chord: item.chord,
    };
    const children: ResolvedPage[] = (item.sub ?? []).map(sub => ({
      id: sub.id,
      hash: sub.hash,
      label: sub.label,
      icon: sub.icon,
      section: sub.section,
      groupKey: group.key,
      groupLabel: group.label,
      groupCrumb: group.crumb,
      parentLabel: item.label,
    }));
    return [entry, ...children];
  }),
);

const currentRoute = () => location.hash.slice(1).split("?")[0].split("/");

function findPage(route: string[]): ResolvedPage {
  if (route[0] === "overview") {
    return pages.find(item => item.id === "command-center") ?? pages[0];
  }
  if (route[0] === "latency" || (route[0] === "history" && route[1] === "latency")) {
    return pages.find(item => item.id === "latency") ?? pages[0];
  }
  if (route[0] === "journal" || (route[0] === "commit" && route[1] === "operations")) {
    return pages.find(item => item.id === "commit/operations") ?? pages[0];
  }
  if (
    route[0] === "daemon" ||
    route[0] === "kernel" ||
    (route[0] === "network" && (route[1] === "daemon" || route[1] === "kernel"))
  ) {
    return pages.find(item => item.id === "network/daemon") ?? pages[0];
  }
  return pages.find(item => item.id === route[0]) ?? pages[0];
}

function readNavGroups(): NavGroupState {
  try {
    const raw = localStorage.getItem(NAV_GROUPS_KEY);
    if (!raw) return DEFAULT_NAV_GROUPS;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return DEFAULT_NAV_GROUPS;
    return {
      monitor: typeof parsed.monitor === "boolean" ? parsed.monitor : true,
      protect: typeof parsed.protect === "boolean" ? parsed.protect : true,
      system: typeof parsed.system === "boolean" ? parsed.system : true,
    };
  } catch {
    return DEFAULT_NAV_GROUPS;
  }
}

function readTheme(): "dark" | "light" {
  try { return localStorage.getItem("lapis-workspace-theme") === "dark" ? "dark" : "light"; }
  catch { return "light"; }
}

function formatCountdown(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const h = Math.floor(clamped / 3600);
  const m = Math.floor((clamped % 3600) / 60);
  const s = clamped % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  if (h > 0) return `${h}h ${pad(m)}m`;
  return `${pad(m)}:${pad(s)}`;
}

function formatRoleLabel(role?: AuthRole): string {
  if (role === "admin") return tr("Admin");
  if (role === "operator") return tr("Operator");
  if (role === "observer") return tr("Observer");
  return tr("Authenticated");
}

function countPendingDiffs(review: Review | null | undefined): number | null {
  if (!review) return null;
  const local = policyDiff(
    review.running,
    review.candidate,
    review.running_services,
    review.candidate_services,
  );
  let total = local.length;
  const diff = review.diff;
  if (local.length === 0) {
    total += (diff?.config_changes?.length ?? 0) + (diff?.service_changes?.length ?? 0);
  }
  const acl = diff?.acl_changes ?? review.acl_diff;
  if (acl) {
    let aclCount = acl.rule_diffs?.length ?? 0;
    if (acl.def_changed) aclCount += 1;
    if (acl.sets_changed) aclCount += 1;
    if (acl.fqdns_changed) aclCount += 1;
    if (acl.schedules_changed) aclCount += 1;
    if (acl.attaches_changed) aclCount += 1;
    if (acl.endpoints_changed) aclCount += 1;
    if (
      aclCount === 0 &&
      acl.running_rules !== undefined &&
      acl.candidate_rules !== undefined &&
      acl.running_rules !== acl.candidate_rules
    ) {
      aclCount += 1;
    }
    total += aclCount;
  }
  return total;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}

const CHORD_ROUTES: Record<string, string> = {
  d: "#command-center",
  l: "#latency",
  h: "#history",
  t: "#threats",
  p: "#policy",
  a: "#acl",
  n: "#network",
  k: "#network/daemon",
  c: "#commit",
  j: "#commit/operations",
};

function LapisMark({ size = 22 }: { size?: number }) {
  return <svg viewBox="0 0 32 32" width={size} height={size} fill="none" aria-hidden="true">
    {/* Unified 3-layer isometric diamond — vector twin of lapisctl 13x11 CLI logo */}
    <polygon points="16,17.5 29,22.5 16,29 3,22.5" fill="var(--logo-layer-bot, #9A3412)" />
    <polygon points="16,11.5 29,16.5 16,22.5 3,16.5" fill="var(--logo-layer-mid, #F97316)" />
    <polygon points="16,3 29,10 16,16.5 3,10" fill="var(--logo-layer-top, #F4F4F5)" />
  </svg>;
}

function Sidebar({
  activeId,
  collapsed,
  groups,
  onToggleGroup,
  hasCandidateDiff,
  pendingDiffCount,
  close,
}: {
  activeId: string;
  collapsed: boolean;
  groups: NavGroupState;
  onToggleGroup: (key: NavGroupKey) => void;
  hasCandidateDiff: boolean;
  pendingDiffCount: number | null;
  close?: () => void;
}) {
  return <div class="sidebar-body">
    <a href="#command-center" class="brand" onClick={close}>
      <span class="brand-icon"><LapisMark size={22} /></span>
      <span><strong>LAPIS</strong><small>{tr("DDoS Protection")}</small></span>
      <span class="sr-only">{tr("Overview")}</span>
    </a>

    <nav class="navigation" aria-label={tr("Console")}>
      {navigation.map(group => {
        const expanded = collapsed || groups[group.key];
        return <section key={group.key} class="sidebar-group">
          <button
            type="button"
            class="nav-group-btn"
            aria-expanded={expanded}
            aria-controls={`nav-group-${group.key}`}
            onClick={() => onToggleGroup(group.key)}
          >
            <span>{tr(group.label)}</span>
            <ChevronDown size={12} aria-hidden="true" />
          </button>
          <div id={`nav-group-${group.key}`} class="flex flex-col gap-0.5" hidden={!expanded}>
            {expanded && group.pages.map(({ id, hash, label, icon: Icon }) => (
              <div key={id}>
                <a
                  href={hash}
                  class="sidebar-link"
                  aria-current={id === activeId ? "page" : undefined}
                  aria-label={tr(label)}
                  title={tr(label)}
                  onClick={close}
                >
                  <Icon size={15} strokeWidth={1.75} aria-hidden="true" />
                  <span class="truncate">{tr(label)}</span>
                  {id === "commit" && hasCandidateDiff && (
                    <span class="diff-badge ms-auto" title={tr("Pending candidate changes")}>
                      {pendingDiffCount !== null && pendingDiffCount > 0 ? pendingDiffCount : "•"}
                    </span>
                  )}
                </a>
              </div>
            ))}
          </div>
        </section>;
      })}
    </nav>

    <footer class="sidebar-footer" aria-label={tr("License information")}>
      <div class="sidebar-footer-legal">
        <span class="sidebar-footer-copy">&copy; 2026 LAPIS</span>
        <span class="sidebar-footer-lic">Dual-licensed under BSD-2-Clause and GPL-2.0.</span>
      </div>
    </footer>
  </div>;
}

function TrialCountdownBadge({ deadlineMs }: { deadlineMs: number | null }) {
  const [remaining, setRemaining] = useState(() =>
    deadlineMs !== null ? Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000)) : 0,
  );

  useEffect(() => {
    if (deadlineMs === null) {
      setRemaining(0);
      return;
    }
    const update = () => setRemaining(Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000)));
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [deadlineMs]);

  return <span class="mono">{formatCountdown(remaining)}</span>;
}

function AccountMenu({
  roleLabel,
  sessionDeadline,
  language,
  logoutBusy,
  onLanguage,
  onToggleShortcuts,
  onSignOut,
}: {
  roleLabel: string;
  sessionDeadline: number | null;
  language: Language;
  logoutBusy: boolean;
  onLanguage: () => void;
  onToggleShortcuts: () => void;
  onSignOut: () => void;
}) {
  const [accountOpen, setAccountOpen] = useState(false);
  const [sessionRemaining, setSessionRemaining] = useState<number | null>(() =>
    sessionDeadline !== null ? Math.max(0, Math.ceil((sessionDeadline - Date.now()) / 1000)) : null,
  );
  const accountRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (sessionDeadline === null) {
      setSessionRemaining(null);
      return;
    }
    const update = () => setSessionRemaining(Math.max(0, Math.ceil((sessionDeadline - Date.now()) / 1000)));
    update();
    if (!accountOpen) return;
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [sessionDeadline, accountOpen]);

  useEffect(() => {
    if (!accountOpen) return;
    function handleOutside(event: MouseEvent) {
      if (accountRef.current && !accountRef.current.contains(event.target as Node)) {
        setAccountOpen(false);
      }
    }
    const items = () => Array.from(accountRef.current?.querySelectorAll<HTMLButtonElement>("[role='menuitem']:not([disabled])") ?? []);
    items()[0]?.focus();
    function handleEsc(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        setAccountOpen(false);
        triggerRef.current?.focus();
        return;
      }
      if (event.key === "Tab") {
        setAccountOpen(false);
        return;
      }
      if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
        const list = items();
        if (!list.length) return;
        event.preventDefault();
        const cur = list.indexOf(document.activeElement as HTMLButtonElement);
        const next = event.key === "Home" ? 0 : event.key === "End" ? list.length - 1 : event.key === "ArrowDown" ? (cur + 1) % list.length : (cur - 1 + list.length) % list.length;
        list[next]?.focus();
      }
    }
    document.addEventListener("mousedown", handleOutside);
    window.addEventListener("keydown", handleEsc, true);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      window.removeEventListener("keydown", handleEsc, true);
    };
  }, [accountOpen]);

  return <div class="account-menu" ref={accountRef}>
    <button
      ref={triggerRef}
      type="button"
      class="icon-button"
      aria-expanded={accountOpen}
      aria-haspopup="menu"
      aria-label={tr("Account & preferences")}
      title={`${roleLabel} · ${tr("Account & preferences")}`}
      onClick={() => setAccountOpen(open => !open)}
    >
      <User size={15} aria-hidden="true" />
    </button>

    {accountOpen && (
      <div class="account-dropdown" role="menu" aria-label={tr("Account menu")}>
        <div class="account-dropdown-header">
          <strong>{roleLabel}</strong>
          <small class="mono">
            {sessionRemaining !== null
              ? `${tr("Session")} ${formatCountdown(sessionRemaining)}`
              : tr("Active session")}
          </small>
        </div>
        <button
          type="button"
          role="menuitem"
          tabIndex={-1}
          onClick={() => { onLanguage(); setAccountOpen(false); }}
        >
          <span class="inline-flex items-center gap-2">
            <Globe2 size={13} aria-hidden="true" />
            <span>{tr("Language")}</span>
          </span>
          <span class="mono">{language.toUpperCase()}</span>
        </button>
        <button
          type="button"
          role="menuitem"
          tabIndex={-1}
          onClick={() => { setAccountOpen(false); onToggleShortcuts(); }}
        >
          <span class="inline-flex items-center gap-2">
            <Keyboard size={13} aria-hidden="true" />
            <span>{tr("Keyboard shortcuts")}</span>
          </span>
          <kbd class="kbd-key">?</kbd>
        </button>
        <div class="account-dropdown-sep" role="separator" />
        <button
          type="button"
          role="menuitem"
          tabIndex={-1}
          disabled={logoutBusy}
          onClick={() => {
            setAccountOpen(false);
            onSignOut();
          }}
        >
          <span class="inline-flex items-center gap-2">
            <LogOut size={13} aria-hidden="true" />
            <span>{tr("Sign out")}</span>
          </span>
        </button>
      </div>
    )}
  </div>;
}

function Topbar({
  page,
  snapshot,
  sessionDeadline,
  pendingConfirm,
  confirmDeadlineMs,
  hasCandidateDiff,
  pendingDiffCount,
  cliOpen,
  browserSsh,
  sshOpen,
  browserSshLoading,
  refreshing,
  error,
  language,
  theme,
  collapsed,
  isCompactViewport,
  drawerOpen,
  collapseBtnRef,
  menuBtnRef,
  menu,
  onCollapse,
  onOpenQuickJump,
  onToggleCli,
  onToggleShortcuts,
  onTheme,
  onLanguage,
  onRefresh,
}: {
  page: ResolvedPage;
  snapshot: ShellStatus | null;
  sessionDeadline: number | null;
  pendingConfirm: boolean;
  confirmDeadlineMs: number | null;
  hasCandidateDiff: boolean;
  pendingDiffCount: number | null;
  cliOpen: boolean;
  browserSsh: boolean;
  sshOpen: boolean;
  browserSshLoading: boolean;
  refreshing: boolean;
  error: boolean;
  language: Language;
  theme: "dark" | "light";
  collapsed: boolean;
  isCompactViewport: boolean;
  drawerOpen: boolean;
  collapseBtnRef: RefObject<HTMLButtonElement>;
  menuBtnRef: RefObject<HTMLButtonElement>;
  menu: () => void;
  onCollapse: () => void;
  onOpenQuickJump: () => void;
  onToggleCli: () => void;
  onToggleShortcuts: () => void;
  onTheme: () => void;
  onLanguage: () => void;
  onRefresh: () => void;
}) {
  const logout = useOperation();
  const modeChange = useOperation(onRefresh);
  const { confirm: confirmMode, dialog: modeDialog } = useConfirm(snapshot?.status?.instance_id);

  const status = snapshot?.status;
  const mode = status?.available && !error ? status.running_mode : undefined;
  const canSwitch = canWriteRole(snapshot?.auth_role) && status?.mode_switch === "1" && status.attached &&
    Boolean(status.instance_id && status.candidate_generation) && !error && !policyLocked(status) && !modeChange.busy;
  const sidebarExpanded = isCompactViewport ? drawerOpen : !collapsed;
  const SideIcon = sidebarExpanded ? PanelLeftClose : PanelLeftOpen;
  const SideAction = sidebarExpanded ? "Collapse sidebar" : "Expand sidebar";
  const ThemeIcon = theme === "light" ? Moon : Sun;
  const themeAction = theme === "light" ? "Use dark theme" : "Use light theme";
  const roleLabel = formatRoleLabel(snapshot?.auth_role);

  return <header class="topbar">
    <div class="topbar-left">
      <button
        ref={menuBtnRef}
        type="button"
        class="icon-button menu-toggle"
        aria-controls="primary-sidebar"
        aria-expanded={sidebarExpanded}
        aria-label={tr(drawerOpen ? "Close navigation" : "Open navigation")}
        onClick={menu}
      >
        <Menu size={17} aria-hidden="true" />
      </button>
      <button
        ref={collapseBtnRef}
        type="button"
        class="icon-button collapse-toggle"
        aria-controls="primary-sidebar"
        aria-expanded={sidebarExpanded}
        aria-label={tr(SideAction)}
        title={tr(SideAction)}
        onClick={onCollapse}
      >
        <SideIcon size={15} aria-hidden="true" />
      </button>
      <nav class="topbar-breadcrumb" aria-label={tr("Breadcrumb")}>
        <span>{tr(page.groupCrumb)}</span>
        <span aria-hidden="true">/</span>
        {page.parentLabel && <>
          <span>{tr(page.parentLabel)}</span>
          <span aria-hidden="true">/</span>
        </>}
        <strong aria-current="page">{tr(page.label)}</strong>
      </nav>
    </div>

    <div class="topbar-right">
      <div class="mode-switch" role="group" aria-label={tr("Protection mode")} aria-busy={modeChange.busy}>
        {(["observe", "enforce"] as const).map(option => (
          <button
            key={option}
            type="button"
            class="mode-pill"
            data-mode={option}
            aria-pressed={mode === option}
            disabled={!canSwitch || mode === option}
            onClick={() => confirmMode({
              title: option === "enforce" ? "Switch to Enforce mode?" : "Switch to Observe mode?",
              detail: option === "enforce"
                ? "LAPIS will actively drop or rate-limit traffic matching active mitigation and ACL rules."
                : "LAPIS will monitor and log detections without dropping production traffic.",
              label: option === "enforce" ? "Enable Enforce" : "Enable Observe",
              run: () => void modeChange.run(
                () => request("mode", {
                  instance: status?.instance_id,
                  body: { mode: option, generation: status?.candidate_generation },
                }),
                option === "observe" ? "Observe mode active." : "Enforce mode active.",
              ),
            })}
          >
            {tr(option === "observe" ? "Observe" : "Enforce")}
          </button>
        ))}
      </div>

      {(hasCandidateDiff || pendingConfirm) && (
        <a
          href="#commit"
          class="commit-btn"
          data-dirty={hasCandidateDiff && !pendingConfirm ? "true" : undefined}
          data-confirm={pendingConfirm ? "true" : undefined}
          title={pendingConfirm
            ? tr("Confirm active trial before automatic rollback")
            : tr("Review pending candidate changes")}
        >
          {pendingConfirm
            ? <Timer size={13} aria-hidden="true" />
            : <GitCommitHorizontal size={13} aria-hidden="true" />}
          {pendingConfirm
            ? <><span>{tr("Confirm")}</span><TrialCountdownBadge deadlineMs={confirmDeadlineMs} /></>
            : <>
              <span>{tr("Commit")}</span>
              <span class="commit-badge">{pendingDiffCount !== null && pendingDiffCount > 0 ? pendingDiffCount : "•"}</span>
            </>}
        </a>
      )}

      <div class="topbar-utils">
        <button
          type="button"
          class="icon-button topbar-jump-btn"
          title={tr("Quick jump (Ctrl+K)")}
          onClick={onOpenQuickJump}
        >
          <Search size={14} aria-hidden="true" />
          <span class="sr-only">{tr("Quick jump")}</span>
          <kbd class="kbd-key topbar-jump-kbd">Ctrl+K</kbd>
        </button>
        <button type="button" class={`icon-button cli-toggle-btn${(browserSsh ? sshOpen : cliOpen) ? " active" : ""}`}
          disabled={browserSshLoading}
          aria-expanded={browserSsh ? sshOpen : cliOpen}
          title={tr(browserSsh ? "Linux terminal (SSH) · Ctrl+`" : "Toggle Web CLI Console (Ctrl+`)")}
          aria-label={tr(browserSsh ? "Linux terminal (SSH)" : "Toggle Web CLI Console")}
          onClick={onToggleCli}>
          <Terminal size={15} aria-hidden="true" />
        </button>
        <NotificationsButton />
        <button type="button" class="icon-button" title={tr("Refresh")} aria-label={tr("Refresh")} onClick={onRefresh}>
          <RefreshCw size={15} class={refreshing ? "refreshing" : ""} aria-hidden="true" />
        </button>
        <button type="button" class="icon-button" title={tr(themeAction)} aria-label={tr(themeAction)} onClick={onTheme}>
          <ThemeIcon size={15} aria-hidden="true" />
        </button>

        <AccountMenu
          roleLabel={roleLabel}
          sessionDeadline={sessionDeadline}
          language={language}
          logoutBusy={logout.busy}
          onLanguage={onLanguage}
          onToggleShortcuts={onToggleShortcuts}
          onSignOut={() => {
            void logout.run(signOut).then(result => { if (result) { clearNotificationStorage(); location.replace("/"); } });
          }}
        />
      </div>
    </div>
    {modeDialog}
  </header>;
}

function QuickJumpModal({ activeId, onClose }: { activeId: string; onClose: () => void }) {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const jumpItems = useMemo<ResolvedPage[]>(() => {
    const byId = new Map(pages.map(p => [p.id, p]));
    const subtabs: Array<{ id: string; parent: string; hash: string; label: string; groupLabel: string }> = [
      { id: "policy/budgets", parent: "policy", hash: "#policy/budgets", label: "Policy → Budgets", groupLabel: "Protect" },
      { id: "policy/tcp-cps", parent: "policy", hash: "#policy/tcp-cps", label: "Policy → TCP CPS", groupLabel: "Protect" },
      { id: "policy/services", parent: "policy", hash: "#policy/services", label: "Policy → Services", groupLabel: "Protect" },
      { id: "policy/detection", parent: "policy", hash: "#policy/detection", label: "Policy → Detection", groupLabel: "Protect" },
      { id: "acl/objects", parent: "acl", hash: "#acl/objects", label: "ACL → Objects", groupLabel: "Protect" },
      { id: "acl/live", parent: "acl", hash: "#acl/live", label: "ACL → Live", groupLabel: "Protect" },
      { id: "acl/analysis", parent: "acl", hash: "#acl/analysis", label: "ACL → Analysis", groupLabel: "Protect" },
      { id: "network/probes", parent: "network", hash: "#network/probes", label: "Network → Probes", groupLabel: "System" },
      { id: "network/kernel", parent: "network/daemon", hash: "#network/kernel", label: "Daemon → Kernel", groupLabel: "System" },
      { id: "commit/revisions", parent: "commit", hash: "#commit/revisions", label: "Commits → Revision Tree", groupLabel: "System" },
    ];
    const extra: ResolvedPage[] = subtabs
      .map((s): ResolvedPage | null => {
        const base = byId.get(s.parent);
        if (!base) return null;
        const next: ResolvedPage = { ...base, id: s.id, hash: s.hash, label: s.label, groupLabel: s.groupLabel };
        delete next.chord;
        return next;
      })
      .filter((x): x is ResolvedPage => x !== null);
    return [...pages, ...extra];
  }, []);

  const needle = query.trim().toLowerCase();
  const groupedMatches = useMemo(() => {
    const filtered = !needle
      ? jumpItems
      : jumpItems.filter(item =>
          item.label.toLowerCase().includes(needle) ||
          tr(item.label).toLowerCase().includes(needle) ||
          item.groupLabel.toLowerCase().includes(needle) ||
          tr(item.groupLabel).toLowerCase().includes(needle) ||
          item.id.toLowerCase().includes(needle),
        );
    const order = ["Monitor", "Protect", "System"];
    const groups: Array<{ group: string; items: ResolvedPage[] }> = [];
    for (const g of order) {
      const items = filtered.filter(item => item.groupLabel === g);
      if (items.length > 0) groups.push({ group: g, items });
    }
    const rest = filtered.filter(item => !order.includes(item.groupLabel));
    if (rest.length > 0) groups.push({ group: "Other", items: rest });
    return groups;
  }, [needle, jumpItems]);
  const matches = useMemo(() => groupedMatches.flatMap(g => g.items), [groupedMatches]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [needle]);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    document.getElementById(`quickjump-opt-${selectedIndex}`)?.scrollIntoView({ block: "nearest" });
  }, [selectedIndex]);

  function navigateTo(target: ResolvedPage) {
    location.hash = target.hash;
    onClose();
  }

  function handleKeyDown(event: KeyboardEvent) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setSelectedIndex(idx => (matches.length ? (idx + 1) % matches.length : 0));
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setSelectedIndex(idx => (matches.length ? (idx - 1 + matches.length) % matches.length : 0));
      return;
    }
    if (event.key === "Enter") {
      const target = matches[selectedIndex] ?? matches[0];
      if (target) {
        event.preventDefault();
        navigateTo(target);
      }
    }
  }

  return <Modal title={tr("Quick jump")} description={tr("Jump directly to any LAPIS console view.")} onClose={onClose}>
    <div class="shortcut-modal flex flex-col gap-2">
      <div class="quickjump-search-box flex items-center gap-2 px-2.5 h-9 border border-[var(--border-strong)] rounded-[4px] bg-[var(--bg-subtle)]">
        <Search size={14} aria-hidden="true" class="muted shrink-0" />
        <input
          ref={inputRef}
          type="search"
          role="combobox"
          aria-expanded="true"
          aria-controls="quickjump-listbox"
          aria-autocomplete="list"
          class="quickjump-search-input w-full bg-transparent border-0 text-[13px] text-[var(--text-primary)] outline-none"
          value={query}
          placeholder={tr("Type a page name or section…")}
          aria-label={tr("Quick jump navigation")}
          aria-activedescendant={matches.length > 0 ? `quickjump-opt-${selectedIndex}` : undefined}
          onInput={event => setQuery((event.currentTarget as HTMLInputElement).value)}
          onKeyDown={handleKeyDown}
        />
        <kbd class="kbd-key">Esc</kbd>
      </div>
      <div id="quickjump-listbox" class="flex flex-col gap-1 max-h-72 overflow-y-auto" role="listbox" aria-label={tr("Matching views")}>
        {(() => {
          let flatIdx = 0;
          return groupedMatches.map(section => (
            <div key={section.group} class="flex flex-col gap-0.5">
              <div class="quickjump-group-label">{tr(section.group)}</div>
              {section.items.map(item => {
                const idx = flatIdx++;
                const Icon = item.icon;
                const selected = idx === selectedIndex;
                const isSub = item.label.includes("→");
                return <button
                  key={item.id}
                  id={`quickjump-opt-${idx}`}
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={selected}
                  class={`flex items-center justify-between gap-2 w-full px-2 py-1.5 rounded-[2px] border-0 text-start text-[12px] ${
                    selected ? "bg-[var(--bg-hover)] text-[var(--text-primary)]" : "bg-transparent text-[var(--text-secondary)]"
                  }`}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => navigateTo(item)}
                >
                  <span class="inline-flex items-center gap-2 min-w-0">
                    <Icon size={14} aria-hidden="true" />
                    <span class="truncate">
                      {item.parentLabel ? `${tr(item.parentLabel)} / ${tr(item.label)}` : tr(item.label)}
                    </span>
                    {isSub && <span class="quickjump-sub-tag">SUB</span>}
                    {item.id === activeId && <span class="muted text-[10px]">({tr("Current")})</span>}
                  </span>
                  <span class="inline-flex items-center gap-2 shrink-0">
                    {item.chord && <kbd class="kbd-key">{item.chord}</kbd>}
                  </span>
                </button>;
              })}
            </div>
          ));
        })()}
        {matches.length === 0 && (
          <p class="muted px-2 py-2 text-[11px]">{tr("No matching pages")}</p>
        )}
      </div>
      <div class="quickjump-footer">
        <span><kbd class="kbd-key">↑↓</kbd> {tr("Navigate")}</span>
        <span><kbd class="kbd-key">↵</kbd> {tr("Open")}</span>
        <span><kbd class="kbd-key">Esc</kbd> {tr("Close")}</span>
      </div>
    </div>
  </Modal>;
}

function ShortcutHelpModal({ onClose, browserSsh }: { onClose: () => void; browserSsh: boolean }) {
  return <Modal title={tr("Keyboard shortcuts")} description={tr("Navigation and console shortcuts.")} onClose={onClose}>
    <div class="shortcut-modal">
      <dl>
        <div>
          <dt>{tr(browserSsh ? "Open Linux terminal via SSH" : "Toggle Web CLI Console")}</dt>
          <dd><kbd class="kbd-key">Ctrl</kbd> + <kbd class="kbd-key">`</kbd></dd>
        </div>
        <div>
          <dt>{tr("Open Quick Jump")}</dt>
          <dd><kbd class="kbd-key">Ctrl</kbd> + <kbd class="kbd-key">K</kbd></dd>
        </div>
        <div>
          <dt>{tr("Focus search or Quick Jump")}</dt>
          <dd><kbd class="kbd-key">/</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Overview")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">d</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Latency")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">l</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to History")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">h</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Threats")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">t</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Policy")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">p</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to ACL")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">a</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Network")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">n</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Daemon")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">k</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Commits")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">c</kbd></dd>
        </div>
        <div>
          <dt>{tr("Go to Journal")}</dt>
          <dd><kbd class="kbd-key">g</kbd> <kbd class="kbd-key">j</kbd></dd>
        </div>
        <div>
          <dt>{tr("Show or hide this help")}</dt>
          <dd><kbd class="kbd-key">?</kbd></dd>
        </div>
        <div>
          <dt>{tr("Close modal or CLI drawer")}</dt>
          <dd><kbd class="kbd-key">Esc</kbd></dd>
        </div>
      </dl>
    </div>
  </Modal>;
}

function SystemAlertSync({
  running,
  pendingConfirm,
  locked,
  lockOwner,
  readError,
}: {
  running: boolean | null | undefined;
  pendingConfirm: boolean;
  locked: boolean;
  lockOwner: string | undefined;
  readError: boolean;
}) {
  const { syncSystemAlerts } = useNotifications();
  useEffect(() => {
    const alerts: NotificationInput[] = [];
    const offline = Boolean(readError) || running === false;
    if (offline) {
      alerts.push({
        fingerprint: "sys:daemon-offline",
        category: "system",
        severity: "critical",
        titleKey: "Daemon offline",
        detailKey: "Control socket is not responding. Start the engine to resume mitigation.",
        action: { labelKey: "Inspect Daemon", href: "#network/daemon" },
      });
    }
    if (!readError && pendingConfirm) {
      alerts.push({
        fingerprint: "commit:pending-confirm",
        category: "system",
        severity: "warning",
        titleKey: "Commit-Confirm trial active",
        detailKey: "Confirm the active trial before automatic rollback.",
        action: { labelKey: "Open Commit", href: "#commit" },
        inhibitedBy: "sys:daemon-offline",
      });
    }
    if (!readError && locked && !pendingConfirm) {
      const owner = lockOwner || "";
      alerts.push({
        fingerprint: `commit:lock:${owner || "other"}`,
        category: "system",
        severity: "warning",
        titleKey: "Candidate locked",
        detailKey: owner ? undefined : "Candidate draft is locked by another operator. Staging actions are disabled.",
        detailText: owner ? `${tr("Locked by")} ${owner}` : undefined,
        action: { labelKey: "Open Commit", href: "#commit" },
        inhibitedBy: "sys:daemon-offline",
      });
    }
    syncSystemAlerts(alerts);
  }, [running, pendingConfirm, locked, lockOwner, readError, syncSystemAlerts]);
  return null;
}

function App() {
  const [route, setRoute] = useState(currentRoute);
  const [language, setLanguage] = useState(savedLanguage);
  setLanguageContext(language);
  const [theme, setTheme] = useState(readTheme);
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem("lapis-sidebar") === "collapsed"; }
    catch { return false; }
  });
  const [navGroups, setNavGroups] = useState<NavGroupState>(readNavGroups);
  const [revision, setRevision] = useState(0);
  const [policyDraft, setPolicyDraft] = useState<PolicyDraft>({ generation: "", edits: {} });
  const [isCompactViewport, setIsCompactViewport] = useState(() => matchMedia("(max-width: 960px)").matches);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const browserSshInfo = useQuery<{ available: boolean; url?: string; network?: "public" | "local" | "loopback" }>("browser-ssh");
  const targetSsh = browserSshInfo.data?.available ? browserSshInfo.data.url : undefined;
  const sshUrl = targetSsh && new URL(targetSsh).origin !== window.location.origin ? targetSsh : "";
  const browserSsh = Boolean(sshUrl);
  const [sshMounted, setSshMounted] = useState(false);
  const [sshOpen, setSshOpen] = useState(false);
  const [cliOpen, setCliOpen] = useState(false);
  const terminalOpen = (browserSsh && sshOpen) || cliOpen;
  const [cliDockPreference, setCliDock] = useState<"right" | "bottom">(() => {
    try { return localStorage.getItem("lapis-cli-dock") === "right" ? "right" : "bottom"; }
    catch { return "bottom"; }
  });
  const [canDockRight, setCanDockRight] = useState(() => matchMedia("(min-width: 961px)").matches);
  const cliDock = canDockRight ? cliDockPreference : "bottom";
  const [cliPaneWidth, setCliPaneWidth] = useState<number>(() => {
    try {
      const v = Number(localStorage.getItem("lapis-cli-width"));
      return Number.isFinite(v) && v >= 360 && v <= 960 ? v : 520;
    } catch { return 520; }
  });
  const [cliPaneHeight, setCliPaneHeight] = useState<number>(() => {
    try {
      const v = Number(localStorage.getItem("lapis-cli-height"));
      return Number.isFinite(v) && v >= 180 ? v : 340;
    } catch { return 340; }
  });
  const [cliFullscreen, setCliFullscreen] = useState(false);
  const [cliExpanded, setCliExpanded] = useState(false);
  const [cliPrefill, setCliPrefill] = useState<OpenWebCliDetail>();
  const [quickJumpOpen, setQuickJumpOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [manualRefreshing, setManualRefreshing] = useState(false);
  const manualRefreshTimer = useRef<number | null>(null);
  const handleManualRefresh = () => {
    onChange();
    setManualRefreshing(true);
    if (manualRefreshTimer.current !== null) window.clearTimeout(manualRefreshTimer.current);
    manualRefreshTimer.current = window.setTimeout(() => {
      setManualRefreshing(false);
      manualRefreshTimer.current = null;
    }, 650);
  };
  const shellRef = useRef<HTMLDivElement>(null);
  const main = useRef<HTMLElement>(null);
  const collapseBtnRef = useRef<HTMLButtonElement>(null);
  const menuBtnRef = useRef<HTMLButtonElement>(null);
  const chordPrefixRef = useRef<number>(0);

  const page = findPage(route);
  const overview = page.section === "command-center";
  const isThreats = page.section === "threats";
  const isNetwork = page.section === "network";
  const journal = page.section === "commit/operations";
  const commitPage = page.section === "commit";
  const permanent = isThreats && (page.id === "threats/permanent" || route[1] === "permanent");
  const pageTitle = page.parentLabel ? `${page.parentLabel} / ${page.label}` : page.label;
  const onChange = () => setRevision(previous => previous + 1);
  const sse = useEventStream(true, onChange);

  const [trialActive, setTrialActive] = useState(false);
  const data = useDashboard(overview, revision);
  const shell = useQuery<ShellStatus>("status", {
    enabled: !overview,
    interval: commitPage || trialActive ? 5000 : 10000,
    revision,
  });
  const status = overview ? data.status : shell.data?.status;
  const role = overview ? data.role : shell.data?.auth_role;
  const sessionExpiresIn = status?.session_expires_in_s ?? shell.data?.session_expires_in_s;
  const readError = overview ? data.error : Boolean(shell.error);
  const daemonOffline = Boolean(readError || (status != null && status.running !== true));
  const lifecycle = useDaemonLifecycle(isNetwork || daemonOffline, onChange, revision);

  const activeReview = page.section === "policy" || page.section === "acl" || commitPage || permanent;
  const statusCandidateDirty = Boolean(
    !readError &&
    status?.running &&
    ((status as (typeof status & { candidate_dirty?: boolean }) | undefined)?.candidate_dirty === true ||
      (status.candidate_generation && status.running_gen && status.candidate_generation !== status.running_gen)),
  );
  const canReview = status?.running === true && !lifecycle.action;
  const review = useQuery<Review>("review", {
    enabled: canReview && (activeReview || statusCandidateDirty),
    interval: commitPage
      ? (sse.connected ? 10000 : 5000)
      : activeReview
        ? (sse.connected ? 30000 : 15000)
        : (sse.connected ? 0 : 60000),
    revision,
  });
  const interfaces = useQuery<{ ok: boolean; error?: string; interfaces: Interface[] }>("interfaces", {
    enabled: isNetwork && page.id === "network", interval: 12000, revision, partial: true,
  });
  const inventory = useQuery<{ instance_id?: string; blocks: Dashboard["blocks"]; v5_sources: { available: boolean; truncated: boolean; sources: Source[] } }>(
    "threats", { enabled: isThreats && !permanent && status?.running === true, interval: 6000, revision });
  const readiness = useQuery<{ v5: Dashboard["v5"]; service_probe?: Dashboard["service_probe"] }>(
    "readiness", { enabled: (page.section === "policy" || commitPage) && status?.running === true,
      interval: 12000, revision });
  const blocks = inventory.data?.blocks;
  const sources = inventory.data?.v5_sources;
  const threatList = useMemo(() => threatRows(sources?.sources ?? [], blocks?.entries ?? [],
    permanent ? review.data?.running : undefined, permanent ? review.data?.candidate : undefined),
    [sources, blocks, permanent, review.data]);
  const threatAvailable = Boolean(blocks?.available || sources?.available);
  const threatPartial = threatAvailable && (!blocks?.available || !sources?.available || blocks.truncated || sources.truncated);
  const canWrite = canWriteRole(role);
  const isAdmin = isAdminRole(role);
  const locked = policyLocked(status) || policyLocked(review.data?.status);
  const reviewError = readError ? "The live daemon connection is interrupted." : review.error;
  const reviewAligned = Boolean(status?.instance_id && status.instance_id === review.data?.status?.instance_id);
  const changesLocked = locked || Boolean(reviewError) || review.loading || !reviewAligned;

  const pendingDiffCount = useMemo(() => countPendingDiffs(review.data), [review.data]);
  const hasCandidateDiff = Boolean(
    !readError &&
    status?.running &&
    (review.data
      ? (pendingDiffCount !== null && pendingDiffCount > 0) || review.data.has_changes === true
      : statusCandidateDirty),
  );

  // Deadlines only — ticking is isolated inside TrialCountdownBadge and AccountMenu to avoid 1s App() re-renders
  const pendingConfirm = !readError && status?.pending_confirm === true;
  const serverConfirmRem = pendingConfirm ? Math.max(0, status?.confirm_remaining_s ?? 0) : 0;
  const [confirmDeadlineMs, setConfirmDeadlineMs] = useState<number | null>(null);
  const [sessionDeadline, setSessionDeadline] = useState<number | null>(null);

  useEffect(() => {
    setTrialActive(pendingConfirm);
  }, [pendingConfirm]);

  useEffect(() => {
    if (!pendingConfirm) {
      setConfirmDeadlineMs(null);
      return;
    }
    setConfirmDeadlineMs(Date.now() + serverConfirmRem * 1000);
  }, [pendingConfirm, serverConfirmRem, status?.running_gen]);

  useEffect(() => {
    if (typeof sessionExpiresIn === "number" && Number.isFinite(sessionExpiresIn) && sessionExpiresIn > 0) {
      setSessionDeadline(Date.now() + sessionExpiresIn * 1000);
    } else {
      setSessionDeadline(null);
    }
  }, [sessionExpiresIn]);


  useEffect(() => {
    function updateRoute() {
      if (location.hash === "#workspace") { main.current?.focus(); return; }
      setRoute(currentRoute());
      setDrawerOpen(false);
      if (!document.activeElement?.closest("[role='tablist']")) main.current?.focus({ preventScroll: true });
    }
    const compactMedia = matchMedia("(max-width: 960px)");
    function handleViewportChange() {
      setIsCompactViewport(compactMedia.matches);
      if (!compactMedia.matches) setDrawerOpen(false);
    }
    window.addEventListener("hashchange", updateRoute);
    compactMedia.addEventListener("change", handleViewportChange);
    return () => {
      window.removeEventListener("hashchange", updateRoute);
      compactMedia.removeEventListener("change", handleViewportChange);
    };
  }, []);

  // Listen for window custom event "lapis:open-cli" from CliEquivalent / bridges
  useEffect(() => {
    function handleOpenCli(event: Event) {
      const detail = (event as CustomEvent<OpenWebCliDetail>).detail;
      if (typeof detail?.command !== "string") return;
      setCliPrefill({ command: detail.command, dryRun: detail.dryRun });
      setSshOpen(false);
      setCliFullscreen(false);
      setCliOpen(true);
    }
    window.addEventListener(OPEN_WEB_CLI_EVENT, handleOpenCli);
    return () => window.removeEventListener(OPEN_WEB_CLI_EVENT, handleOpenCli);
  }, []);

  useEffect(() => {
    const media = matchMedia("(min-width: 961px)");
    const updateDock = () => setCanDockRight(media.matches);
    media.addEventListener("change", updateDock);
    return () => media.removeEventListener("change", updateDock);
  }, []);

  function openSsh() {
    setCliOpen(false);
    setCliFullscreen(false);
    setSshMounted(true);
    setSshOpen(true);
  }

  function minimizeSsh() {
    setCliFullscreen(false);
    setSshOpen(false);
  }

  function toggleTerminal() {
    if (browserSsh) {
      if (sshOpen) minimizeSsh();
      else openSsh();
    } else if (!browserSshInfo.loading) {
      setCliOpen(open => !open);
    }
  }

  // Global NOC keyboard shortcuts
  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      // Ctrl+` opens SSH where configured, otherwise toggles the LAPIS drawer.
      if (event.ctrlKey && !event.altKey && !event.metaKey && (event.key === "`" || event.code === "Backquote")) {
        event.preventDefault();
        toggleTerminal();
        return;
      }

      // Esc closes sidebar overlay drawer, Quick Jump modal, Shortcut Help modal, or exits CLI fullscreen / closes Web CLI drawer
      if (event.key === "Escape") {
        if (event.defaultPrevented) return;
        if (!quickJumpOpen && !shortcutsOpen && document.querySelector("dialog[open]")) return;
        if (quickJumpOpen) {
          event.preventDefault();
          setQuickJumpOpen(false);
          return;
        }
        if (shortcutsOpen) {
          event.preventDefault();
          setShortcutsOpen(false);
          return;
        }
        if (isCompactViewport && drawerOpen) {
          event.preventDefault();
          setDrawerOpen(false);
          if (collapseBtnRef.current && collapseBtnRef.current.offsetParent !== null) {
            collapseBtnRef.current.focus();
          } else {
            menuBtnRef.current?.focus();
          }
          return;
        }
        if (sshOpen) {
          event.preventDefault();
          if (cliFullscreen) setCliFullscreen(false);
          else minimizeSsh();
          return;
        }
        if (cliOpen) {
          if (document.querySelector(".cli-tui-viewport")) return;
          event.preventDefault();
          if (cliFullscreen) {
            setCliFullscreen(false);
          } else {
            setCliOpen(false);
          }
          return;
        }
        return;
      }

      if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "k") {
        if (document.querySelector(".cli-tui-viewport")) return;
        if (!quickJumpOpen && document.querySelector("dialog[open]")) return;
        event.preventDefault();
        if (isCompactViewport && drawerOpen) setDrawerOpen(false);
        setQuickJumpOpen(open => !open);
        return;
      }

      if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || isEditableTarget(event.target)) {
        return;
      }
      if (document.querySelector("dialog[open], .cli-tui-viewport")) {
        return;
      }

      const now = Date.now();
      // Chorded g + key navigation (800ms window)
      if (chordPrefixRef.current && now - chordPrefixRef.current <= 800) {
        const targetHash = CHORD_ROUTES[event.key.toLowerCase()];
        chordPrefixRef.current = 0;
        if (targetHash) {
          event.preventDefault();
          location.hash = targetHash;
          return;
        }
      }

      if (event.key === "g" && !event.shiftKey) {
        chordPrefixRef.current = now;
        return;
      }
      chordPrefixRef.current = 0;

      if (event.key === "/") {
        event.preventDefault();
        const candidates = Array.from(document.querySelectorAll<HTMLInputElement>(
          "main .data-table-search-input, main input[type='search']",
        ));
        const pageSearch = candidates.find(el => !el.disabled && el.offsetParent !== null);
        if (pageSearch) {
          pageSearch.focus();
          pageSearch.select();
          return;
        }
        setQuickJumpOpen(true);
        return;
      }

      if (event.key === "?") {
        event.preventDefault();
        setShortcutsOpen(open => !open);
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [cliOpen, cliFullscreen, shortcutsOpen, quickJumpOpen, browserSsh, browserSshInfo.loading, sshOpen, isCompactViewport, drawerOpen]);

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("lapis-workspace-theme", theme); } catch { /* Applies for this session. */ }
  }, [theme]);

  useLayoutEffect(() => {
    document.documentElement.lang = language;
    try { localStorage.setItem("lapis-language", language); } catch { /* Applies for this session. */ }
  }, [language]);

  useEffect(() => { document.title = `LAPIS · ${tr(pageTitle)}`; }, [pageTitle, language]);

  function toggleSidebar() {
    if (isCompactViewport) {
      setDrawerOpen(open => !open);
      return;
    }
    setCollapsed(c => {
      const next = !c;
      try { localStorage.setItem("lapis-sidebar", next ? "collapsed" : "expanded"); } catch { /* Applies for this session. */ }
      return next;
    });
  }

  function toggleNavGroup(key: NavGroupKey) {
    setNavGroups(prev => {
      const next = { ...prev, [key]: !prev[key] };
      try { localStorage.setItem(NAV_GROUPS_KEY, JSON.stringify(next)); } catch { /* Applies for this session. */ }
      return next;
    });
  }

  const toggleCliDock = () => {
    setCliFullscreen(false);
    setCliDock(prev => {
      const next = prev === "right" ? "bottom" : "right";
      try { localStorage.setItem("lapis-cli-dock", next); } catch { /* ignore */ }
      return next;
    });
  };
  const handleResizeCliWidth = (w: number) => {
    setCliPaneWidth(w);
    try { localStorage.setItem("lapis-cli-width", String(Math.round(w))); } catch { /* ignore */ }
  };
  const handleResizeCliHeight = (h: number) => {
    setCliExpanded(false);
    setCliPaneHeight(h);
    try { localStorage.setItem("lapis-cli-height", String(Math.round(h))); } catch { /* ignore */ }
  };

  useLayoutEffect(() => {
    const el = shellRef.current;
    if (!el) return;
    if (terminalOpen) {
      el.style.setProperty("--cli-pane-w", `${cliPaneWidth}px`);
      el.style.setProperty("--cli-pane-h", `${cliPaneHeight}px`);
    } else {
      el.style.removeProperty("--cli-pane-w");
      el.style.removeProperty("--cli-pane-h");
    }
  }, [terminalOpen, cliPaneWidth, cliPaneHeight]);

  return <NotificationProvider roleScope={role || "default"}>
  <SystemAlertSync
    running={status?.running}
    pendingConfirm={pendingConfirm}
    locked={locked || Boolean(status?.candidate_locked) || Boolean(review.data?.status?.candidate_locked)}
    lockOwner={status?.candidate_lock_owner || review.data?.status?.candidate_lock_owner}
    readError={Boolean(readError)}
  />
  <ToastStack cliRightOpen={terminalOpen && cliDock === "right" && !cliFullscreen} />
  <div
    ref={shellRef}
    class="app-shell"
    data-collapsed={isCompactViewport ? !drawerOpen : collapsed}
    data-drawer-open={isCompactViewport && drawerOpen ? "true" : undefined}
    data-cli-open={terminalOpen ? "true" : undefined}
    data-cli-dock={terminalOpen ? cliDock : undefined}
    data-ssh-open={sshOpen || undefined}
    data-cli-fullscreen={terminalOpen && cliFullscreen ? "true" : undefined}
    data-cli-expanded={cliOpen && !cliFullscreen && cliDock === "bottom" && cliExpanded ? "true" : undefined}
  >
    <a href="#workspace" class="skip-link">{tr("Skip to content")}</a>
    <aside id="primary-sidebar" class="sidebar">
      <Sidebar
        activeId={page.id}
        collapsed={isCompactViewport ? !drawerOpen : collapsed}
        groups={navGroups}
        onToggleGroup={toggleNavGroup}
        hasCandidateDiff={hasCandidateDiff}
        pendingDiffCount={pendingDiffCount}
        close={isCompactViewport ? () => setDrawerOpen(false) : undefined}
      />
    </aside>
    {isCompactViewport && drawerOpen && (
      <div class="sidebar-backdrop" aria-hidden="true" onClick={() => setDrawerOpen(false)} />
    )}
    <div class="app-main">
      <Topbar
        page={page}
        snapshot={status && role ? { status, auth_role: role } : null}
        sessionDeadline={sessionDeadline}
        pendingConfirm={pendingConfirm}
        confirmDeadlineMs={confirmDeadlineMs}
        hasCandidateDiff={hasCandidateDiff}
        pendingDiffCount={pendingDiffCount}
        cliOpen={cliOpen}
        browserSsh={browserSsh}
        sshOpen={sshOpen}
        browserSshLoading={browserSshInfo.loading}
        refreshing={manualRefreshing}
        error={readError}
        theme={theme}
        language={language}
        collapsed={collapsed}
        isCompactViewport={isCompactViewport}
        drawerOpen={drawerOpen}
        collapseBtnRef={collapseBtnRef}
        menuBtnRef={menuBtnRef}
        onCollapse={toggleSidebar}
        onOpenQuickJump={() => setQuickJumpOpen(true)}
        onToggleCli={toggleTerminal}
        onToggleShortcuts={() => setShortcutsOpen(open => !open)}
        menu={() => setDrawerOpen(open => !open)}
        onLanguage={() => setLanguage(language === "id" ? "en" : "id")}
        onTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
        onRefresh={handleManualRefresh}
      />
      <main
        id="workspace"
        class="workspace"
        data-layout="wide"
        tabIndex={-1}
        ref={main}
      >
        {daemonOffline && <DaemonOfflineBanner isAdmin={isAdmin} locked={locked} lifecycle={lifecycle} />}
        <ErrorBoundary key={page.id} label={pageTitle}>
          {overview && <CommandCenter data={data} theme={theme} />}
          {isThreats && <ThreatsPage rows={threatList} available={threatAvailable}
            partial={threatPartial} permanentView={permanent} mode={status?.running_mode}
            error={inventory.error || blocks?.error || ""} operator={canWrite} isAdmin={isAdmin} instance={status?.instance_id}
            attached={!readError && !inventory.loading && !inventory.error && status?.attached === true &&
              inventory.data?.instance_id === status.instance_id}
            review={review.data} etag={review.etag} locked={changesLocked} onChange={onChange} />}
          {page.section === "policy" && <PolicyPage route={route.slice(1)} review={review.data} etag={review.etag} loading={review.loading} error={reviewError}
            readAt={review.readAt} engine={!readError ? readiness.data?.v5 : undefined}
            operator={canWrite} isAdmin={isAdmin} locked={locked || !reviewAligned} draft={policyDraft} setDraft={setPolicyDraft} onChange={onChange} />}
          {page.section === "acl" && <AclPage route={route.slice(1)} status={readError ? undefined : status}
            review={review.data} etag={review.etag} operator={canWrite} isAdmin={isAdmin} locked={locked || !reviewAligned}
            revision={revision} onChange={onChange} />}
          {isNetwork && <NetworkPage route={route[0] === "daemon" ? ["daemon", ...route.slice(1)] : route[0] === "kernel" ? [route[1] === "daemon" ? "daemon" : "kernel", ...route.slice(2)] : route.slice(1)} interfaces={interfaces.data?.interfaces ?? []}
            error={interfaces.error || interfaces.data?.error || ""} readAt={interfaces.readAt} inventoryLoading={interfaces.loading}
            status={readError ? undefined : status} operator={canWrite} isAdmin={isAdmin} locked={locked} revision={revision}
            onChange={onChange} lifecycle={lifecycle} />}
          {journal && <OperationJournal revision={revision} />}
          {commitPage && <CommitPage review={review.data} etag={review.etag} status={status} statusStartedAt={shell.startedAt} statusReceivedAt={shell.receivedAt}
            loading={review.loading} error={reviewError} statusError={readError}
            readAt={review.readAt} reviewStartedAt={review.startedAt}
            reviewReceivedAt={review.receivedAt}
            serviceProbe={readiness.data?.service_probe} operator={canWrite} isAdmin={isAdmin} onChange={onChange} />}
          {page.section === "latency" && <LatencyPanel refreshKey={revision} instance={status?.instance_id ?? ""} canWrite={canWrite} onChange={onChange} />}
          {page.section === "history" && <HistoryPage theme={theme} revision={revision} />}
        </ErrorBoundary>
      </main>

    </div>
    {quickJumpOpen && <QuickJumpModal activeId={page.id} onClose={() => setQuickJumpOpen(false)} />}
    {shortcutsOpen && <ShortcutHelpModal onClose={() => setShortcutsOpen(false)} browserSsh={browserSsh} />}
    {browserSsh && sshMounted && (
      <SshTerminalPane
        open={sshOpen}
        url={sshUrl}
        network={browserSshInfo.data?.network ?? "local"}
        dock={cliDock}
        onToggleDock={canDockRight ? toggleCliDock : undefined}
        onResize={cliDock === "right" ? handleResizeCliWidth : handleResizeCliHeight}
        fullscreen={cliFullscreen}
        onToggleFullscreen={() => setCliFullscreen(value => !value)}
        onMinimize={minimizeSsh}
        onClose={() => { minimizeSsh(); setSshMounted(false); }}
      />
    )}
    <CliConsoleDrawer
      open={cliOpen}
      onOpenBrowserSsh={browserSsh ? openSsh : undefined}
      onClose={() => { setCliFullscreen(false); setCliOpen(false); }}
      role={role ?? "observer"}
      onStateChanged={onChange}
      prefill={cliPrefill}
      dock={cliDock}
      onToggleDock={canDockRight ? toggleCliDock : undefined}
      paneWidth={cliPaneWidth}
      paneHeight={cliPaneHeight}
      onResizeWidth={handleResizeCliWidth}
      onResizeHeight={handleResizeCliHeight}
      fullscreen={cliFullscreen}
      onToggleFullscreen={() => setCliFullscreen(v => !v)}
      onExitFullscreen={() => setCliFullscreen(false)}
      expanded={cliExpanded}
      onToggleExpand={() => setCliExpanded(v => !v)}
      daemonOffline={daemonOffline}
    />
  </div>
  </NotificationProvider>;
}

const root = document.getElementById("app");
if (root) {
  root.replaceChildren();
  render(<App />, root);
}
