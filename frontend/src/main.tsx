import { render } from "preact";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import {
  GitCommitHorizontal, Globe2, History, LayoutDashboard, LogOut, Menu, Moon, Network, PanelLeftClose, PanelLeftOpen,
  Radar, RefreshCw, Shield, SlidersHorizontal, Sun,
} from "lucide-preact";
import { request, signOut, useQuery, type Interface, type Source } from "./api";
import { CommandCenter } from "./command-center";
import { CommitPage, policyLocked } from "./commit";
import { useDaemonLifecycle } from "./daemon";
import { useDashboard, type Dashboard, type Review, type ShellStatus } from "./dashboard";
import { OperationJournal } from "./operation-journal";
import { savedLanguage, setLanguageContext, tr, type Language } from "./language";
import { HistoryPage } from "./history";
import { NetworkPage } from "./network";
import { PolicyPage, type PolicyDraft } from "./policy";
import { threatRows } from "./threat-data";
import { ThreatsPage } from "./threats";
import { Badge, Modal, Notice, useOperation } from "./ui";
import "uplot/dist/uPlot.min.css";
import "./style.css";

const navigation = [
  { label: "Operations", pages: [
    { id: "command-center", label: "Command Center", icon: LayoutDashboard },
    { id: "threats", label: "Threats", icon: Radar },
    { id: "history", label: "History", icon: History },
  ] },
  { label: "Configuration", pages: [
    { id: "policy", label: "Policy & ML", icon: SlidersHorizontal },
    { id: "network", label: "Network", icon: Network },
  ] },
  { label: "Changes", pages: [{ id: "commit", label: "Commit", icon: GitCommitHorizontal }] },
] as const;
const pages = navigation.flatMap(group => [...group.pages]);
const currentRoute = () => location.hash.slice(1).split("?")[0].split("/");
const findPage = (id: string) => pages.find(item => item.id === id) ?? pages[0];

function Sidebar({ page, close }: { page: string; close?: () => void }) {
  return <div class="sidebar-body">
    <a href="#command-center" class="brand" aria-label="LAPIS Command Center" onClick={close}>
      <span class="brand-icon"><svg viewBox="0 0 32 32" width={30} height={30} fill="none" aria-hidden="true">
        <polygon points="16,2 28,8 28,18 16,30 4,18 4,8" fill="#0066b2" />
        <polygon points="10,19 7.5,16.5 7.5,16 17.3,6.2 21,8" fill="#ffffff" />
        <polygon points="24.5,13 14.2,23.2 11.5,20.5 23,9 24.5,9.8" fill="#38bdf8" />
      </svg></span>
      <span><strong>LAPIS</strong><small>{tr("Edge protection")}</small></span>
    </a>
    <nav class="navigation" aria-label={tr("Console")}>
      {navigation.map(group => <section key={tr(group.label)}>
        <h2>{tr(group.label)}</h2>
        {group.pages.map(({ id, label, icon: Icon }) => <a href={`#${id}`} key={id}
          aria-current={id === page ? "page" : undefined} aria-label={tr(label)} title={tr(label)} onClick={close}>
          <Icon size={17} strokeWidth={1.7} aria-hidden="true" /><span>{tr(label)}</span>
        </a>)}
      </section>)}
    </nav>
  </div>;
}

function Topbar({ page, snapshot, refreshing, error, language, theme, collapsed, menu, onCollapse, onTheme, onLanguage, onRefresh }: {
  page: string; snapshot: ShellStatus | null; refreshing: boolean; error: boolean; language: Language; theme: string;
  collapsed: boolean; menu: () => void; onCollapse: () => void; onTheme: () => void;
  onLanguage: () => void; onRefresh: () => void;
}) {
  const logout = useOperation();
  const modeChange = useOperation(onRefresh);
  const status = snapshot?.status;
  const mode = status?.available && !error ? status.running_mode : undefined;
  const canSwitch = snapshot?.auth_role === "operator" && status?.mode_switch === "1" && status.attached &&
    Boolean(status.instance_id && status.candidate_generation) && !error && !policyLocked(status) && !modeChange.busy;
  const SideIcon = collapsed ? PanelLeftOpen : PanelLeftClose;
  const SideAction = collapsed ? "Expand sidebar" : "Collapse sidebar";
  const ThemeIcon = theme === "light" ? Moon : Sun;
  const themeAction = theme === "light" ? "Use dark theme" : "Use light theme";

  return <header class="topbar">
    <div class="topbar-left">
      <button type="button" class="icon-button menu-toggle" aria-label={tr("Open navigation")} aria-haspopup="dialog" onClick={menu}><Menu size={20} /></button>
      <button type="button" class="icon-button collapse-toggle" aria-expanded={!collapsed} aria-label={tr(SideAction)} title={tr(SideAction)} onClick={onCollapse}><SideIcon size={16} /></button>
      <h1>{tr(page)}</h1>
    </div>
    <div class="topbar-actions">
      {snapshot?.auth_role === "observer" && <span class="observer-pill"><Badge>{tr("Observer")}</Badge></span>}
      <div class="mode-switch" role="group" aria-label={tr("Protection mode")} aria-busy={modeChange.busy}>
        {(["observe", "enforce"] as const).map(option => <button key={option} type="button" class="mode-pill"
          aria-pressed={mode === option} disabled={!canSwitch || mode === option}
          onClick={() => void modeChange.run(() => request("mode", {
            instance: status?.instance_id, body: { mode: option, generation: status?.candidate_generation },
          }), option === "observe" ? "Observe mode active." : "Enforce mode active.")}>{tr(option === "observe" ? "Observe" : "Enforce")}</button>)}
      </div>
      <button type="button" class="icon-button language-switch" title={tr("Switch language")} aria-label={tr("Switch language")} onClick={onLanguage}>
        <Globe2 size={15} /><span>{language.toUpperCase()}</span>
      </button>
      <button type="button" class="icon-button" title={tr("Refresh")} aria-label={tr("Refresh")} onClick={onRefresh}>
        <RefreshCw size={16} class={refreshing ? "refreshing" : ""} />
      </button>
      <button type="button" class="icon-button" title={tr(themeAction)} aria-label={tr(themeAction)} onClick={onTheme}><ThemeIcon size={17} /></button>
      <button type="button" class="icon-button sign-out" title={tr("Sign out")} aria-label={tr("Sign out")} disabled={logout.busy}
        onClick={() => { void logout.run(signOut).then(result => { if (result) location.replace("/"); }); }}>
        <LogOut size={16} /><span>{tr("Sign out")}</span>
      </button>
    </div>
    {(logout.notice || modeChange.notice) && <div class="topbar-notice"><Notice notice={logout.notice || modeChange.notice} /></div>}
  </header>;
}

function readTheme() {
  try { return localStorage.getItem("lapis-workspace-theme") === "dark" ? "dark" : "light"; }
  catch { return "light"; }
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
  const [revision, setRevision] = useState(0);
  const [policyDraft, setPolicyDraft] = useState<PolicyDraft>({ generation: "", edits: {} });
  const [menuOpen, setMenuOpen] = useState(false);
  const main = useRef<HTMLElement>(null);
  const page = findPage(route[0]);
  const overview = page.id === "command-center";
  const journal = page.id === "commit" && route[1] === "operations";
  const permanent = page.id === "threats" && route[1] === "permanent";
  const data = useDashboard(overview, revision);
  const shell = useQuery<ShellStatus>("v2/status", { enabled: !overview,
    interval: page.id === "history" ? 0 : page.id === "commit" ? 2000 : 5000, revision });
  const status = overview ? data.status : shell.data?.status;
  const role = overview ? data.role : shell.data?.auth_role;
  const readError = overview ? data.error : Boolean(shell.error);
  const onChange = () => setRevision(previous => previous + 1);
  const lifecycle = useDaemonLifecycle(page.id === "network", onChange);

  const activeReview = page.id === "policy" || page.id === "commit" && !journal || permanent;
  const canReview = activeReview && status?.running === true && !lifecycle.action;
  const review = useQuery<Review>("review", { enabled: canReview, interval: page.id === "commit" ? 4000 : 12000, revision });
  const interfaces = useQuery<{ ok: boolean; error?: string; interfaces: Interface[] }>("interfaces", {
    enabled: page.id === "network", interval: 12000, revision, partial: true,
  });
  const inventory = useQuery<{ instance_id?: string; blocks: Dashboard["blocks"]; v5_sources: { available: boolean; truncated: boolean; sources: Source[] } }>(
    "v2/threats", { enabled: page.id === "threats" && !permanent && status?.running === true, interval: 6000, revision });
  const readiness = useQuery<{ v5: Dashboard["v5"]; service_probe?: Dashboard["service_probe"] }>(
    "v2/readiness", { enabled: (page.id === "policy" || page.id === "commit" && !journal) && status?.running === true,
      interval: 12000, revision });
  const blocks = inventory.data?.blocks;
  const sources = inventory.data?.v5_sources;
  const threatList = useMemo(() => threatRows(sources?.sources ?? [], blocks?.entries ?? [],
    permanent ? review.data?.running : undefined, permanent ? review.data?.candidate : undefined),
    [sources, blocks, permanent, review.data]);
  const threatAvailable = Boolean(blocks?.available || sources?.available);
  const threatPartial = threatAvailable && (!blocks?.available || !sources?.available || blocks.truncated || sources.truncated);
  const operator = role === "operator";
  const locked = policyLocked(status) || policyLocked(review.data?.status);
  const reviewError = readError ? "The live daemon connection is interrupted." : review.error;
  const reviewAligned = Boolean(status?.instance_id && status.instance_id === review.data?.status?.instance_id);
  const changesLocked = locked || Boolean(reviewError) || review.loading || !reviewAligned;
  useEffect(() => {
    function updateRoute() {
      if (location.hash === "#workspace") { main.current?.focus(); return; }
      setRoute(currentRoute());
      main.current?.focus({ preventScroll: true });
    }
    const desktop = matchMedia("(min-width: 781px)");
    function closeMenu() { if (desktop.matches) setMenuOpen(false); }
    window.addEventListener("hashchange", updateRoute);
    desktop.addEventListener("change", closeMenu);
    return () => {
      window.removeEventListener("hashchange", updateRoute);
      desktop.removeEventListener("change", closeMenu);
    };
  }, []);

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("lapis-workspace-theme", theme); } catch { /* Applies for this session. */ }
  }, [theme]);

  useLayoutEffect(() => {
    document.documentElement.lang = language;
    try { localStorage.setItem("lapis-language", language); } catch { /* Applies for this session. */ }
  }, [language]);

  useEffect(() => { document.title = `LAPIS · ${tr(page.label)}`; }, [page.label, language]);

  function toggleSidebar() {
    setCollapsed(!collapsed);
    try { localStorage.setItem("lapis-sidebar", collapsed ? "expanded" : "collapsed"); } catch { /* Applies for this session. */ }
  }

  return <div class="app-shell" data-collapsed={collapsed}>
    <a href="#workspace" class="skip-link">{tr("Skip to content")}</a>
    <aside class="sidebar"><Sidebar page={page.id} /></aside>
    {menuOpen && <Modal title={tr("Console navigation")} drawer onClose={() => setMenuOpen(false)}>
      <div class="mobile-sidebar"><Sidebar page={page.id} close={() => setMenuOpen(false)} /></div>
    </Modal>}
    <div class="app-main">
      <Topbar page={page.label} snapshot={status && role ? { status, auth_role: role } : null}
        refreshing={overview ? data.refreshing : shell.loading} error={readError} theme={theme} language={language}
        collapsed={collapsed} onCollapse={toggleSidebar} menu={() => setMenuOpen(true)}
        onLanguage={() => setLanguage(language === "id" ? "en" : "id")}
        onTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
        onRefresh={onChange} />
      <main id="workspace" class="workspace" tabIndex={-1} ref={main}>
        {overview && <CommandCenter data={data} theme={theme} />}
        {page.id === "threats" && <ThreatsPage rows={threatList} available={threatAvailable}
          partial={threatPartial} permanentView={permanent} mode={status?.running_mode}
          error={inventory.error || blocks?.error || ""} operator={operator} instance={status?.instance_id}
          attached={!readError && !inventory.loading && !inventory.error && status?.attached === true &&
            inventory.data?.instance_id === status.instance_id}
          review={review.data} locked={changesLocked} onChange={onChange} />}
        {page.id === "policy" && <PolicyPage route={route.slice(1)} review={review.data} loading={review.loading} error={reviewError}
          readAt={review.readAt} engine={!readError ? readiness.data?.v5 : undefined}
          operator={operator} locked={locked || !reviewAligned} draft={policyDraft} setDraft={setPolicyDraft} onChange={onChange} />}
        {page.id === "network" && <NetworkPage route={route.slice(1)} interfaces={interfaces.data?.interfaces ?? []}
          error={interfaces.error || interfaces.data?.error || ""} readAt={interfaces.readAt} inventoryLoading={interfaces.loading}
          status={readError ? undefined : status} operator={operator} locked={locked} onChange={onChange} lifecycle={lifecycle} />}
        {page.id === "commit" && (journal ? <OperationJournal revision={revision} /> :
          <CommitPage review={review.data} status={status} statusStartedAt={shell.startedAt} statusReceivedAt={shell.receivedAt}
            loading={review.loading} error={reviewError} statusError={readError}
            readAt={review.readAt} reviewStartedAt={review.startedAt}
            reviewReceivedAt={review.receivedAt}
            serviceProbe={readiness.data?.service_probe} operator={operator} onChange={onChange} />)}
        {page.id === "history" && <HistoryPage theme={theme} revision={revision} />}
      </main>
    </div>
  </div>;
}

const root = document.getElementById("app");
if (root) {
  root.replaceChildren();
  render(<App />, root);
}
