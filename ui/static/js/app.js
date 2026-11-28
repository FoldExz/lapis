import {
  VALID_PAGES, BLOCK_PROTOCOLS, REFL_SERVICES, modeLabels, pages, state, ui,
  esc, toast, api, stageCommands, confirmModal, closeModal, closeDrawer,
  refreshReviewSummary, applyTheme, toggleTheme, updateChrome, setNavCollapsed, toggleNavCollapsed, closeMobileNav,
} from "./core.js";
import {
  acceptSnapshot, markSnapshotUnavailable, updateOverviewChart, updateHistoryFrame, loadNativeHistory,
} from "./charts.js";
import { updateDashboard, updateAttachMode } from "./pages-monitor.js";
import {
  formCommands, permilleHint, updateDrawerCounter,
  openProtocolDrawer, renderAllowRow, renderReflRow,
  openGatesDrawer, openZonesDrawer, openExceptionsDrawer, openReflectionDrawer,
  openTimersDrawer, openScalingDrawer, openSpecialBucketsDrawer, renderPolicy,
} from "./policy.js";
import {
  openBlockDrawer, renderAclRows, updateAcl, renderGroupedDiffTable,
  openDiffDrawer, openRevisionDrawer, updateCommitPending, runValidateAction, showConfirmProbe,
} from "./acl-commit.js";

ui.navTo = navTo;
ui.refresh = refresh;
try {
  const saved = localStorage.getItem("lapis_theme");
  applyTheme(saved === "light" || saved === "dark" ? saved : "dark");
} catch (_) { applyTheme("dark"); }
try { setNavCollapsed(localStorage.getItem("lapis_nav") === "collapsed"); } catch (_) {}

/* Command Palette (Ctrl+K) */
const PALETTE_ITEMS = [
  {label:"Overview",             cat:"page",   run:() => navTo("dashboard")},
  {label:"History",              cat:"page",   run:() => navTo("history")},
  {label:"DDoS policy",          cat:"page",   run:() => navTo("config")},
  {label:"Services & exceptions", cat:"page",  run:() => { ui.policyView = "services"; navTo("config"); }},
  {label:"Blocklist",            cat:"page",   run:() => navTo("acl")},
  {label:"Interfaces",           cat:"page",   run:() => navTo("interfaces")},
  {label:"Commit",               cat:"page",   run:() => navTo("commit")},
  {label:"Operator guide",       cat:"page",   run:() => navTo("guide")},
  {label:"Inspect candidate diff", cat:"action", run:() => openDiffDrawer()},
  {label:"Block a source",       cat:"action", run:() => navTo("acl")},
  {label:"Validate candidate",   cat:"action", run:() => runValidateAction()},
  {label:"Toggle theme",         cat:"ui",     run:() => toggleTheme()},
  {label:"Sign out",             cat:"auth",   run:async () => { await api("POST","/api/logout",{}); window.location.replace("/"); }},
];

function openPalette(){
  const dlg = document.getElementById("palette-dialog");
  const inp = document.getElementById("pal-input");
  inp.value = "";
  renderPalette("");
  dlg.showModal();
  inp.focus();
}
function renderPalette(q){
  const term = q.trim().toLowerCase();
  const list = document.getElementById("pal-list");
  const hits = PALETTE_ITEMS.filter(it => !term || it.label.toLowerCase().includes(term) || it.cat.includes(term));
  list.innerHTML = hits.map(it =>
    `<button type="button" class="pal-item" data-pal-idx="${PALETTE_ITEMS.indexOf(it)}" role="option">
      <span>${esc(it.label)}</span><span class="pal-cat">${esc(it.cat)}</span>
    </button>`
  ).join("") || '<div class="empty pad-16">No matches</div>';
}
document.getElementById("palette-dialog").addEventListener("click", e => {
  const dlg = e.currentTarget;
  if(e.target !== dlg) return;
  const bounds = dlg.getBoundingClientRect();
  if(e.clientX < bounds.left || e.clientX >= bounds.right ||
     e.clientY < bounds.top || e.clientY >= bounds.bottom) dlg.close();
});
document.getElementById("pal-input").addEventListener("input", e => renderPalette(e.target.value));
document.getElementById("pal-list").addEventListener("click", e => {
  const btn = e.target.closest("[data-pal-idx]");
  if(!btn) return;
  const it = PALETTE_ITEMS[parseInt(btn.dataset.palIdx, 10)];
  document.getElementById("palette-dialog").close();
  if(it) ui.canLeaveDraft().then(ok => { if(ok) it.run(); });
});
document.addEventListener("keydown", e => {
  if(e.key === "Escape" && !document.querySelector("dialog[open]") &&
     document.getElementById("sidebar").classList.contains("open")){
    e.preventDefault();
    closeMobileNav(true);
    return;
  }
  if(e.key === "Escape") closeMobileNav();
  if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b" && !e.target.closest("input,textarea,select,[contenteditable]")
     && window.matchMedia("(min-width:861px)").matches && !document.querySelector("dialog[open]")){
    e.preventDefault();
    toggleNavCollapsed();
    return;
  }
  if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k"){
    e.preventDefault();
    const dlg = document.getElementById("palette-dialog");
    if(dlg.open) dlg.close();
    else openPalette();
  }
});



function navTo(page, updateHash=true){
  if(!VALID_PAGES.has(page)) page = "dashboard";
  if(page === "services"){
    ui.policyView = "services";
    page = "config";
  }
  ui.currentPage = page;
  document.getElementById("top-path").hidden = page === "dashboard";
  ui.navGen++;
  if(ui.activeAbort){ ui.activeAbort.abort(); ui.activeAbort = null; }
  if(ui.cdTimer){ clearInterval(ui.cdTimer); ui.cdTimer = null; }
  closeMobileNav();
  closeDrawer();

  if(updateHash && window.location.hash !== `#${page}`){
    history.pushState(null, "", `#${page}`);
  }
  document.querySelectorAll(".nav-btn[data-page]").forEach(btn => {
    if(btn.dataset.page === page) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  const crumb = document.getElementById("top-crumb");
  const crumbSrc = document.querySelector(`.nav-btn[data-page="${page}"] span`);
  if(crumb && crumbSrc) crumb.textContent = crumbSrc.textContent;

  document.getElementById("content").scrollTop = 0;
  const content = document.getElementById("page-content");
  content.innerHTML = '<div class="empty" aria-busy="true"><span class="spinner" aria-label="Loading"></span></div>';
  ui.activeAbort = new AbortController();
  pages[page](ui.navGen, ui.activeAbort.signal);
}

window.addEventListener("hashchange", async () => {
  const page = window.location.hash.replace(/^#/, "");
  const next = VALID_PAGES.has(page) ? page : "dashboard";
  if(next === ui.currentPage) return;
  if(await ui.canLeaveDraft()) navTo(next, false);
  else history.replaceState(null, "", `#${ui.currentPage}`);
});

async function refresh(){
  if(ui.refreshBusy || ui.currentPage === "interfaces") return;
  ui.refreshBusy = true;
  const page = ui.currentPage;
  const gen  = ui.navGen;
  try{
    const snap = await api("GET", "/api/snapshot");
    if(gen !== ui.navGen || snap.aborted) return;
    if(!snap.ok || !snap.status){
      markSnapshotUnavailable(snap.error);
      if(page === "dashboard") updateDashboard();
      else if(page === "config") ui.updatePolicyLiveCells();
      else if(page === "commit") updateCommitPending(null);
      return;
    }
    acceptSnapshot(snap);

    if(snap.status?.running && Date.now() - state.reviewFetchedAt > 10000){
      refreshReviewSummary(false);
    }

    if(page === "dashboard")   updateDashboard();
    else if(page === "config") ui.updatePolicyLiveCells();
    else if(page === "acl")    await updateAcl(state.status, gen);
    else if(page === "commit") updateCommitPending(state.status);
  } finally {
    ui.refreshBusy = false;
  }
}

document.addEventListener("visibilitychange", () => {
  if(!document.hidden) refresh();
});
document.querySelector(".skip-link").addEventListener("click", event => {
  event.preventDefault();
  document.getElementById("content").focus();
});


/* ═══════════════════════════════════════════════════════════════════════════
 * Event Delegation (Strict CSP3 — zero inline handlers)
 * ═══════════════════════════════════════════════════════════════════════════ */
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-action]");
  if(!el) return;
  const act = el.dataset.action;

  if(act === "nav"){
    if(await ui.canLeaveDraft()){
      navTo(el.dataset.page);
      document.getElementById("content").focus({preventScroll:true});
    }
  } else if(act === "source-exceptions"){
    ui.showSourceExceptions = true;
    navTo("config");
  } else if(act === "policy-view"){
    ui.policyView = el.dataset.view || "matrix";
    renderPolicy();
    document.querySelector(`[data-action="policy-view"][aria-selected="true"]`)?.focus();
  } else if(act === "edit-protocol"){
    openProtocolDrawer(el.dataset.cls);
  } else if(act === "dash-tune-proto"){
    ui.openProtoAfterNav = el.dataset.cls;
    navTo("config");
  } else if(act === "acl-class-filter"){
    state.aclClassFilter = el.dataset.cls || "all";
    renderAclRows();
  } else if(act === "commit-secs-preset"){
    const inp = document.getElementById("commit-secs");
    if(inp) inp.value = el.dataset.secs;
  } else if(act === "blk-ttl-preset"){
    const inp = document.getElementById("blk-ttl");
    if(inp) inp.value = el.dataset.ttl;
  } else if(act === "hist-range"){
    ui.historyRange = el.dataset.range || "15m";
    document.querySelectorAll('[data-action="hist-range"]').forEach(b => {
      b.setAttribute("aria-pressed", String(b.dataset.range === ui.historyRange));
    });
    updateHistoryFrame();
    if(document.getElementById("hist-native-body")) await loadNativeHistory(ui.navGen, ui.activeAbort?.signal);
  } else if(act === "hist-source"){
    ui.historyMode = el.dataset.src || "native";
    navTo("history", false);
  } else if(act === "hist-reload"){
    if(document.getElementById("grafana-frame")) updateHistoryFrame(true);
    else await loadNativeHistory(ui.navGen, ui.activeAbort?.signal);
  } else if(act === "edit-gates"){
    openGatesDrawer();
  } else if(act === "edit-zones"){
    openZonesDrawer();
  } else if(act === "edit-exceptions"){
    openExceptionsDrawer();
  } else if(act === "edit-reflection"){
    openReflectionDrawer();
  } else if(act === "edit-timers"){
    openTimersDrawer();
  } else if(act === "edit-scaling"){
    openScalingDrawer();
  } else if(act === "edit-special-buckets"){
    openSpecialBucketsDrawer();
  } else if(act === "dyn-add-allow"){
    const list = document.getElementById("allow-editor");
    const cap = Number(list?.dataset.capacity || 0);
    if(list && list.querySelectorAll(".dyn-row").length < cap){
      list.querySelector(".dyn-empty")?.insertAdjacentHTML("beforebegin", renderAllowRow("", ""));
      const rows = list.querySelectorAll(".dyn-row");
      rows[rows.length - 1]?.querySelector("input")?.focus();
      updateDrawerCounter(list.closest("form"));
    }
  } else if(act === "dyn-add-refl"){
    const list = document.getElementById("refl-editor");
    const cap = Number(list?.dataset.capacity || 0);
    if(list && list.querySelectorAll(".dyn-row").length < cap){
      list.querySelector(".dyn-empty")?.insertAdjacentHTML("beforebegin", renderReflRow(""));
      const rows = list.querySelectorAll(".dyn-row");
      rows[rows.length - 1]?.querySelector("input")?.focus();
      updateDrawerCounter(list.closest("form"));
    }
  } else if(act === "dyn-remove"){
    const row = el.closest(".dyn-row");
    const form = el.closest("form");
    if(row && form){
      row.remove();
      updateDrawerCounter(form);
    }
  } else if(act === "inspect-revision"){
    await openRevisionDrawer(el.dataset.rev);
  } else if(act === "compare-revisions"){
    const rev = el.dataset.rev || state.review?.running?.revision;
    if(rev) await openRevisionDrawer(rev);
  } else if(act === "delete-revision"){
    const revision = el.dataset.rev;
    const generation = el.closest("#revision-history")?.dataset.generation;
    if(!revision || !generation || el.disabled) return;
    if(!await confirmModal(
      `Delete revision ${revision}?`,
      "This permanently removes the saved snapshot. It will no longer be available to load or compare.",
      "Delete revision"
    )) return;
    el.disabled = true;
    const result = await api("POST", "/api/revision-delete", {revision, generation});
    if(result.ok){
      toast(`Revision ${revision} deleted`, "ok");
      if(ui.currentPage === "commit") navTo("commit", false);
    } else {
      el.disabled = false;
      toast(result.error || result.data || "Could not delete the revision", "err", 6000);
    }
  } else if(act === "restore-revision"){
    const rev = el.dataset.rev;
    if(!rev || el.disabled) return;
    if(state.diffCount > 0 && !await confirmModal(
      "Replace candidate draft?",
      `Loading revision ${rev} will overwrite uncommitted edits currently in the candidate.`,
      `Load revision ${rev}`
    )) return;
    el.disabled = true;
    const gen = state.config?.generation || state.review?.candidate?.generation;
    const r = await stageCommands([`SET restore ${rev}`], gen);
    if(r.ok){
      await refreshReviewSummary();
      closeDrawer();
      toast(`Revision ${rev} loaded into candidate — review changes and apply when ready`, "ok", 5000);
      navTo("commit", false);
    } else {
      el.disabled = false;
      toast(r.error || r.data || `Could not load revision ${rev}`, "err", 6000);
    }
  } else if(act === "open-diff-drawer"){
    await openDiffDrawer();
  } else if(act === "close-drawer"){
    if(await ui.canLeaveDraft()) closeDrawer();
  } else if(act === "drawer-validate"){
    await runValidateAction("drawer-val-status");
  } else if(act === "drawer-go-commit"){
    closeDrawer();
    navTo("commit");
  } else if(act === "drawer-discard"){
    if(!await confirmModal("Discard candidate draft?", "All uncommitted candidate edits will revert to the running configuration.", "Discard draft")) return;
    const r = await api("POST", "/api/discard", {generation: el.dataset.generation});
    toast(r.ok ? "Candidate edits discarded" : `Failed: ${r.raw || r.error}`, r.ok ? "ok" : "err");
    if(r.ok){
      await refreshReviewSummary();
      closeDrawer();
      if(ui.currentPage === "config") renderPolicy();
      else if(ui.currentPage === "commit" || ui.currentPage === "services") navTo(ui.currentPage, false);
    }
  } else if(act === "open-block"){
    const gen = ui.navGen;
    el.disabled = true;
    const st = await api("GET", "/api/status", null, ui.activeAbort?.signal);
    const cfg = st.block_policy === "1" ? await api("GET", "/api/config", null, ui.activeAbort?.signal) : {};
    el.disabled = false;
    if(gen !== ui.navGen || st.aborted) return;
    if(!st.running || !st.attached || st.ingress_blocks !== "1"){
      const message = !st.running ? "Connect the WebUI to the LAPIS daemon" :
        st.ingress_blocks !== "1" ? "Update the daemon and XDP object to use ingress blocks" :
        "Attach XDP to the Outside and Inside interfaces";
      toast(message, "err", 7000);
      return;
    }
    openBlockDrawer(st, cfg.generation);
  } else if(act === "quick-ttl"){
    const inp = document.getElementById("qblk-ttl");
    if(inp) inp.value = el.dataset.ttl;
  } else if(act === "quick-mode"){
    const targetMode = el.dataset.mode;
    if(!state.config || (state.status?.pending_confirm || state.status?.commit_preparing) || state.config.mode === targetMode) return;
    el.disabled = true;
    const r = await stageCommands([`SET mode ${targetMode}`], state.config.generation);
    if(r.ok){
      await refreshReviewSummary();
      toast(`Staged ${modeLabels[targetMode]} mode. Open Commit to apply it.`, "ok", 5000);
      if(ui.currentPage === "config") renderPolicy();
    } else {
      toast(r.error || r.data || "Failed to stage mode", "err", 6000);
      el.disabled = false;
    }
  } else if(act === "stage-strict"){
    if(!state.config || state.status?.pending_confirm) return;
    const f = state.config.flags_parsed || {};
    const cmds = [];
    if(state.config.mode !== "enforce") cmds.push("SET mode enforce");
    if(!f.challenge) cmds.push("SET flag challenge 1");
    if(!f.udp_default_drop) cmds.push("SET flag udp-defdrop 1");
    if(!f.unsupported_drop) cmds.push("SET flag drop-unsup 1");
    if(!cmds.length){
      toast("Strict mitigation settings are already staged in candidate.", "info");
      await openDiffDrawer();
      return;
    }
    el.disabled = true;
    const r = await stageCommands(cmds, state.config.generation);
    if(r.ok){
      await refreshReviewSummary();
      toast(`Staged ${cmds.length} strict mitigation setting${cmds.length === 1 ? "" : "s"} to candidate.`, "ok", 5000);
      if(ui.currentPage === "config") renderPolicy();
      await openDiffDrawer();
    } else {
      toast(r.error || r.data || "Failed to stage strict mitigation", "err", 6000);
      el.disabled = false;
    }
  } else if(act === "open-nav"){
    document.getElementById("sidebar").classList.add("open");
    document.getElementById("backdrop").classList.add("open");
    el.setAttribute("aria-expanded", "true");
    document.getElementById("main-wrap").inert = true;
    document.querySelector(".nav-close").focus();
  } else if(act === "close-nav") closeMobileNav(true);
  else if(act === "toggle-sidebar") toggleNavCollapsed();
  else if(act === "open-palette") openPalette();
  else if(act === "toggle-theme") toggleTheme();
  else if(act === "logout"){
    await api("POST", "/api/logout", {});
    window.location.replace("/");
  } else if(act === "dlg-cancel") closeModal(false);
  else if(act === "dlg-confirm") closeModal(true);
  else if(act === "focus-class"){
    ui.focusedClass = el.dataset.cls;
    document.querySelectorAll("#chart-tabs .tab-btn").forEach(b => {
      b.setAttribute("aria-pressed", String(b.dataset.cls === ui.focusedClass));
    });
    updateOverviewChart();
  } else if(act === "attach"){
    const isHost = state.status?.topology === "host";
    const out = document.getElementById("att-out").value;
    const inn = isHost ? "" : document.getElementById("att-in").value;
    const mode = document.getElementById("att-mode").value;
    if(isHost){
      if(!out){ toast("Choose an interface.", "err"); return; }
      if(!await confirmModal("Attach XDP?", `Host interface: ${out}. XDP mode: ${mode}. Check that the management interface remains reachable.`, "Attach XDP")) return;
    } else {
      if(!out || !inn || out === inn){ toast("Choose two different interfaces.", "err"); return; }
      if(!await confirmModal("Attach XDP?", `Outside: ${out}. Inside: ${inn}. XDP mode: ${mode}. Check that the management interface remains reachable.`, "Attach XDP")) return;
    }
    el.disabled = true;
    const gen = ui.navGen;
    const payload = isHost ? {out, mode, topology: "host"} : {out, in: inn, mode};
    const r = await api("POST", "/api/attach", payload);
    if(gen !== ui.navGen) return;
    if(r.ok){
      const okMsg = isHost ? `Attached ${out} (Host)` : `Attached ${out} → ${inn}`;
      toast(r.native_fallback ? "Attached. Auto used Generic where Native was unavailable." : okMsg,
            r.native_fallback ? "info" : "ok", 6000);
      navTo("interfaces", false);
    } else {
      toast(r.data || r.error || "XDP attach failed", "err", 7000);
      if(mode !== "generic"){
        const inventory = await api("GET", "/api/interfaces");
        if(gen !== ui.navGen) return;
        if(inventory.ok) state.ifaces = inventory.interfaces;
      }
      updateAttachMode();
    }
  } else if(act === "detach"){
    const ok = await confirmModal(
      "Detach XDP data plane",
      "Detaching stops the LAPIS timer and removes XDP hooks from both interfaces. Traffic passes without LAPIS inspection until re-attached.",
      "Detach"
    );
    if(!ok) return;
    const r = await api("POST", "/api/detach", {});
    toast(r.ok ? "XDP detached" : `Failed: ${r.raw || r.error}`, r.ok ? "ok" : "err");
    if(r.ok) navTo("interfaces", false);
  } else if(act === "edit-service"){
    document.getElementById("svc-port").value = el.dataset.port;
    const role = document.getElementById("svc-role");
    role.value = el.dataset.role;
    role.focus();
  } else if(act === "del-service" || act === "restore-service"){
    const {ip, port, proto, role} = el.dataset;
    const command = act === "del-service" ? `SET service delete ${ip} ${port} ${proto}` : `SET service add ${ip} ${port} ${proto} ${role}`;
    el.disabled = true;
    const r = await stageCommands([command], state.config.generation);
    toast(r.ok ? "Service changes saved to draft" : r.error || r.data, r.ok ? "ok" : "err");
    if(r.ok){
      await refreshReviewSummary();
      if(ui.currentPage === "config") renderPolicy();
      else if(ui.currentPage === "services") navTo("config", false);
    } else el.disabled = false;
  } else if(act === "unblock"){
    const {ip, cls, dst, dport, ports, kind} = el.dataset;
    el.disabled = true;
    if(kind === "permanent"){
      const cfg = await api("GET", "/api/config");
      if(!await confirmModal("Stage removal?", "This permanent block stays active until you apply the candidate policy in Commit.", "Stage removal")){
        el.disabled = false;
        return;
      }
      const r = await stageCommands([`SET block delete ${ip} ${cls} ${dst} ${ports}`], cfg.generation);
      toast(r.ok ? "Removal staged for Commit" : r.error || r.data || "Could not stage removal", r.ok ? "ok" : "err");
      if(r.ok) navTo("commit");
      else el.disabled = false;
      return;
    }
    const rule = kind === "multi" ? {ip, protocol:cls, dst, dport:null, ports} :
      kind === "ingress" ? {ip, protocol:cls, dst, dport:Number(dport) || null} :
      {ip, class:cls, ...(dst ? {dst, dport:Number(dport)} : {})};
    const r = await api("POST", "/api/unblock", rule);
    toast(r.ok ? "Block removed" : r.error || r.data || "Could not remove the block", r.ok ? "ok" : "err");
    if(r.ok) await updateAcl(state.status, ui.navGen);
    else el.disabled = false;
  } else if(act === "validate"){
    await runValidateAction();
  } else if(act === "show-confirm-probe"){
    await showConfirmProbe(el);
  } else if(act === "cancel-commit"){
    if(ui.commitActionBusy || el.disabled) return;
    ui.commitActionBusy = true;
    el.disabled = true;
    const r = await api("POST", "/api/cancel-commit", {generation:el.closest("#commit-pending-wrap").dataset.generation});
    ui.commitActionBusy = false;
    toast(r.ok ? "Cancellation requested. The running policy remains active." : r.error || r.data || "Could not cancel preparation", r.ok ? "ok" : "err");
    refresh();
  } else if(act === "confirm" || act === "rollback"){
    if(ui.commitActionBusy || el.disabled) return;
    const wrap = el.closest("#commit-pending-wrap");
    const gen = ui.navGen;
    if(act === "rollback" && !await confirmModal(
      "Rollback running configuration",
      "This immediately reverts the live XDP policy and services to the last confirmed snapshot.",
      "Rollback"
    )) return;
    if(gen !== ui.navGen || el.disabled || ui.commitActionBusy) return;
    ui.commitActionBusy = true;
    wrap.querySelectorAll("button").forEach(button => { button.disabled = true; });
    const r = await api("POST", `/api/${act}`, {generation:wrap.dataset.generation});
    ui.commitActionBusy = false;
    const message = act === "confirm" ?
      (String(r.data || "").includes("persistence=pending") ? "Policy confirmed. Saving configuration" : "Policy confirmed and saved") :
      "Previous policy restored";
    toast(r.ok ? message : r.error || r.data || "Could not update policy", r.ok ? "ok" : "err");
    if(gen === ui.navGen) navTo("commit", false);
  } else if(act === "discard"){
    if(!await confirmModal("Discard draft?", "The draft will be reset to the active policy.", "Discard draft")) return;
    const r = await api("POST", "/api/discard", {generation:el.closest("form").dataset.generation});
    toast(r.ok ? "Candidate edits discarded" : `Failed: ${r.raw || r.error}`, r.ok ? "ok" : "err");
    if(r.ok){
      await refreshReviewSummary();
      if(ui.currentPage === "commit") navTo("commit", false);
      else if(ui.currentPage === "config") renderPolicy();
    }
  }
});

document.addEventListener("input", e => {
  const form = e.target.closest('[data-form="draft"]');
  if(form && !form.dataset.saving) form.querySelector('[type="submit"]').disabled = !formCommands(form).length;
  const dform = e.target.closest('[data-form="drawer-stage"]');
  if(dform){
    const cmd = e.target.dataset.command || "";
    if(cmd.startsWith("rule ")){
      const hint = e.target.closest(".field")?.querySelector(".field-hint");
      const key = cmd.split(" ")[2] || "";
      if(hint) hint.textContent = permilleHint(key, e.target.value);
    }
    if(e.target.dataset.dynField === "port"){
      const svcEl = e.target.closest(".dyn-row")?.querySelector(".dyn-refl-svc");
      const n = Number(e.target.value);
      if(svcEl) svcEl.textContent = n > 0 && n <= 65535 ? (REFL_SERVICES[n] || "UDP service") : "Enter port 1–65535";
    }
    updateDrawerCounter(dform);
  }
});
window.addEventListener("beforeunload", event => {
  const form = document.querySelector('#side-drawer[open] [data-form="drawer-stage"]');
  if(ui.drawerSaving || (form && formCommands(form).length)){
    event.preventDefault();
    event.returnValue = true;
  }
});

document.addEventListener("submit", async (e) => {
  const form = e.target.closest("form[data-form]");
  if(!form) return;
  e.preventDefault();
  if(!form.reportValidity()) return;

  const kind = form.dataset.form;

  if(kind === "drawer-stage"){
    const commands = formCommands(form);
    if(!commands.length || ui.drawerSaving) return;
    ui.drawerSaving = true;
    const fs = form.querySelector("fieldset");
    const submit = document.getElementById("drawer-submit");
    const status = document.getElementById("drawer-status");
    if(fs) fs.disabled = true;
    if(submit) submit.disabled = true;
    if(status) status.textContent = "Staging to candidate…";
    const result = await stageCommands(commands, form.dataset.generation);
    ui.drawerSaving = false;
    if(result.ok){
      await refreshReviewSummary();
      closeDrawer();
      toast(`Staged ${commands.length} change${commands.length === 1 ? "" : "s"} to candidate`, "ok");
      if(ui.currentPage === "config") renderPolicy();
      return;
    }
    if(fs) fs.disabled = false;
    if(submit) submit.disabled = false;
    if(status) status.innerHTML = `<span class="c-neg">${esc(result.error || result.data || "Staging failed")}</span>`;
  } else if(kind === "drawer-block"){
    if(ui.drawerSaving) return;
    const ip = document.getElementById("qblk-source")?.value === "any" ? "any" : document.getElementById("qblk-ip").value.trim();
    const choice = document.getElementById("qblk-cls").value;
    const protocol = choice === "dns" ? "tcp-udp" : choice;
    const permanent = document.getElementById("qblk-lifetime").value === "permanent";
    const ttl = Number(document.getElementById("qblk-ttl").value);
    const dst = document.getElementById("qblk-dst").value.trim();
    const portInput = protocol === "icmp-echo" ? "" : document.getElementById("qblk-dport").value.trim();
    const multi = portInput && !/^[0-9]{1,5}$/.test(portInput);
    const dport = !multi && portInput ? Number(portInput) : null;
    const status = document.getElementById("drawer-status");
    const submit = document.getElementById("qblk-submit");
    ui.drawerSaving = true;
    submit.disabled = true;
    const review = await api("POST", "/api/block-preview", {ip, protocol, dst, dport, ttl, ...(multi ? {ports:portInput} : {})});
    if(!review.ok || (review.uses_prefix && form.dataset.prefixBlocks !== "1")){
      status.textContent = review.ok ? "Update the daemon and XDP object to block subnets" :
        review.error || "Check the block scope";
      ui.drawerSaving = false;
      submit.disabled = false;
      return;
    }
    const rule = review.rule;
    if((permanent && !form.dataset.generation) || (multi && form.dataset.blockPolicy !== "1")){
      status.textContent = "Connect to the current daemon and reload the block editor to use this option.";
      ui.drawerSaving = false;
      submit.disabled = false;
      return;
    }
    const ports = rule.ports || (rule.dport === null ? "any" : String(rule.dport));
    const traffic = `${BLOCK_PROTOCOLS[rule.protocol]} from ${rule.ip === "any" ? "any source" : rule.ip} to ${rule.dst}` +
      (rule.protocol === "icmp-echo" ? "" : ports === "any" ? " on any port" :
        rule.ports ? ` on ports ${ports.split(",").join(", ")}` : ` on port ${ports}`);
    if(!await confirmModal(permanent ? "Review permanent block" : "Review temporary block",
      permanent ? `${traffic}. Stage for Commit without starting a timer.` :
      `${traffic} for ${rule.ttl} seconds. Apply now starts the timer. Enforce drops matches. Observe counts them.`,
      permanent ? "Stage for Commit" : "Apply now", permanent ? "primary" : "danger")){
      submit.disabled = false;
      ui.drawerSaving = false;
      return;
    }
    const r = permanent ? await stageCommands([`SET block add ${rule.ip} ${rule.protocol} ${rule.dst} ${ports}`], form.dataset.generation) :
      await api("POST", "/api/block", rule);
    ui.drawerSaving = false;
    submit.disabled = false;
    if(r.ok){
      closeDrawer();
      toast(permanent ? "Permanent block staged for Commit" : "Temporary block added", "ok");
      if(permanent) navTo("commit");
      else await refresh();
    } else if(status){
      status.innerHTML = `<span class="c-neg">${esc(r.error || r.raw || "Could not add the block")}</span>`;
    }
  } else if(kind === "add-service"){
    const ip    = document.getElementById("svc-ip").value.trim();
    const port  = document.getElementById("svc-port").value.trim();
    const proto = document.getElementById("svc-proto").value;
    const role  = document.getElementById("svc-role").value;
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = true;
    const r = await stageCommands([`SET service add ${ip} ${port} ${proto} ${role}`], state.config.generation);
    toast(r.ok ? "Service saved to draft" : r.error || r.data, r.ok ? "ok" : "err");
    if(r.ok){
      await refreshReviewSummary();
      if(ui.currentPage === "config") renderPolicy();
      else if(ui.currentPage === "services") navTo("config", false);
    } else submit.disabled = false;
  } else if(kind === "block"){
    const ip  = document.getElementById("blk-ip").value.trim();
    const cls = document.getElementById("blk-cls").value;
    const ttl = parseInt(document.getElementById("blk-ttl").value, 10) || 60;
    const r = await api("POST", "/api/block", {ip, class: cls, ttl});
    toast(r.ok ? `Blocked ${ip} (${cls}, ${ttl}s)` : `Failed: ${r.raw || r.error}`, r.ok ? "ok" : "err");
    if(r.ok){
      document.getElementById("blk-ip").value = "";
      await updateAcl(state.status, ui.navGen);
    }
  } else if(kind === "commit"){
    if(ui.commitActionBusy || form.querySelector('[type="submit"]').disabled) return;
    const secs = parseInt(document.getElementById("commit-secs").value, 10) || 30;
    const label = (document.getElementById("commit-label")?.value || "").trim();
    const gen = ui.navGen;
    ui.commitActionBusy = true;
    form.querySelector('[type="submit"]').disabled = true;
    ui.commitTotalS = secs;
    const payload = {seconds:secs, generation:form.dataset.generation, ...(label ? {label} : {})};
    const r = await api("POST", "/api/commit", payload);
    ui.commitActionBusy = false;
    if(r.ok){
      toast(String(r.data || "").includes("preparing-commit") ?
        "Preparing policy trial. The current policy remains active." :
        `Policy trial active. Confirm within ${secs} seconds.`, "ok");
      if(gen === ui.navGen) navTo("commit", false);
      else refresh();
    } else {
      const hint = form.parentElement?.querySelector("#val-result");
      if(hint) hint.textContent = r.error || r.data || "Could not apply the reviewed policy";
      updateCommitPending(state.snapshotError ? null : state.status);
    }
  }
});

/* ── Boot ────────────────────────────────────────────────────────────────── */
const initialHash = window.location.hash.replace(/^#/, "");
navTo(VALID_PAGES.has(initialHash) ? initialHash : "dashboard", false);
ui.refreshTimer = setInterval(refresh, 2000);
