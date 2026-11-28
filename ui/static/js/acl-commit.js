import {
  MODEL_LABELS, CLASS_NAMES, CLASS_LABEL, BLOCK_PROTOCOLS, REFL_SERVICES, modeLabels, pages, state, ui,
  vectorInfo, esc, fmtNum, fmtRevTime, toast, api, openDrawer, refreshReviewSummary, updateChrome, configPersistenceMessage,
} from "./core.js";
import {
  configLabels, bucketNames, bucketLabel, activeExceptions, activeReflPorts, diffCategory, changeRows,
} from "./policy.js";

let revisionHistoryOpen = false;

export function openBlockDrawer(st, generation) {
  const isHost = st.topology === "host";
  openDrawer({
    title: "Add block",
    subtitle: `Ingress IPv4 · ${isHost ? "Host" : "Outside"} ${st.out_if || ""}`,
    body: `
      <form id="drawer-form" class="block-form" data-form="drawer-block" data-prefix-blocks="${esc(st.prefix_blocks || "0")}"
            data-block-policy="${esc(st.block_policy || "0")}" data-generation="${esc(generation || "")}">
        <fieldset class="block-fields">
          <legend>Traffic match</legend>
          <div class="block-field-grid">
            <div class="field">
              <label for="qblk-source">Source scope</label>
              <select id="qblk-source"><option value="single">Host or subnet</option><option value="any">Any source</option></select>
            </div>
            <div class="field" id="qblk-ip-field">
              <label for="qblk-ip">Source IPv4</label>
              <input id="qblk-ip" type="text" required placeholder="203.0.113.0/24" maxlength="31"
                     spellcheck="false" autocapitalize="off" aria-describedby="qblk-address-hint">
            </div>
            <div class="field block-full">
              <label for="qblk-dst">Destination IPv4</label>
              <input id="qblk-dst" type="text" value="${esc(st.protected === "0.0.0.0" ? "" : st.protected || "")}"
                     maxlength="31" spellcheck="false" autocapitalize="off" required aria-describedby="qblk-address-hint">
              <p class="field-hint" id="qblk-address-hint">Use a host, CIDR, or dotted netmask. Addresses match before routing or NAT.</p>
            </div>
            <div class="field block-full">
              <label for="qblk-cls">Protocol</label>
              <select id="qblk-cls" required><option value="" disabled selected>Select a protocol</option>
                ${Object.entries(BLOCK_PROTOCOLS).map(([key, label]) => `<option value="${key}">${label}</option>`).join("")}
              </select>
            </div>
            <div class="field block-full" id="qblk-port-field" hidden>
              <label for="qblk-dport">Destination ports</label>
              <input id="qblk-dport" type="text" maxlength="120" spellcheck="false" placeholder="80,443,8000-8100"
                     disabled aria-describedby="qblk-port-hint">
              <p class="field-hint" id="qblk-port-hint">Enter up to 8 ports or ranges. Leave blank for any port.</p>
            </div>
          </div>
        </fieldset>
        <fieldset class="block-fields">
          <legend>Activation</legend>
          <div class="block-field-grid">
            <div class="field">
              <label for="qblk-lifetime">Lifetime</label>
              <select id="qblk-lifetime" aria-describedby="qblk-lifetime-hint">
                <option value="temporary">Temporary</option>
                <option value="permanent" ${st.block_policy === "1" ? "" : "disabled"}>Permanent</option>
              </select>
            </div>
            <div class="field" id="qblk-duration-field">
              <label for="qblk-ttl">Duration (seconds)</label>
              <input id="qblk-ttl" type="number" value="300" min="1" max="86400" required>
            </div>
          </div>
          <div class="preset-row" id="qblk-presets">
            <button type="button" class="btn btn-sec btn-sm" data-action="quick-ttl" data-ttl="60">60s</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="quick-ttl" data-ttl="300">5m</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="quick-ttl" data-ttl="3600">1h</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="quick-ttl" data-ttl="86400">24h</button>
          </div>
          <p class="field-hint block-lifetime-help" id="qblk-lifetime-hint">Temporary blocks apply after review and expire when the timer ends.</p>
        </fieldset>
      </form>`,
    footer: `
      <span class="drawer-status" id="drawer-status" role="status"></span>
      <div class="row">
        <button type="button" class="btn btn-sec" data-action="close-drawer">Cancel</button>
        <button type="submit" form="drawer-form" id="qblk-submit" class="btn btn-pri">Review block</button>
      </div>`,
    onOpen: () => {
      const input = document.getElementById("qblk-ip");
      const scope = document.getElementById("qblk-source");
      scope.addEventListener("change", () => {
        input.disabled = scope.value === "any";
        document.getElementById("qblk-ip-field").hidden = input.disabled;
      });
      const proto = document.getElementById("qblk-cls");
      const port = document.getElementById("qblk-dport");
      const lifetime = document.getElementById("qblk-lifetime");
      lifetime.addEventListener("change", () => {
        const permanent = lifetime.value === "permanent";
        document.getElementById("qblk-ttl").disabled = permanent;
        document.getElementById("qblk-duration-field").hidden = permanent;
        document.getElementById("qblk-presets").hidden = permanent;
        document.getElementById("qblk-lifetime-hint").textContent = permanent ?
          "Permanent blocks are staged for Commit and stay in the saved policy until removed." :
          "Temporary blocks apply after review and expire when the timer ends.";
      });
      let customPort = "";
      port.addEventListener("input", () => { customPort = port.value; });
      proto.addEventListener("change", () => {
        const dns = proto.value === "dns";
        port.disabled = proto.value === "icmp-echo";
        port.readOnly = dns;
        port.value = dns ? "53" : customPort;
        document.getElementById("qblk-port-field").hidden = port.disabled;
        document.getElementById("qblk-port-hint").textContent = dns ?
          "Matches TCP and UDP destination port 53. Use a separate rule for other DNS transports." :
          "Enter up to 8 ports or ranges. Leave blank for any port.";
      });
      document.getElementById("drawer-title").focus({ preventScroll: true });
    },
  });
}


pages.acl = async function (gen, signal) {
  document.getElementById("page-content").innerHTML = `
    <div class="page-enter">
      <div class="page-head">
        <div>
          <h1 class="page-title">Blocklist</h1>
          <p class="page-sub">Temporary and permanent IPv4 blocks on the Outside interface</p>
        </div>
        <div class="row">
          <button type="button" class="btn btn-sec" data-action="source-exceptions">Source exceptions</button>
          <button type="button" class="btn btn-pri" data-action="open-block">Add block</button>
        </div>
      </div>

      <div id="acl-mode" role="status"></div>

      <section class="card" aria-labelledby="h-blk-tbl">
        <div class="card-head acl-head">
          <div class="acl-head-title">
            <h2 class="card-title" id="h-blk-tbl">Active entries</h2>
            <span class="acl-count" id="acl-count">—</span>
          </div>
          <div class="acl-tools">
            <div class="filter-bar" id="acl-class-filters" role="group" aria-label="Filter by protocol or class"></div>
            <input id="acl-filter" type="search" value="${esc(state.aclFilter)}" placeholder="IP, protocol or port" aria-label="Filter blocklist entries" class="table-filter">
          </div>
        </div>
        <div class="table-wrap">
          <table class="policy-table acl-table" role="table">
            <thead role="rowgroup"><tr role="row"><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Protocol / class</th><th scope="col">Type</th><th scope="col" class="num">Expires in</th><th scope="col" class="num">Action</th></tr></thead>
            <tbody id="acl-tbody" role="rowgroup"><tr><td colspan="6"><div class="empty">Loading</div></td></tr></tbody>
          </table>
        </div>
      </section>
    </div>`;

  document.getElementById("acl-filter").addEventListener("input", e => {
    state.aclFilter = e.target.value;
    renderAclRows();
  });

  await updateAcl(state.status || { running: true }, gen, signal);
};

export function renderAclRows() {
  const tbody = document.getElementById("acl-tbody");
  const countEl = document.getElementById("acl-count");
  const filterWrap = document.getElementById("acl-class-filters");
  if (!tbody) return;
  const all = state.blocked || [];
  const counts = { all: all.length };
  for (const b of all) {
    const c = String(b.class || "other").toLowerCase();
    counts[c] = (counts[c] || 0) + 1;
  }
  const filterKeys = ["all", ...new Set([...CLASS_NAMES, ...Object.keys(counts).filter(k => k !== "all")])];
  if (filterWrap) {
    const html = state.blockedError ? "" : filterKeys.filter(k => k === "all" || counts[k] > 0 || k === state.aclClassFilter).map(k =>
      `<button type="button" class="filter-pill" data-action="acl-class-filter" data-cls="${esc(k)}" aria-pressed="${state.aclClassFilter === k}">${esc(k === "all" ? "All" : k === "dns" ? vectorInfo(k).label : BLOCK_PROTOCOLS[k] || vectorInfo(k).label)} <span class="mono">${counts[k] || 0}</span></button>`
    ).join("");
    if (filterWrap.innerHTML !== html) filterWrap.innerHTML = html;
  }
  if (state.blockedError) {
    countEl.textContent = "—";
    tbody.innerHTML = `<tr><td colspan="6"><div class="empty">${esc(state.blockedError)}</div></td></tr>`;
    return;
  }

  const q = (state.aclFilter || "").trim().toLowerCase();
  const clsF = state.aclClassFilter || "all";
  const list = all.filter(b => {
    if (clsF !== "all" && String(b.class || "").toLowerCase() !== clsF) return false;
    if (!q) return true;
    return `${b.ip || ""} ${b.mac || ""} ${b.class || ""} ${b.dst || ""} ${b.ports || b.dport || ""}`.toLowerCase().includes(q);
  });
  countEl.textContent = (q || clsF !== "all") ? `${list.length}/${all.length}` : String(all.length);
  const focused = tbody.contains(document.activeElement) ? document.activeElement.dataset : null;
  tbody.innerHTML = list.map(b => {
    const entity = b.ip === "any" ? "Any source" : b.ip || b.mac || "—";
    const specificPort = Number(b.dport) > 0;
    const permanent = b.kind === "permanent";
    const title = b.dst ? BLOCK_PROTOCOLS[b.class] || b.class : vectorInfo(b.class).label;
    const ports = b.dst && b.class !== "icmp-echo" ?
      b.ports && b.ports !== "any" ? b.ports.split(",").join(", ") :
        specificPort ? b.dport : "Any port" : "";
    const btn = b.ip
      ? `<button type="button" class="btn btn-sec btn-sm" data-action="unblock" data-ip="${esc(b.ip)}" data-cls="${esc(b.class)}"${b.dst ?
        ` data-dst="${esc(b.dst)}" data-dport="${esc(b.dport || "")}" data-ports="${esc(b.ports || "")}" data-kind="${esc(b.kind || "")}"` : ""}>${permanent ? "Stage removal" : "Remove"}</button>`
      : '<span class="muted">—</span>';
    return `<tr role="row">
      <td role="cell" data-label="Source" class="mono">${esc(entity)}</td>
      <td role="cell" data-label="Destination">${b.dst ? `<span class="mono block-destination">${esc(b.dst)}</span>` : '<span class="muted">Detection scope</span>'}
        ${ports ? `<span class="block-ports">${esc(ports === "Any port" ? ports : `Ports ${ports}`)}</span>` : ""}</td>
      <td role="cell" data-label="Protocol / class">${esc(title)}</td>
      <td role="cell" data-label="Type" class="muted">${permanent ? "Permanent" : b.dst ? "Temporary" : "Class block"}</td>
      <td role="cell" data-label="Expires in" class="num">${permanent ? "Never" : esc(Number(b.ttl_rem_s || 0).toFixed(0)) + "s"}</td>
      <td role="cell" class="num acl-action">${btn}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="6"><div class="empty">${q || clsF !== "all" ? "No matching entries" : "No active entries"}</div></td></tr>`;
  if (focused) Array.from(tbody.querySelectorAll("button")).find(button =>
    ["ip", "cls", "dst", "dport", "ports", "kind"].every(key => button.dataset[key] === focused[key])
  )?.focus({ preventScroll: true });
}

export async function updateAcl(st, gen, signal = null) {
  const tbody = document.getElementById("acl-tbody");
  if (!tbody || gen !== ui.navGen) return;
  const hint = document.getElementById("acl-mode");
  const notes = [];
  if (st?.commit_preparing) notes.push("Preparing a policy trial. The running policy remains active.");
  if (st?.attached && st.running_mode === "observe") notes.push("Observe is active. LAPIS counts blocklist matches and passes those packets.");
  if (st?.pending_confirm) notes.push(st.confirm_recovery === "saving" ?
    "The confirmed policy is active. Permanent block edits must wait until saving finishes." :
    "A policy trial is active. Rollback restores the previous permanent blocks and leaves temporary blocks in place.");
  const message = notes.length ? `<p class="notice">${notes.join(" ")}</p>` : "";
  if (hint.innerHTML !== message) hint.innerHTML = message;
  const data = st?.running === false ? { ok: false, error: "Daemon offline" } :
    st?.attached === false ? { ok: false, error: "Attach XDP to view the blocklist" } :
      await api("GET", "/api/blocked", null, signal);
  if (gen !== ui.navGen || data.aborted) return;
  state.blockedError = data.ok ? "" : data.error || "Blocklist unavailable";
  state.blocked = data.blocked || [];
  state.blockedCount = data.ok ? state.blocked.length : null;
  updateChrome(state.snapshotError ? null : state.status);
  renderAclRows();
}

/* ═══════════════════════════════════════════════════════════════════════════
 * PAGE: Review & Commit Center (RFC 6241 §8.3–8.4 Confirmed-Commit)
 * ═══════════════════════════════════════════════════════════════════════════ */

export function renderGroupedDiffTable(diffs, filterTerm = "", leftLabel = "Running", rightLabel = "Candidate") {
  const q = filterTerm.trim().toLowerCase();
  const filtered = q ? diffs.filter(([k, o, n]) => `${k} ${o} ${n}`.toLowerCase().includes(q)) : diffs;
  if (!filtered.length) {
    return `<div class="empty">${q ? "No diff rows match filter" : "No differences"}</div>`;
  }
  const groups = new Map();
  for (const row of filtered) {
    const cat = diffCategory(row[0]);
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(row);
  }
  let body = "";
  for (const [cat, rows] of groups.entries()) {
    body += `<tr class="diff-grp" role="row"><td role="cell" colspan="3">${esc(cat)} · ${rows.length}</td></tr>`;
    body += rows.map(([key, oldVal, nextVal]) =>
      `<tr role="row"><th scope="row" role="rowheader">${esc(key)}</th><td role="cell" data-label="${esc(leftLabel)}" class="diff-old">${esc(oldVal)}</td><td role="cell" data-label="${esc(rightLabel)}" class="diff-new">${esc(nextVal)}</td></tr>`
    ).join("");
  }
  return `<div class="table-wrap"><table class="review-table" role="table">
    <thead><tr><th scope="col">Setting</th><th scope="col">${esc(leftLabel)}</th><th scope="col">${esc(rightLabel)}</th></tr></thead>
    <tbody role="rowgroup">${body}</tbody>
  </table></div>`;
}

const snapshotCache = new Map();

function predictNextTreeId(revs, baseRev, baseTreeId) {
  const tid = String(baseTreeId || baseRev || "1");
  const used = new Set((revs || []).map(r => String(r.tree_id || r.revision)));
  const hasChild = (revs || []).some(r => String(r.parent_rev || "") === String(baseRev || ""));
  if (/^[0-9]+$/.test(tid)) {
    if (!hasChild) {
      const next = String(Number(tid) + 1);
      if (!used.has(next)) return next;
    }
    for (let i = 0; i < 26; i++) {
      const c = `${tid}${String.fromCharCode(97 + i)}`;
      if (!used.has(c)) return c;
    }
    return `${tid}.b1`;
  }
  if (!hasChild) {
    const dot = tid.lastIndexOf(".");
    const cand = (dot >= 0 && /^[0-9]+$/.test(tid.slice(dot + 1)))
      ? `${tid.slice(0, dot)}.${Number(tid.slice(dot + 1)) + 1}`
      : `${tid}.2`;
    if (!used.has(cand)) return cand;
  }
  const endedDigit = /[0-9]$/.test(tid);
  for (let i = 0; i < 26; i++) {
    const ch = String.fromCharCode(97 + i);
    const c = endedDigit ? `${tid}${ch}` : `${tid}.${ch}`;
    if (!used.has(c)) return c;
  }
  return `${tid}.b1`;
}

function branchStem(treeId) {
  return String(treeId || "").replace(/(\.[0-9]+)+$/, "");
}

function buildCommitTreeRows(revs, runningRev, baseRev, pending, hasDiffs) {
  if (!revs.length) return "";
  const byRev = new Map(revs.map(r => [String(r.revision), r]));
  const rowOfRev = new Map(revs.map((r, i) => [String(r.revision), i]));
  const laneByStem = new Map();
  let nextLane = 1;
  const rowLane = revs.map(r => {
    const tid = String(r.tree_id || r.revision);
    if (/^[0-9]+$/.test(tid)) return 0;
    const stem = branchStem(tid);
    if (!laneByStem.has(stem)) laneByStem.set(stem, Math.min(4, nextLane++));
    return laneByStem.get(stem);
  });
  const laneCount = Math.max(1, ...rowLane) + 1;
  const laneX = lane => 12 + lane * 14;
  const svgW = 12 + laneCount * 14;
  const trunkRows = revs.map((_, i) => i).filter(i => rowLane[i] === 0);
  const firstTrunk = trunkRows.length ? trunkRows[0] : -1;
  const lastTrunk = trunkRows.length ? trunkRows[trunkRows.length - 1] : -1;

  // Group non-trunk lanes so vertical rail spans from topmost node to parent row.
  const laneSpan = new Map();
  revs.forEach((r, idx) => {
    const lane = rowLane[idx];
    if (lane === 0) return;
    if (!laneSpan.has(lane)) laneSpan.set(lane, { minIdx: idx, forks: [] });
    const info = laneSpan.get(lane);
    info.minIdx = Math.min(info.minIdx, idx);
    const pIdx = rowOfRev.get(String(r.parent_rev || ""));
    if (pIdx !== undefined && rowLane[pIdx] !== lane) {
      info.forks.push({ childIdx: idx, parentIdx: pIdx, parentLane: rowLane[pIdx] });
    }
  });

  return revs.map((r, idx) => {
    const revStr = String(r.revision);
    const tid = String(r.tree_id || revStr);
    const lane = rowLane[idx];
    const parentObj = r.parent_rev ? byRev.get(String(r.parent_rev)) : null;
    const parentLabel = parentObj ? (parentObj.tree_id || parentObj.revision) : (r.parent_rev || "");
    const isRunning = revStr === String(runningRev || "");
    const isBase = hasDiffs && revStr === String(baseRev || "") && !isRunning;
    const isBranch = lane > 0;
    const mLabel = modeLabels[r.mode] || r.mode || "—";
    const mDot = r.mode === "enforce" ? "sdot-pos" : "sdot-acc";

    const paths = [];
    if (firstTrunk >= 0 && lastTrunk > firstTrunk) {
      const x0 = laneX(0);
      if (idx > firstTrunk && idx <= lastTrunk) paths.push(`<line class="tree-rail" x1="${x0}" y1="0" x2="${x0}" y2="22"/>`);
      if (idx >= firstTrunk && idx < lastTrunk) paths.push(`<line class="tree-rail" x1="${x0}" y1="22" x2="${x0}" y2="44"/>`);
    }
    for (const [bLane, span] of laneSpan.entries()) {
      const xB = laneX(bLane);
      const maxParent = span.forks.length ? Math.max(...span.forks.map(f => f.parentIdx)) : span.minIdx;
      if (idx > span.minIdx && idx < maxParent) paths.push(`<line class="tree-rail-branch" x1="${xB}" y1="0" x2="${xB}" y2="22"/>`);
      if (idx >= span.minIdx && idx < maxParent) paths.push(`<line class="tree-rail-branch" x1="${xB}" y1="22" x2="${xB}" y2="44"/>`);
      for (const fk of span.forks) {
        if (fk.parentIdx === idx) {
          const xP = laneX(fk.parentLane);
          paths.push(`<path class="tree-rail-branch" d="M ${xB} 0 C ${xB} 14, ${xP} 10, ${xP} 22"/>`);
        }
      }
    }
    const cx = laneX(lane);
    const nodeCls = isRunning ? "tree-node tree-node-head" : isBase ? "tree-node tree-node-base" : isBranch ? "tree-node tree-node-branch" : "tree-node";
    paths.push(`<circle class="${nodeCls}" cx="${cx}" cy="22" r="${isRunning ? 5 : 4.2}"/>`);
    const graphSvg = `<svg class="tree-svg" width="${svgW}" height="44" viewBox="0 0 ${svgW} 44" aria-hidden="true">${paths.join("")}</svg>`;

    let statusHtml = '<span class="muted">Saved</span>';
    if (isRunning && isBase) statusHtml = '<span class="status-inline"><span class="sdot sdot-pos"></span><span>Running · base</span></span>';
    else if (isRunning) statusHtml = '<span class="status-inline"><span class="sdot sdot-pos"></span><span>Running</span></span>';
    else if (hasDiffs && revStr === String(baseRev || "")) statusHtml = '<span class="status-inline"><span class="sdot sdot-warn"></span><span>Candidate base</span></span>';

    const loadBtn = pending
      ? ""
      : isRunning && !hasDiffs
        ? ""
        : `<button type="button" class="btn btn-sec btn-sm" data-action="restore-revision" data-rev="${esc(revStr)}">${isRunning ? "Reset" : "Load"}</button>`;
    const deleteBtn = !pending && r.deletable
      ? `<button type="button" class="btn btn-sec btn-sm" data-action="delete-revision" data-rev="${esc(revStr)}" aria-label="Delete revision ${esc(revStr)}">Delete</button>`
      : "";

    return `<tr class="${isRunning ? "row-modified" : ""}">
      <td class="tree-cell">${graphSvg}</td>
      <td>
        <div class="rev-id-wrap">
          <div class="rev-id-line">
            <span class="rev-badge ${isBranch ? "rev-badge-branch" : ""}">${esc(tid)}</span>
            <span class="mono muted">rev ${esc(revStr)}</span>
            ${parentLabel ? `<span class="rev-lineage">from ${esc(parentLabel)}</span>` : '<span class="rev-lineage">root</span>'}
          </div>
          ${r.label ? `<div class="rev-note">${esc(r.label)}</div>` : ""}
        </div>
      </td>
      <td class="rev-meta-cell" data-label="Mode"><span class="status-inline"><span class="sdot ${mDot}" aria-hidden="true"></span><span>${esc(mLabel)}</span></span></td>
      <td class="rev-meta-cell mono sec" data-label="Saved">${esc(fmtRevTime(r.mtime))}</td>
      <td class="rev-meta-cell" data-label="Status">${statusHtml}</td>
      <td class="num rev-actions-cell"><div class="row-actions"><button type="button" class="btn btn-sec btn-sm" data-action="inspect-revision" data-rev="${esc(revStr)}">Inspect</button>${loadBtn}${deleteBtn}</div></td>
    </tr>`;
  }).join("");
}

pages.commit = async function (gen, signal) {
  const review = await api("GET", "/api/review", null, signal);
  if (gen !== ui.navGen || review.aborted) return;
  const content = document.getElementById("page-content");
  if (!review.ok) {
    content.innerHTML = `<div class="page-head"><h1 class="page-title">Commit</h1>
      <button type="button" class="btn btn-sec" data-action="nav" data-page="commit">Reload review</button></div>
      <div class="notice" role="alert">${esc(review.error || "Review unavailable")}</div>`;
    return;
  }
  const st = review.status;
  const diffs = changeRows(review);
  const pending = st.pending_confirm === true || st.commit_preparing === true;
  state.review = review;
  state.diffCount = diffs.length;
  state.reviewFetchedAt = Date.now();
  state.status = st;
  state.config = review.candidate;
  ui.lastPendingState = null;
  updateChrome(st);

  const runMode = modeLabels[review.running.mode] || review.running.mode;
  const candMode = modeLabels[review.candidate.mode] || review.candidate.mode;
  const revs = review.revisions || [];
  const runTreeId = review.current_tree_id || review.running.tree_id || review.running.revision || "1";
  const baseRev = review.candidate_base_revision || review.running.revision || "1";
  const baseTreeId = review.candidate_base_tree_id || runTreeId;
  const switchedBase = String(baseRev) !== String(review.running.revision || "");
  const nextTreeId = predictNextTreeId(revs, baseRev, baseTreeId);
  const commitSummaryHint = diffs.length
    ? (switchedBase ? `Base ${baseTreeId} → branch ${nextTreeId} (or checks out ${baseTreeId} if unmodified)` : `Will commit as ${nextTreeId} on top of ${baseTreeId}`)
    : (switchedBase ? `Synced to checked-out commit ${baseTreeId}` : " · synced");

  const diffHtml = diffs.length
    ? renderGroupedDiffTable(diffs, state.diffFilter)
    : `<p class="card-body muted">${st.commit_preparing ? "Preparing the reviewed candidate. The running policy remains active." : pending ?
      (st.confirm_recovery === "saving" ? "The confirmed configuration is running. Waiting for storage to finish saving it." :
        "Candidate configuration is currently running under the timed policy trial.") : "Candidate matches the running policy."}</p>`;

  const revRows = buildCommitTreeRows(revs, review.running.revision, baseRev, st.pending_confirm === true, diffs.length > 0);
  const latestRev = review.running.revision || revs[0]?.revision || "";

  content.innerHTML = `<div class="page-enter">
    <div class="page-head">
      <div>
        <h1 class="page-title">Commit</h1>
        <p class="page-sub">Compare the candidate with the running policy, then test it before saving</p>
      </div>
      <div class="row">
        <button type="button" class="btn btn-sec" data-action="nav" data-page="commit">Reload review</button>
      </div>
    </div>

    <div id="commit-pending-wrap" data-generation="${esc(review.candidate.generation)}"></div>

    <div ${!pending && diffs.length ? 'class="commit-layout"' : ""}>
    <section class="card" aria-labelledby="h-diff">
      <div class="card-head">
        <div>
          <div class="row">
            <h2 class="card-title" id="h-diff">Candidate changes</h2>
            <span class="mono ${diffs.length ? "c-warn" : "muted"}">${diffs.length} change${diffs.length === 1 ? "" : "s"}</span>
          </div>
          <div class="card-sub commit-scope">
            <span><strong>Running</strong> ${esc(runMode)} · commit ${esc(runTreeId)} (rev ${esc(review.running.revision || "1")})</span>
            <span><strong>Candidate</strong> ${esc(candMode)} · ${esc(diffs.length ? commitSummaryHint : "synced")}</span>
          </div>
        </div>
        ${diffs.length > 4 ? `<input id="diff-filter" type="search" value="${esc(state.diffFilter)}" placeholder="Filter settings" aria-label="Filter diff settings" class="table-filter">` : ""}
      </div>
      <div id="diff-table-wrap">${diffHtml}</div>
    </section>

    ${!pending && diffs.length ? `<section class="card" aria-labelledby="h-apply-trial">
      <div class="card-head">
        <div>
          <h2 class="card-title" id="h-apply-trial">Policy trial</h2>
          <div class="card-sub">Confirm after testing connectivity; if time runs out, LAPIS reverts automatically</div>
        </div>
      </div>
      <div class="card-body">
        <form class="commit-controls" data-form="commit" data-generation="${esc(review.candidate.generation)}">
          <label class="field"><span>Commit note (optional)</span>
            <input id="commit-label" type="text" maxlength="80" placeholder="e.g. Tighten UDP flood limits"></label>
          <label class="field"><span>Confirm within (seconds)</span>
            <input id="commit-secs" type="number" value="60" min="1" max="3600" required></label>
          <div class="row">
            <button type="button" class="btn btn-sec btn-sm" data-action="commit-secs-preset" data-secs="30">30s</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="commit-secs-preset" data-secs="60">60s</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="commit-secs-preset" data-secs="120">2m</button>
            <button type="button" class="btn btn-sec btn-sm" data-action="commit-secs-preset" data-secs="300">5m</button>
          </div>
          <button type="submit" class="btn btn-pri" ${st.attached ? "" : "disabled"}>Apply temporarily</button>
          <p id="commit-prerequisite" class="field-hint" role="status" hidden></p>
          <div class="commit-secondary">
            <button type="button" class="btn btn-sec" data-action="validate">Validate</button>
            <button type="button" class="btn btn-neg" data-action="discard">Discard draft</button>
          </div>
          <p id="val-result" class="field-hint" role="status"></p>
        </form>
      </div></section>` : ""}
    </div>

    <details id="revision-history" class="card revision-history" data-generation="${esc(review.candidate.generation)}"${revisionHistoryOpen ? " open" : ""}>
      <summary>
        <h2 class="card-title">Revision tree <span class="revision-count mono muted">${revs.length} saved</span></h2>
      </summary>
      ${review.revision_retention_limit || (revs.length >= 2 && latestRev) ? `<div class="revision-actions">
        ${review.revision_retention_limit ? `<span class="muted">Keeps the latest ${esc(review.revision_retention_limit)} snapshots and the running revision.</span>` : ""}
        ${revs.length >= 2 && latestRev ? `<button type="button" class="btn btn-sec btn-sm" data-action="compare-revisions" data-rev="${esc(latestRev)}">Compare versions</button>` : ""}
      </div>` : ""}
      ${revs.length ? `<div class="table-wrap"><table class="policy-table rev-tree-table">
        <thead><tr><th>Tree</th><th>Commit</th><th>Mode</th><th>Saved</th><th>Status</th><th class="num">Actions</th></tr></thead>
        <tbody>${revRows}</tbody>
      </table></div>` : `<div class="empty">${review.revisions_supported === false ? "Restart the LAPIS daemon (lapis_run) to activate revision tree archiving" : "No saved revisions yet — commits are archived automatically on confirmation"}</div>`}
    </details>
    </div>`;

  const revisionHistory = document.getElementById("revision-history");
  revisionHistory.addEventListener("toggle", () => {
    if (revisionHistory.isConnected) revisionHistoryOpen = revisionHistory.open;
  });

  const df = document.getElementById("diff-filter");
  if (df) {
    df.addEventListener("input", e => {
      state.diffFilter = e.target.value;
      const wrap = document.getElementById("diff-table-wrap");
      if (wrap) wrap.innerHTML = renderGroupedDiffTable(diffs, state.diffFilter);
    });
  }
  updateCommitPending(st);
};

export function updateCommitPending(st) {
  const wrap = document.getElementById("commit-pending-wrap");
  if (!wrap) return;
  const apply = document.querySelector('[data-form="commit"] [type="submit"]');
  if (apply) {
    const reason = !st?.running ? "Waiting for live policy status" :
      st.commit_preparing ? "Wait for preparation to finish or cancel it." :
      !st.attached ? "Attach XDP on the Interfaces page to test the policy with live traffic." :
        st.health === "degraded" || st.health === "warming" ? "Wait for XDP to report healthy before applying a trial." :
          st.confirm_probe === "unconfigured" ? "Configure the TCP confirmation probe on the daemon, or apply from the local root CLI." : "";
    const message = reason || (st.confirm_probe === "ready" ? "A fresh TCP probe from the management client is required to save the trial." : "");
    apply.disabled = ui.commitActionBusy || !!reason;
    const prerequisite = document.getElementById("commit-prerequisite");
    prerequisite.hidden = !message;
    if (prerequisite.textContent !== message) prerequisite.textContent = message;
  }
  if (!st?.running) {
    wrap.querySelectorAll("button").forEach(button => { button.disabled = true; });
    wrap.querySelector("#trial-probe-details")?.replaceChildren();
    const hint = document.getElementById("trial-status");
    if (hint) hint.textContent = "Live policy status unavailable. Checking the daemon.";
    return;
  }
  if (st.commit_preparing) {
    if (ui.cdTimer) { clearInterval(ui.cdTimer); ui.cdTimer = null; }
    if (ui.lastPendingState !== "preparing") {
      wrap.innerHTML = '<section class="card pending-card" aria-label="Preparing policy trial">' +
        '<div class="card-head"><div><h2 class="card-title">Preparing policy trial</h2>' +
        '<p class="card-sub">The running policy remains active</p></div></div>' +
        '<div class="card-body"><p id="preparation-status" role="status"></p>' +
        '<button type="button" class="btn btn-sec" data-action="cancel-commit">Cancel preparation</button></div></section>';
      ui.lastPendingState = "preparing";
    }
    if (st.commit_generation) wrap.dataset.generation = st.commit_generation;
    const cancelling = st.commit_preparation === "cancelling";
    wrap.querySelector("#preparation-status").textContent = cancelling ?
      "Cancellation requested. Waiting for the writer to stop. This candidate will not be activated." :
      "Saving the recovery journal before activation. The confirmation timer has not started.";
    wrap.querySelector("button").disabled = cancelling || ui.commitActionBusy;
    return;
  }
  if (ui.lastPendingState === "preparing") {
    ui.lastPendingState = null;
    ui.navTo("commit", false);
    return;
  }
  const pending = st && st.pending_confirm === true;
  const rem = parseFloat((st && st.confirm_remaining_s) || 0);

  if (!pending) {
    if (["failed", "cancelled", "timeout"].includes(st.commit_preparation)) {
      const message = st.commit_preparation === "failed" ?
        "Commit preparation failed. The running policy is unchanged. Check daemon health and storage, then reload before retrying. " + configPersistenceMessage() :
        st.commit_preparation === "timeout" ? "Commit preparation timed out. The running policy is unchanged. Retry when storage is responsive." :
        "Commit preparation cancelled. The running policy is unchanged.";
      wrap.innerHTML = '<p class="notice" role="status"></p>';
      wrap.firstElementChild.textContent = message;
      ui.lastPendingState = false;
      return;
    }
    if (ui.cdTimer) { clearInterval(ui.cdTimer); ui.cdTimer = null; }
    if (ui.trialGeneration && st.running_gen) {
      ui.trialResult = ui.trialGeneration === st.running_gen ?
        `Policy saved. Running revision ${st.revision}.` :
        `Trial reverted. Running revision ${st.revision}.`;
      ui.trialGeneration = "";
    }
    if (ui.lastPendingState === true) {
      ui.navTo("commit", false);
      return;
    }
    if (ui.trialResult) {
      if (!wrap.querySelector(".notice")) {
        wrap.innerHTML = '<p class="notice" role="status"></p>';
        wrap.firstElementChild.textContent = ui.trialResult;
      }
    } else if (wrap.firstElementChild) {
      wrap.replaceChildren();
    }
    ui.lastPendingState = false;
    return;
  }

  if (st.running_gen && st.running_gen !== ui.trialGeneration) {
    wrap.querySelector("#trial-probe-details")?.replaceChildren();
    ui.trialGeneration = st.running_gen;
    ui.trialResult = "";
    ui.commitTotalS = 0;
  }
  const recovery = st.confirm_recovery;
  const finishing = recovery && recovery !== "none";
  const probe = st.confirm_probe;
  const needsProbe = probe === "waiting";
  const canConfirm = !probe || probe === "not_required" || probe === "verified";
  if (rem > ui.commitTotalS) ui.commitTotalS = Math.ceil(rem);
  const ratio = Math.min(1, Math.max(0, rem / Math.max(1, ui.commitTotalS)));

  if (ui.lastPendingState !== true) {
    if (ui.lastPendingState === false) {
      ui.navTo("commit", false);
      return;
    }
    wrap.innerHTML = `
      <section class="card pending-card" aria-label="Pending confirmation">
        <div class="card-head">
          <span class="status-inline"><span class="sdot sdot-warn"></span><span class="card-title">Awaiting confirmation</span></span>
          <span class="card-sub">LAPIS restores the previous policy when the timer expires</span>
        </div>
        <div class="card-body trial-body">
          <div class="countdown" id="cd-display" role="timer">${Math.ceil(rem)}s</div>
          <progress id="cd-bar" max="1" value="${ratio}" aria-label="Time remaining"></progress>
          <p id="trial-status" class="field-hint" role="status"></p>
          <div id="trial-probe" class="trial-probe" hidden>
            <button type="button" class="btn btn-sec" data-action="show-confirm-probe">Show TCP probe details</button>
            <div id="trial-probe-details" role="status"></div>
          </div>
          <div class="row trial-actions">
            <button type="button" class="btn btn-pri btn-lg" data-action="confirm">Confirm and save</button>
            <button type="button" class="btn btn-neg btn-lg" data-action="rollback">Revert trial now</button>
          </div>
        </div>
      </section>`;
    ui.lastPendingState = true;
  } else {
    const el = document.getElementById("cd-display");
    const bar = document.getElementById("cd-bar");
    if (el) el.textContent = Math.max(0, Math.ceil(rem)) + "s";
    if (bar) bar.value = ratio;
  }

  if (ui.cdTimer) clearInterval(ui.cdTimer);
  const deadline = performance.now() + rem * 1000;
  const hint = document.getElementById("trial-status");
  const message = recovery === "saving" ?
    (st.persistence === "retrying" ? "Kernel confirmed the policy. Saving failed. The daemon will retry." : "Kernel confirmed the policy. Waiting for the daemon to save it.") :
    recovery === "restoring" ? "Trial ended. Waiting for the daemon to restore the previous policy." :
    finishing ? "The daemon is checking the trial outcome." :
    rem <= 0 ? "Timer expired. Checking the running policy." :
    needsProbe ? "Complete the TCP probe from your management client before confirming." :
    probe === "verified" ? "TCP probe verified. Check the protected services, then confirm." :
    !canConfirm ? "TCP probe unavailable. You can revert the trial." :
      "Verify protected service and management connectivity before confirming.";
  const detailedMessage = recovery === "saving" && configPersistenceMessage() ? message + " " + configPersistenceMessage() : message;
  if (hint.textContent !== detailedMessage) hint.textContent = detailedMessage;
  const title = wrap.querySelector(".card-title");
  title.textContent = recovery === "saving" ? "Saving configuration" :
    finishing ? "Checking trial outcome" : "Awaiting confirmation";
  wrap.querySelector(".card-sub").textContent = recovery === "saving" ?
    "The confirmed policy is active while LAPIS saves it" :
    finishing ? "LAPIS is recovering the policy state" :
    "LAPIS restores the previous policy when the timer expires";
  const details = wrap.querySelector("#trial-probe");
  details.hidden = !needsProbe || rem <= 0 || finishing;
  if (details.hidden) details.querySelector("#trial-probe-details").replaceChildren();
  details.querySelector("button").disabled = details.hidden || ui.commitActionBusy;
  wrap.querySelector('[data-action="confirm"]').disabled = ui.commitActionBusy || rem <= 0 || finishing || !canConfirm;
  wrap.querySelector('[data-action="rollback"]').disabled = ui.commitActionBusy || rem <= 0 || finishing;
  wrap.querySelector("#cd-display").hidden = !!finishing;
  wrap.querySelector("#cd-bar").hidden = !!finishing;
  if (finishing || rem <= 0) return;
  ui.cdTimer = setInterval(() => {
    const left = (deadline - performance.now()) / 1000;
    const el = document.getElementById("cd-display");
    const bar = document.getElementById("cd-bar");
    if (!el) { clearInterval(ui.cdTimer); ui.cdTimer = null; return; }
    const r = Math.min(1, Math.max(0, left / Math.max(1, ui.commitTotalS)));
    el.textContent = Math.max(0, Math.ceil(left)) + "s";
    if (bar) bar.value = r;
    if (left <= 0) {
      wrap.querySelectorAll("button").forEach(button => { button.disabled = true; });
      details.hidden = true;
      details.querySelector("#trial-probe-details").replaceChildren();
      if (hint) hint.textContent = "Timer expired. Checking the running policy.";
      clearInterval(ui.cdTimer);
      ui.cdTimer = null;
      ui.refresh();
    }
  }, 500);
}

export async function showConfirmProbe(button) {
  const details = document.getElementById("trial-probe-details");
  const generation = ui.trialGeneration;
  if (!details || !generation || button.disabled) return;
  button.disabled = true;
  const result = await api("GET", "/api/confirm-probe");
  if (!button.isConnected || generation !== ui.trialGeneration || button.parentElement.hidden ||
      state.snapshotError || !state.status?.running) return;
  button.disabled = false;
  const probe = result.probe;
  if (!result.ok || probe?.tx_id !== generation || probe.verified !== "0" ||
      !/^\d+\.\d+\.\d+\.\d+$/.test(probe.address) || !/^\d{1,5}$/.test(probe.port) ||
      !/^[a-f0-9]{32}$/.test(probe.token)) {
    details.textContent = "Probe details unavailable. Checking the current trial.";
    ui.refresh();
    return;
  }
  details.innerHTML = '<p>On your management client, run <code></code>.</p>' +
    '<p>Paste <code></code> into the connection and press Enter. Wait for <strong>OK</strong>.</p>';
  const [command, token] = details.querySelectorAll("code");
  command.textContent = `nc ${probe.address} ${probe.port}`;
  token.textContent = probe.token;
}

export async function runValidateAction(targetId = "val-result") {
  const r = await api("POST", "/api/validate", {});
  const resEl = document.getElementById(targetId);
  if (r.ok) {
    if (resEl) resEl.innerHTML = '<span class="status-inline"><span class="sdot sdot-pos"></span><span>Candidate configuration is valid</span></span>';
    toast("Candidate configuration is valid", "ok");
  } else {
    if (resEl) resEl.innerHTML = `<span class="status-inline c-neg"><span class="sdot sdot-neg"></span><span>${esc(r.raw || r.error)}</span></span>`;
    toast(`Validation failed: ${r.raw || r.error}`, "err", 7000);
  }
}


export async function openDiffDrawer() {
  if (state.status?.pending_confirm || state.status?.commit_preparing) {
    ui.navTo("commit");
    return;
  }
  openDrawer({
    title: "Review changes",
    subtitle: "Compare the candidate policy with the running policy",
    body: '<div class="empty"><span class="spinner" aria-label="Loading"></span></div>',
    footer: '<button type="button" class="btn btn-sec" data-action="close-drawer">Close</button>',
  });
  const drawer = document.getElementById("side-drawer");
  const loading = document.getElementById("drawer-body").firstElementChild;
  const review = await refreshReviewSummary();
  if (!drawer.open || loading !== document.getElementById("drawer-body").firstElementChild) return;
  if (!review) {
    document.getElementById("drawer-body").innerHTML = '<div class="notice" role="alert">Running and candidate datastores are unavailable. Check daemon status.</div>';
    return;
  }
  const diffs = changeRows(review);
  const st = review.status;
  const runMode = modeLabels[review.running.mode] || review.running.mode;
  const candMode = modeLabels[review.candidate.mode] || review.candidate.mode;
  const bodyHtml = `
    <div class="drawer-meter">
      <div class="row">
        <span class="status-inline"><span class="sdot ${review.running.mode === "enforce" ? "sdot-pos" : "sdot-warn"}"></span><span class="mono">Running: ${esc(runMode)} · rev ${esc(review.running.revision || "0")}</span></span>
        <span class="spacer"></span>
        <span class="status-inline"><span class="sdot ${review.candidate.mode === "enforce" ? "sdot-pos" : "sdot-warn"}"></span><span class="mono">Candidate: ${esc(candMode)}${diffs.length ? " · draft" : ""}</span></span>
      </div>
      <div class="field-hint">${diffs.length ? `${diffs.length} staged change${diffs.length === 1 ? "" : "s"} awaiting confirmed commit` : "Candidate matches running configuration"}</div>
    </div>
    ${diffs.length ? renderGroupedDiffTable(diffs) : '<div class="empty">No uncommitted changes in candidate datastore</div>'}
    <div id="drawer-val-status" class="field-hint" role="status"></div>`;
  const footHtml = `
    <div class="row">
      <button type="button" class="btn btn-sec btn-sm" data-action="drawer-validate">Validate</button>
      ${diffs.length && !(st.pending_confirm || st.commit_preparing) ? `<button type="button" class="btn btn-neg btn-sm" data-action="drawer-discard" data-generation="${esc(review.candidate.generation)}">Discard draft</button>` : ""}
    </div>
    <div class="row">
      <button type="button" class="btn btn-sec" data-action="close-drawer">Close</button>
      <button type="button" class="btn btn-pri" data-action="drawer-go-commit">Open Commit</button>
    </div>`;
  document.getElementById("drawer-body").innerHTML = bodyHtml;
  document.getElementById("drawer-foot").innerHTML = footHtml;
}

function renderFullSnapshot(cfg, svcs) {
  const fp = cfg.flags_parsed || {};
  const gateItems = [
    ["Operating mode", modeLabels[cfg.mode] || cfg.mode || "observe"],
    ["Challenge TCP", fp.challenge ? "Active" : "Disabled"],
    ["Unregistered UDP", fp.udp_default_drop ? "Drop" : "Pass"],
    ["Unsupported IPv4", fp.unsupported_drop ? "Drop" : "Pass"],
  ];
  const zoneItems = [
    ["Protected host", cfg.protected || "—"],
    ["Outside gateway", cfg.gateway || "—"],
    ["Outside net", `${cfg["outside-net"] || "—"} / ${cfg["outside-mask"] || "—"}`],
    ["Inside net", `${cfg["inside-net"] || "—"} / ${cfg["inside-mask"] || "—"}`],
  ];
  const timerItems = [
    ["Window / Settle", `${fmtNum(cfg.window_ms)} ms / ${fmtNum(cfg.settle_ms)} ms`],
    ["Verify TTL / Probation", `${fmtNum(cfg.ttl_ver)} s / ${fmtNum(cfg.probation)} s`],
    ["Block backoff", `${fmtNum(cfg.block0)} s → ${fmtNum(cfg.blockmax)} s`],
    ["Flow idle / HH", `${fmtNum(cfg.flow_idle)} s / ${cfg.hh_mult}x · esc ${cfg.escalate}`],
    ["L3 scaling (N/S/A)", `${cfg.l3_normal} / ${cfg.l3_suspect} / ${cfg.l3_attack}‰`],
  ];
  const allowList = activeExceptions(cfg);
  const reflList = activeReflPorts(cfg);
  const blocks = cfg.blocks || [];

  const kvCard = (head, rows) => `<div class="snap-card">
    <div class="snap-card-head">${esc(head)}</div>
    <dl class="snap-kv">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
  </div>`;

  const protoRows = (cfg.classes || []).map(c => {
    const cname = CLASS_LABEL[CLASS_NAMES[Number(c.class)]] || `Class ${c.class}`;
    return `<tr>
      <th scope="row" class="snap-proto-name">${esc(cname)}</th>
      <td class="mono" data-label="Model">${esc(MODEL_LABELS[c.model] || c.model)}</td>
      <td class="num" data-label="Floor">${esc(fmtNum(c.floor))}</td>
      <td class="num" data-label="Reserve">${esc(fmtNum(c.reserve))}</td>
      <td class="num" data-label="L1 verified">${esc(bucketLabel(c.l1v))}</td>
      <td class="num" data-label="L3 new">${esc(bucketLabel(c.l3g, c.l3))}</td>
      <td class="num" data-label="L4 total">${esc(bucketLabel(c.l4g, c.l4))}</td>
    </tr>`;
  }).join("");

  const svcSummary = svcs.length
    ? svcs.map(s => `${s.ip}:${s.port}/${s.proto} (${s.role})`).join(", ")
    : "None";
  const blockSummary = blocks.length
    ? blocks.map(b => `${BLOCK_PROTOCOLS[b.class] || b.class} ${b.ip} → ${b.dst} (${b.ports || "any"})`).join("; ")
    : "None";

  return `<div class="snap-grid">
    ${kvCard("Enforcement & gates", gateItems)}
    ${kvCard("Protected host & zones", zoneItems)}
    ${kvCard("Timing & scaling", timerItems)}
    ${kvCard("Exceptions, reflection & lists", [
    ["Source exceptions", allowList.length ? allowList.map(x => x.label).join(", ") : "None"],
    ["Reflection UDP ports", reflList.length ? reflList.map(p => `${p}${REFL_SERVICES[p] ? ` (${REFL_SERVICES[p]})` : ""}`).join(", ") : "None"],
    ["UDP services", svcSummary],
    ["Permanent blocks", blockSummary],
  ])}
  </div>
  <div class="snap-card">
    <div class="snap-card-head">Per-protocol DDoS profiles</div>
    <div class="table-wrap"><table class="policy-table snap-proto-table">
      <thead><tr><th>Class</th><th>Model</th><th class="num">Floor</th><th class="num">Reserve</th><th class="num">L1 verified</th><th class="num">L3 new</th><th class="num">L4 total</th></tr></thead>
      <tbody>${protoRows}</tbody>
    </table></div>
  </div>`;
}

async function fetchRevisionSnapshot(rev) {
  const key = String(rev);
  if (snapshotCache.has(key)) return snapshotCache.get(key);
  const res = await api("GET", `/api/revision?rev=${encodeURIComponent(key)}`);
  if (res.ok) snapshotCache.set(key, res);
  return res;
}

export async function openRevisionDrawer(rev, initialCompare = "parent", initialTab = "diff") {
  const revKey = String(rev);
  openDrawer({
    title: `Commit inspection · rev ${esc(revKey)}`,
    subtitle: "Loading snapshot and lineage…",
    body: '<div class="empty"><span class="spinner" aria-label="Loading"></span></div>',
    footer: '<button type="button" class="btn btn-sec" data-action="close-drawer">Close</button>',
    wide: true,
  });
  const drawer = document.getElementById("side-drawer");
  const loading = document.getElementById("drawer-body").firstElementChild;
  const [snapRes, review] = await Promise.all([
    fetchRevisionSnapshot(revKey),
    state.review?.ok ? Promise.resolve(state.review) : refreshReviewSummary(false),
  ]);
  if (!drawer.open || loading !== document.getElementById("drawer-body").firstElementChild) return;
  if (!snapRes.ok) {
    document.getElementById("drawer-body").innerHTML = `<div class="notice" role="alert">${esc(snapRes.error || "Saved revision unavailable")}</div>`;
    return;
  }
  const meta = snapRes.meta || {};
  const treeId = meta.tree_id || revKey;
  const revs = review?.revisions || [];
  const pending = Boolean(review?.status?.pending_confirm || review?.status?.commit_preparing);
  const parentMeta = meta.parent_rev ? revs.find(r => String(r.revision) === String(meta.parent_rev)) : null;
  const parentTree = parentMeta ? (parentMeta.tree_id || parentMeta.revision) : (meta.parent_rev || "");

  document.getElementById("drawer-title").innerHTML = `<span class="rev-badge">${esc(treeId)}</span><span>Commit ${esc(treeId)}</span>`;
  document.getElementById("drawer-sub").textContent = [
    `rev ${revKey}`,
    modeLabels[meta.mode || snapRes.config?.mode] || meta.mode || "",
    meta.mtime ? fmtRevTime(meta.mtime) : "",
    parentTree ? `parent ${parentTree}` : "root",
    meta.label || "",
  ].filter(Boolean).join(" · ");

  let defaultCompare = initialCompare;
  if (defaultCompare === "parent") {
    defaultCompare = (parentMeta && String(parentMeta.revision) !== revKey) ? `rev:${parentMeta.revision}` : "running";
  }
  let curTab = initialTab;
  let curCompare = defaultCompare;
  let filterText = "";

  const compareOptions = [];
  if (parentMeta && String(parentMeta.revision) !== revKey) {
    compareOptions.push([`rev:${parentMeta.revision}`, `Parent · Commit ${parentTree} (rev ${parentMeta.revision})`]);
  }
  compareOptions.push(["running", `Running policy · Commit ${review?.current_tree_id || review?.running?.revision || "1"}`]);
  compareOptions.push(["candidate", "Candidate draft"]);
  for (const item of revs) {
    if (String(item.revision) === revKey) continue;
    const val = `rev:${item.revision}`;
    if (!compareOptions.some(([v]) => v === val)) {
      compareOptions.push([val, `Commit ${item.tree_id || item.revision} (rev ${item.revision})${item.label ? ` — ${item.label}` : ""}`]);
    }
  }

  document.getElementById("drawer-foot").innerHTML = `
    <span class="drawer-status" id="drawer-status" role="status"></span>
    <div class="row">
      <button type="button" class="btn btn-sec" data-action="close-drawer">Close</button>
      ${pending ? "" : `<button type="button" class="btn btn-pri" data-action="restore-revision" data-rev="${esc(revKey)}">Load commit ${esc(treeId)} into candidate</button>`}
    </div>`;

  async function renderInspectorBody() {
    const bodyEl = document.getElementById("drawer-body");
    if (!drawer.open || !bodyEl) return;
    const tabsHtml = `<div class="view-tabs" role="tablist" aria-label="Revision inspector views">
      <button type="button" class="view-tab" role="tab" id="rev-tab-diff" aria-selected="${curTab === "diff"}" data-tab="diff">Changes (Diff)</button>
      <button type="button" class="view-tab" role="tab" id="rev-tab-full" aria-selected="${curTab === "full"}" data-tab="full">Full configuration</button>
    </div>`;
    if (curTab === "full") {
      bodyEl.innerHTML = `${tabsHtml}${renderFullSnapshot(snapRes.config, snapRes.services || [])}`;
      wireTabClicks();
      return;
    }
    let baseCfg = review?.running || {};
    let baseSvcs = review?.running_services || [];
    let baseTitle = `Running (${review?.current_tree_id || review?.running?.revision || "1"})`;
    if (curCompare === "candidate" && review?.candidate) {
      baseCfg = review.candidate;
      baseSvcs = review.candidate_services || [];
      baseTitle = "Candidate draft";
    } else if (curCompare.startsWith("rev:")) {
      const otherRev = curCompare.slice(4);
      bodyEl.innerHTML = `${tabsHtml}<div class="empty"><span class="spinner" aria-label="Comparing versions"></span></div>`;
      wireTabClicks();
      const baseRes = await fetchRevisionSnapshot(otherRev);
      if (!drawer.open) return;
      if (!baseRes.ok) {
        bodyEl.innerHTML = `${tabsHtml}<div class="notice" role="alert">${esc(baseRes.error || "Comparison revision unavailable")}</div>`;
        wireTabClicks();
        return;
      }
      baseCfg = baseRes.config;
      baseSvcs = baseRes.services || [];
      baseTitle = `Commit ${baseRes.meta?.tree_id || otherRev}`;
    }
    const diffs = changeRows({
      running: baseCfg,
      candidate: snapRes.config,
      running_services: baseSvcs,
      candidate_services: snapRes.services || [],
    });
    const optsHtml = compareOptions.map(([v, lbl]) =>
      `<option value="${esc(v)}"${v === curCompare ? " selected" : ""}>${esc(lbl)}</option>`
    ).join("");
    const diffSection = diffs.length
      ? renderGroupedDiffTable(diffs, filterText, baseTitle, `Commit ${treeId}`)
      : '<div class="empty">No configuration differences between these two versions</div>';
    bodyEl.innerHTML = `${tabsHtml}
      <div class="audit-bar">
        <label class="field"><span>Compare against</span>
          <select id="rev-compare-select">${optsHtml}</select>
        </label>
        <label class="field"><span>Filter changes</span>
          <input id="rev-diff-filter" type="search" value="${esc(filterText)}" placeholder="IP, port, rate, model…" class="table-filter">
        </label>
        <span class="mono ${diffs.length ? "c-warn" : "muted"}">${diffs.length} change${diffs.length === 1 ? "" : "s"}</span>
      </div>
      <div id="rev-diff-table">${diffSection}</div>`;
    wireTabClicks();
    document.getElementById("rev-compare-select")?.addEventListener("change", e => {
      curCompare = e.target.value;
      renderInspectorBody();
    });
    document.getElementById("rev-diff-filter")?.addEventListener("input", e => {
      filterText = e.target.value;
      const wrap = document.getElementById("rev-diff-table");
      if (wrap) {
        wrap.innerHTML = diffs.length
          ? renderGroupedDiffTable(diffs, filterText, baseTitle, `Commit ${treeId}`)
          : '<div class="empty">No configuration differences between these two versions</div>';
      }
    });
  }

  function wireTabClicks() {
    drawer.querySelectorAll("[data-tab]").forEach(btn => {
      btn.addEventListener("click", () => {
        curTab = btn.dataset.tab;
        renderInspectorBody();
      });
    });
  }

  await renderInspectorBody();
}

