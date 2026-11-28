"""HTML shell templates and in-memory static asset cache (zero disk I/O per request)."""

import hashlib
from pathlib import Path

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_ASSET_SPECS = [
    ("/static/app.css", "app.css", "text/css; charset=utf-8"),
    ("/static/js/core.js", "js/core.js", "text/javascript; charset=utf-8"),
    ("/static/js/charts.js", "js/charts.js", "text/javascript; charset=utf-8"),
    ("/static/js/pages-monitor.js", "js/pages-monitor.js", "text/javascript; charset=utf-8"),
    ("/static/js/policy.js", "js/policy.js", "text/javascript; charset=utf-8"),
    ("/static/js/acl-commit.js", "js/acl-commit.js", "text/javascript; charset=utf-8"),
    ("/static/js/app.js", "js/app.js", "text/javascript; charset=utf-8"),
]


def _load_static_assets():
    assets = {}
    digest = hashlib.sha256()
    texts = []
    for url_path, rel_path, content_type in _ASSET_SPECS:
        raw = (_STATIC_DIR / rel_path).read_bytes()
        etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
        assets[url_path] = (raw, content_type, etag)
        digest.update(raw)
        texts.append(raw.decode("utf-8"))
    return assets, digest.hexdigest()[:8], "\n".join(texts)


STATIC_ASSETS, ASSET_VERSION, _STATIC_TEXT = _load_static_assets()

_LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<title>Sign in — LAPIS</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<style nonce="__NONCE__">
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  color-scheme:dark;
  --bg:#161719;
  --surface:#1d1e20;
  --raised:#262729;
  --line:#383a3e;
  --line-hi:#777a81;
  --text:#ededee;
  --text-2:#c3c4c8;
  --accent:#94baff;
  --neg:#fda4af;
  --ease:cubic-bezier(0.22,1,0.36,1);
  --font:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
html,body{min-height:100%;background:var(--bg);color:var(--text);font:400 16px/1.5 var(--font)}
body{min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px 16px}
.card{width:100%;max-width:432px;background:var(--surface);border:1px solid var(--line);
  border-radius:16px;padding:32px}
.brand{display:flex;align-items:center;gap:8px;color:var(--text-2);font-weight:600;margin-bottom:24px}
.brand svg{flex-shrink:0}
h1{font-size:clamp(24px,4vw,28px);font-weight:600;line-height:1.2}
.sub{color:var(--text-2);font-size:15px;margin:8px 0 24px}
.field{margin-bottom:16px}
label{display:block;font-size:14px;font-weight:500;color:var(--text);margin-bottom:6px}
input[type=password],input[type=text]{width:100%;height:44px;padding:0 12px;border-radius:8px;border:1px solid var(--line-hi);
  background:var(--raised);color:var(--text);font:400 16px var(--font);
  transition:border-color 150ms var(--ease)}
input[type=password]:focus-visible,input[type=text]:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.btn{width:100%;height:44px;margin-top:8px;padding:0 16px;border:none;border-radius:8px;
  background:#ededee;color:#18191b;font:600 15px var(--font);cursor:pointer;
  transition:opacity 150ms var(--ease),transform 150ms var(--ease)}
.btn:hover:not(:disabled){opacity:.9}
.btn:active:not(:disabled){transform:scale(0.98)}
.btn:disabled{opacity:.5;cursor:wait}
.btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.err{margin-top:12px;font-size:14px;color:var(--neg);display:none}
.err.show{display:block}
@media(max-width:480px){.card{padding:24px}}
</style>
</head>
<body>
<main class="card" aria-labelledby="login-title">
  <div class="brand">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
    <span>LAPIS</span>
  </div>
  <h1 id="login-title">Sign in to LAPIS</h1>
  <p class="sub">XDP monitoring and policy management</p>
  <form id="login-form" novalidate>
    <div class="field" __USERNAME_VISIBILITY__>
      <label for="username-input">Username</label>
      <input id="username-input" name="username" type="text" autocomplete="username">
    </div>
    <div class="field">
      <label for="token-input">__CREDENTIAL_LABEL__</label>
      <input id="token-input" name="password" type="password" autocomplete="current-password" required>
    </div>
    <button class="btn" type="submit" id="login-btn">Sign in</button>
    <div class="err" id="login-err" role="alert" aria-live="assertive"></div>
  </form>
</main>
<script nonce="__NONCE__">
"use strict";
const form = document.getElementById("login-form");
const inp  = document.getElementById("token-input");
const user = document.getElementById("username-input");
const err  = document.getElementById("login-err");
const btn  = document.getElementById("login-btn");
const tokenLogin = user.closest("[hidden]") !== null;

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  err.classList.remove("show");
  const password = inp.value;
  const username = user.value.trim();
  if (!password || (!tokenLogin && !username)) {
    err.textContent = tokenLogin ? "Enter your access token" : "Enter your username and password";
    err.classList.add("show");
    ((!tokenLogin && !username) ? user : inp).focus();
    return;
  }
  btn.disabled = true;
  btn.textContent = "Signing in";
  try {
    const r = await fetch("/api/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-Requested-With": "lapis-webui"},
      body: JSON.stringify(tokenLogin ? {token: password.trim()} : {username, password}),
    });
    const d = await r.json();
    if (r.ok && d.ok) {
      window.location.reload();
    } else {
      err.textContent = d.error || "Sign-in failed";
      err.classList.add("show");
      inp.select();
    }
  } catch (_) {
    err.textContent = "Cannot reach WebUI server";
    err.classList.add("show");
  } finally {
    btn.disabled = false;
    btn.textContent = "Sign in";
  }
});
</script>
</body>
</html>
"""

_APP_SHELL_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<title>LAPIS</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<link rel="stylesheet" nonce="__NONCE__" href="/static/app.css?v=__ASSET_VER__">
<link rel="modulepreload" href="/static/js/core.js">
<link rel="modulepreload" href="/static/js/charts.js">
<link rel="modulepreload" href="/static/js/pages-monitor.js">
<link rel="modulepreload" href="/static/js/policy.js">
<link rel="modulepreload" href="/static/js/acl-commit.js">
<link rel="modulepreload" href="/static/js/app.js?v=__ASSET_VER__">
</head>
<body data-grafana-url="__GRAFANA_URL__">
<a class="skip-link" href="#content">Skip to main content</a>
<div id="backdrop" data-action="close-nav"></div>

<div id="app">
  <aside id="sidebar" aria-label="Primary navigation">
    <div class="brand">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 5v8l-8 5-8-5V8z"/><path d="M4 8l8 4 8-4M12 12v9"/></svg>
      <span class="brand-word">LAPIS</span>
      <span class="brand-sub">v__VERSION__</span>
      <button type="button" class="nav-close" data-action="close-nav" aria-label="Close menu">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>

    <nav class="nav-wrap" aria-label="Console sections">
      <div class="nav-heading">Monitor</div>
      <div class="nav-list">
        <button type="button" class="nav-btn" data-action="nav" data-page="dashboard" aria-current="page">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>
          <span>Overview</span>
        </button>
        <button type="button" class="nav-btn" data-action="nav" data-page="history">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>
          <span>History</span>
        </button>
      </div>

      <div class="nav-heading">Policy</div>
      <div class="nav-list">
        <button type="button" class="nav-btn" data-action="nav" data-page="config">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>DDoS policy</span>
        </button>
        <button type="button" class="nav-btn" data-action="nav" data-page="acl">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>
          <span>Blocklist</span>
          <span id="nav-blk-count" class="nav-meta" hidden></span>
        </button>
      </div>

      <div class="nav-heading">Network & system</div>
      <div class="nav-list">
        <button type="button" class="nav-btn" data-action="nav" data-page="interfaces">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h4"/></svg>
          <span>Interfaces</span>
        </button>
        <button type="button" class="nav-btn" data-action="nav" data-page="commit">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
          <span>Commit</span>
          <span id="pending-tag" class="nav-meta" hidden>pending</span>
        </button>
        <button type="button" class="nav-btn" data-action="nav" data-page="guide">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2.1-3 4m.1 3h.01"/></svg>
          <span>Operator guide</span>
        </button>
      </div>
    </nav>

    <div class="sidebar-foot">
      <div class="foot-actions">
        <button type="button" class="btn btn-sec btn-sm flex-one" data-action="toggle-theme" id="theme-btn">Light</button>
        <button type="button" class="btn btn-sec btn-sm flex-one" data-action="logout">Sign out</button>
      </div>
    </div>
  </aside>

  <div id="main-wrap">
    <header id="topbar">
      <button type="button" class="menu-toggle" data-action="open-nav" aria-label="Open menu" aria-expanded="false" aria-controls="sidebar">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
      <button type="button" class="nav-toggle" data-action="toggle-sidebar" aria-label="Hide sidebar" title="Hide sidebar (Ctrl+B)" aria-controls="sidebar" aria-expanded="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="9" y1="4" x2="9" y2="20"/></svg>
      </button>
      <span class="topbar-title"><span class="crumb-root">LAPIS</span><span class="crumb-sep" aria-hidden="true">/</span><span id="top-crumb">Overview</span></span>
      <button type="button" class="cmd-btn" data-action="open-palette" aria-label="Command palette">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        <span class="cmd-label">Find a page</span>
        <kbd>Ctrl K</kbd>
      </button>
      <span id="top-path" class="top-meta">Standby</span>
      <span class="top-sep" aria-hidden="true"></span>
      <span id="top-state" class="top-meta" role="status" aria-live="polite"><span class="sdot"></span><span>Connecting</span></span>
      <button type="button" id="top-commit" class="commit-chip" data-action="open-diff-drawer" aria-label="Configuration commit status" hidden>
        <span class="sdot"></span><span id="top-commit-label">Synced</span>
      </button>
    </header>

    <main id="content" tabindex="-1"><div id="page-content"></div></main>
  </div>
</div>

<div id="toasts" role="status" aria-live="polite" aria-atomic="false"></div>

<dialog id="confirm-dialog" class="modal" aria-labelledby="dlg-title" aria-describedby="dlg-msg">
  <div class="dlg-head" id="dlg-title">Confirm action</div>
  <div class="dlg-body" id="dlg-msg"></div>
  <div class="dlg-foot">
    <button type="button" class="btn btn-sec" data-action="dlg-cancel">Cancel</button>
    <button type="button" class="btn btn-neg" id="dlg-ok" data-action="dlg-confirm">Confirm</button>
  </div>
</dialog>

<dialog id="side-drawer" class="drawer" aria-labelledby="drawer-title">
  <div class="drawer-head">
    <div class="drawer-title-wrap">
      <div class="drawer-title" id="drawer-title" tabindex="-1">Configure</div>
      <div class="drawer-sub" id="drawer-sub"></div>
    </div>
    <button type="button" class="drawer-close" data-action="close-drawer" aria-label="Close panel">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
    </button>
  </div>
  <div class="drawer-body" id="drawer-body"></div>
  <div class="drawer-foot" id="drawer-foot"></div>
</dialog>

<dialog id="palette-dialog" class="palette" aria-label="Command palette">
  <input id="pal-input" class="pal-input" type="search" placeholder="Jump to page or command" autocomplete="off">
  <div id="pal-list" class="pal-list" role="listbox"></div>
</dialog>

<script type="module" nonce="__NONCE__" src="/static/js/app.js?v=__ASSET_VER__"></script>
</body>
</html>
"""

# Combined markup + static stylesheet/modules for automated design/security invariant checks
_APP_HTML = _APP_SHELL_HTML + "\n" + _STATIC_TEXT
