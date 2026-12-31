"""Templates and asset registry for the operator console."""

import hashlib
from pathlib import Path


_STATIC_ROOT = next((p for p in (Path(__file__).resolve().parent.parent / "static", Path(__file__).resolve().parents[2] / "static") if p.is_dir()), Path(__file__).resolve().parent.parent / "static")
_DIST_ASSETS = {
    "dist/assets/app.css": "text/css",
    "dist/assets/app.js": "text/javascript",
    "dist/assets/licenses.md": "text/plain",
    "login_earth.webp": "image/webp",
    "fonts/ibm-plex-sans-400.woff2": "font/woff2",
    "fonts/ibm-plex-sans-500.woff2": "font/woff2",
    "fonts/ibm-plex-sans-600.woff2": "font/woff2",
    "fonts/ibm-plex-sans-700.woff2": "font/woff2",
}


def _assets():
    result = {}
    version = hashlib.sha256()
    for name, mime in _DIST_ASSETS.items():
        body = (_STATIC_ROOT / name).read_bytes()
        version.update(body)
        ctype = mime if mime.startswith(("image/", "font/")) else f"{mime}; charset=utf-8"
        result[f"/static/{name}"] = (body, ctype,
                                     f'"{hashlib.sha256(body).hexdigest()[:16]}"')
    return result, version.hexdigest()[:12]


STATIC_ASSETS, ASSET_VERSION = _assets()
_TOKENS_CSS = (_STATIC_ROOT / "tokens.css").read_text(encoding="utf-8")
_CSS = _TOKENS_CSS + "\n" + (_STATIC_ROOT / "login.css").read_text(encoding="utf-8")

_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Sign in · LAPIS</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpolygon points='16,17.5 29,22.5 16,29 3,22.5' fill='%239A3412'/%3E%3Cpolygon points='16,11.5 29,16.5 16,22.5 3,16.5' fill='%23F97316'/%3E%3Cpolygon points='16,3 29,10 16,16.5 3,10' fill='%23F4F4F5'/%3E%3C/svg%3E">
<style nonce="__NONCE__">""" + _CSS + """
.login .lang-btn[aria-pressed="true"], .login .primary { background: var(--palette-copper-700); }
.login .primary:hover:not(:disabled) { background: var(--palette-copper-800); }
</style>
<script nonce="__NONCE__">
try {
  const t = localStorage.getItem("lapis-workspace-theme");
  if (t === "dark" || t === "light") document.documentElement.dataset.theme = t;
} catch {}
</script>
</head>
<body class="login">
<aside class="brand-panel" aria-label="About LAPIS">
  <svg class="brand-art" viewBox="0 0 460 440" preserveAspectRatio="xMaxYMax meet" fill="none" aria-hidden="true" focusable="false">
  <defs>
    <radialGradient id="earthAtmos" cx="42%" cy="42%" r="58%">
      <stop offset="74%" stop-color="#fdba74" stop-opacity="0"/>
      <stop offset="87%" stop-color="#f97316" stop-opacity="0.14"/>
      <stop offset="94%" stop-color="#ea580c" stop-opacity="0.06"/>
      <stop offset="100%" stop-color="#000000" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="earthWarmTint" cx="38%" cy="34%" r="68%">
      <stop offset="0%" stop-color="#fb923c" stop-opacity="0.10"/>
      <stop offset="65%" stop-color="#ea580c" stop-opacity="0.07"/>
      <stop offset="100%" stop-color="#9a3412" stop-opacity="0.16"/>
    </radialGradient>
    <clipPath id="globeClip">
      <circle cx="230" cy="230" r="220"/>
    </clipPath>
  </defs>
  <circle cx="222" cy="222" r="222" fill="url(#earthAtmos)"/>
  <g clip-path="url(#globeClip)">
    <image class="login-earth-blend" href="/static/login_earth.webp" x="10" y="10" width="440" height="440" preserveAspectRatio="xMidYMid slice"/>
    <circle cx="230" cy="230" r="220" fill="url(#earthWarmTint)"/>
  </g>
  </svg>
  <header class="brand">
    <svg class="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true" focusable="false">
      <polygon points="16,17.5 29,22.5 16,29 3,22.5" fill="#9A3412"/>
      <polygon points="16,11.5 29,16.5 16,22.5 3,16.5" fill="#F97316"/>
      <polygon points="16,3 29,10 16,16.5 3,10" fill="#F4F4F5"/>
    </svg>
    <span>LAPIS</span>
  </header>
  <p class="brand-subtitle">Layered Admission and Protection In&#8209;Kernel&nbsp;System</p>
  <div class="brand-copy">
    <h2>eBPF/XDP <span>DDoS Mitigation</span></h2>
    <p>Layered Admission and Protection In&#8209;Kernel&nbsp;System.</p>
  </div>
</aside>
<main class="login-panel">
  <div class="login-topbar">
    <span aria-hidden="true"></span>
    <div class="lang-toggle" role="group" aria-label="Language">
      <button type="button" class="lang-btn" data-lang="en" aria-pressed="true">EN</button>
      <span class="lang-sep" aria-hidden="true">|</span>
      <button type="button" class="lang-btn" data-lang="id" aria-pressed="false">ID</button>
    </div>
  </div>
  <div class="login-box">
    <h1 id="login-heading">Sign in</h1>
    <p class="login-intro" id="login-intro">Enter administrator credentials</p>
    <form id="login-form" method="post">
      <div class="login-field" __USERNAME_VISIBILITY__>
        <label for="login-username" id="username-label">Username</label>
        <input id="login-username" name="username" autocomplete="username" __USERNAME_VISIBILITY__>
      </div>
      <div class="login-field">
        <label for="login-password" id="credential-label">__CREDENTIAL_LABEL__</label>
        <div class="credential-input">
          <input id="login-password" name="password" type="password" autocomplete="current-password" required>
          <button class="credential-toggle" type="button" aria-label="Show __CREDENTIAL_LABEL__" aria-controls="login-password">
            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true" focusable="false">
              <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z"/>
              <circle cx="12" cy="12" r="2.5"/>
            </svg>
            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true" focusable="false" hidden>
              <path d="M3 3l18 18M9.9 6.2c.7-.1 1.4-.2 2.1-.2 6.5 0 10 6 10 6a15 15 0 0 1-3 3.4M6.1 7.9A17 17 0 0 0 2 12s3.5 6 10 6c1.7 0 3.2-.4 4.5-1"/>
            </svg>
          </button>
        </div>
      </div>
      <button class="primary" type="submit">Sign in</button>
    </form>
    <p id="login-feedback" role="alert"></p>
  </div>
  <footer class="login-footer"><span class="login-footer-brand">© 2026 LAPIS.</span><span class="login-footer-license">Dual-licensed under BSD-2-Clause and GPL-2.0.</span></footer>
</main>
<script nonce="__NONCE__">
const form = document.querySelector("#login-form");
const feedback = document.querySelector("#login-feedback");
const submit = form.querySelector('button[type="submit"]');
const usernameInput = form.elements.namedItem("username");
const credentialInput = form.elements.namedItem("password");
const headingEl = document.querySelector("#login-heading");
const introEl = document.querySelector("#login-intro");
const usernameLabelEl = document.querySelector("#username-label");
const credentialLabelEl = document.querySelector("#credential-label");
const securityChipEl = document.querySelector("#login-security-chip");
const securityTextEl = document.querySelector("#login-security-text");
const toggle = form.querySelector(".credential-toggle");
const [showIcon, hideIcon] = toggle.querySelectorAll("svg");
const langButtons = document.querySelectorAll(".lang-btn");

const isTokenMode = usernameInput.hidden;
const isTls = location.protocol === "https:";
if (securityChipEl) securityChipEl.dataset.tls = isTls ? "true" : "false";

const I18N = {
  en: {
    title: "Sign in · LAPIS",
    heading: "Sign in",
    intro: isTokenMode ? "Enter operator access token" : "Enter administrator credentials",
    username: "Username",
    credential: isTokenMode ? "Access token" : "Password",
    submit: "Sign in",
    submitting: "Signing in…",
    show: "Show",
    hide: "Hide",
    failed: "Sign-in failed",
    chipTls: "TLS Encrypted · 8h / 1h Idle Session",
    chipLocal: "Local Session · 8h / 1h Idle Timeout",
  },
  id: {
    title: "Masuk · LAPIS",
    heading: "Masuk",
    intro: isTokenMode ? "Masukkan token akses operator" : "Masukkan kredensial administrator",
    username: "Nama pengguna",
    credential: isTokenMode ? "Token akses" : "Kata sandi",
    submit: "Masuk",
    submitting: "Sedang masuk…",
    show: "Tampilkan",
    hide: "Sembunyikan",
    failed: "Gagal masuk",
    chipTls: "TLS Terenkripsi · Sesi 8j / 1j Idle",
    chipLocal: "Sesi Lokal · Batas 8j / 1j Idle",
  },
};

let currentLang = "en";
try {
  const stored = localStorage.getItem("lapis-language") || localStorage.getItem("lapis-lang");
  if (stored === "id" || stored === "en") currentLang = stored;
} catch {}

function updateToggleAria() {
  const dict = I18N[currentLang];
  const visible = credentialInput.type === "text";
  toggle.setAttribute("aria-label", `${visible ? dict.hide : dict.show} ${dict.credential.toLowerCase()}`);
}

function applyLang(lang) {
  currentLang = lang === "id" ? "id" : "en";
  const dict = I18N[currentLang];
  document.documentElement.lang = currentLang;
  document.title = dict.title;
  headingEl.textContent = dict.heading;
  introEl.textContent = dict.intro;
  if (usernameLabelEl) usernameLabelEl.textContent = dict.username;
  credentialLabelEl.textContent = dict.credential;
  if (!submit.disabled) submit.textContent = dict.submit;
  if (securityTextEl) securityTextEl.textContent = isTls ? dict.chipTls : dict.chipLocal;
  updateToggleAria();
  langButtons.forEach(btn => {
    btn.setAttribute("aria-pressed", btn.dataset.lang === currentLang ? "true" : "false");
  });
  try {
    localStorage.setItem("lapis-language", currentLang);
  } catch {}
}

langButtons.forEach(btn => {
  btn.addEventListener("click", () => applyLang(btn.dataset.lang));
});

applyLang(currentLang);

toggle.addEventListener("click", () => {
  const visible = credentialInput.type === "password";
  credentialInput.type = visible ? "text" : "password";
  updateToggleAria();
  showIcon.toggleAttribute("hidden", visible);
  hideIcon.toggleAttribute("hidden", !visible);
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (submit.disabled) return;
  const dict = I18N[currentLang];
  submit.disabled = true;
  submit.textContent = dict.submitting;
  feedback.textContent = "";
  const password = credentialInput.value;
  const payload = usernameInput.hidden ? {token: password} : {username: usernameInput.value.trim(), password};
  try {
    const response = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Requested-With": "lapis-webui"},
      body: JSON.stringify(payload)
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.detail || result.error || dict.failed);
    location.reload();
  } catch (error) {
    feedback.textContent = error.message;
    submit.textContent = I18N[currentLang].submit;
    submit.disabled = false;
  }
});
</script>
</body>
</html>"""

_APP_SHELL_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>LAPIS · Overview</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpolygon points='16,17.5 29,22.5 16,29 3,22.5' fill='%239A3412'/%3E%3Cpolygon points='16,11.5 29,16.5 16,22.5 3,16.5' fill='%23F97316'/%3E%3Cpolygon points='16,3 29,10 16,16.5 3,10' fill='%23F4F4F5'/%3E%3C/svg%3E">
<link rel="stylesheet" href="/static/dist/assets/app.css?v=__ASSET_VER__">
<script type="module" nonce="__NONCE__" src="/static/dist/assets/app.js?v=__ASSET_VER__"></script>
</head>
<body data-grafana-url="__GRAFANA_URL__">
<div id="app"><main class="workspace">Loading LAPIS…</main></div>
<noscript>JavaScript is required for the operator console.</noscript>
</body>
</html>"""

# Public import used by existing Python clients and test code.
_APP_HTML = _APP_SHELL_HTML
