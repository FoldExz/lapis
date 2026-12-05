"""Templates and asset registry for the operator console."""

import hashlib
from pathlib import Path


_STATIC_ROOT = Path(__file__).resolve().parent.parent / "static"
_DIST_ASSETS = {
    "dist/assets/app.css": "text/css",
    "dist/assets/app.js": "text/javascript",
    "dist/assets/licenses.md": "text/plain",
    "login-earth.webp": "image/webp",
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
_CSS = (_STATIC_ROOT / "login.css").read_text(encoding="utf-8")

_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Sign in · LAPIS</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpolygon points='16,2 28,8 28,18 16,30 4,18 4,8' fill='%230066b2'/%3E%3Cpolygon points='10,19 7.5,16.5 7.5,16 17.3,6.2 21,8' fill='%23ffffff'/%3E%3Cpolygon points='24.5,13 14.2,23.2 11.5,20.5 23,9 24.5,9.8' fill='%2338bdf8'/%3E%3C/svg%3E">
<style nonce="__NONCE__">""" + _CSS + """</style>
</head>
<body class="login">
<aside class="brand-panel" aria-label="About LAPIS">
  <svg class="brand-art" viewBox="0 0 460 440" preserveAspectRatio="xMaxYMax meet" fill="none" aria-hidden="true" focusable="false">
  <defs>
    <radialGradient id="earthAtmos" cx="42%" cy="42%" r="58%">
      <stop offset="76%" stop-color="#93c5fd" stop-opacity="0"/>
      <stop offset="88%" stop-color="#60a5fa" stop-opacity="0.12"/>
      <stop offset="94%" stop-color="#38bdf8" stop-opacity="0.05"/>
      <stop offset="100%" stop-color="#000000" stop-opacity="0"/>
    </radialGradient>
    <clipPath id="globeClip">
      <circle cx="230" cy="230" r="220"/>
    </clipPath>
  </defs>
  <circle cx="222" cy="222" r="222" fill="url(#earthAtmos)"/>
  <g clip-path="url(#globeClip)">
    <image href="/static/login-earth.webp" x="10" y="10" width="440" height="440" preserveAspectRatio="xMidYMid slice" style="mix-blend-mode: screen;"/>
  </g>
  </svg>
  <header class="brand">
    <svg class="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true" focusable="false">
      <polygon points="16,2 28,8 28,18 16,30 4,18 4,8" fill="#0066b2"/>
      <polygon points="10,19 7.5,16.5 7.5,16 17.3,6.2 21,8" fill="#ffffff"/>
      <polygon points="24.5,13 14.2,23.2 11.5,20.5 23,9 24.5,9.8" fill="#38bdf8"/>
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
  <div class="login-box">
    <h1>Sign in</h1>
    <p class="login-intro">Enter administrator credentials</p>
    <form id="login-form" method="post">
      <div class="login-field" __USERNAME_VISIBILITY__>
        <label for="login-username">Username</label>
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
</main>
<script nonce="__NONCE__">
const form = document.querySelector("#login-form");
const feedback = document.querySelector("#login-feedback");
const submit = form.querySelector('button[type="submit"]');
const usernameInput = form.elements.namedItem("username");
const credentialInput = form.elements.namedItem("password");
const credentialLabel = document.querySelector("#credential-label").textContent.toLowerCase();
const toggle = form.querySelector(".credential-toggle");
const [showIcon, hideIcon] = toggle.querySelectorAll("svg");

toggle.setAttribute("aria-label", `Show ${credentialLabel}`);
toggle.addEventListener("click", () => {
  const visible = credentialInput.type === "password";
  credentialInput.type = visible ? "text" : "password";
  toggle.setAttribute("aria-label", `${visible ? "Hide" : "Show"} ${credentialLabel}`);
  showIcon.toggleAttribute("hidden", visible);
  hideIcon.toggleAttribute("hidden", !visible);
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  submit.textContent = "Signing in…";
  feedback.textContent = "";
  const password = credentialInput.value;
  const payload = usernameInput.hidden ? {token: password} : {username: usernameInput.value.trim(), password};
  try {
    const response = await fetch("/api/login", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Requested-With": "lapis-webui"},
      body: JSON.stringify(payload)
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.error || "Sign-in failed");
    location.reload();
  } catch (error) {
    feedback.textContent = error.message;
    submit.textContent = "Sign in";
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
<title>LAPIS · Command Center</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpolygon points='16,2 28,8 28,18 16,30 4,18 4,8' fill='%230066b2'/%3E%3Cpolygon points='10,19 7.5,16.5 7.5,16 17.3,6.2 21,8' fill='%23ffffff'/%3E%3Cpolygon points='24.5,13 14.2,23.2 11.5,20.5 23,9 24.5,9.8' fill='%2338bdf8'/%3E%3C/svg%3E">
<link rel="stylesheet" href="/static/dist/assets/app.css?v=__ASSET_VER__">
<script type="module" nonce="__NONCE__" src="/static/dist/assets/app.js?v=__ASSET_VER__"></script>
</head>
<body data-grafana-url="__GRAFANA_URL__">
<div id="app"><main class="workspace">Loading Command Center…</main></div>
<noscript>JavaScript is required for the operator console.</noscript>
</body>
</html>"""

# Public import used by existing Python clients and test code.
_APP_HTML = _APP_SHELL_HTML
