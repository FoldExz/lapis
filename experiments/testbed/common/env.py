"""Zero-dependency .env loader and cross-directory sys.path setup for the LAPIS 3-node testbed."""
import os
import pwd
from pathlib import Path
import re
import sys
from string import Template

_SHELL_DEFAULT_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}")


def _expand_shell_value(val, expansion_env):
    def _repl(match):
        name, default = match.group(1), match.group(2)
        cur = expansion_env.get(name)
        return cur if cur else default

    expanded = _SHELL_DEFAULT_RE.sub(_repl, val)
    return Template(expanded).safe_substitute(expansion_env)

TESTBED_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTBED_DIR.parents[1]
DEFAULT_ENV_FILE = TESTBED_DIR / "config.env"
DEFAULT_ENV_EXAMPLE = TESTBED_DIR / "config.env.example"


def setup_paths():
    """Ensure common, node1, node2, and node3 are importable from any working directory."""
    for sub in ("common", "node1", "node2", "node3"):
        p = str(TESTBED_DIR / sub)
        if p not in sys.path:
            sys.path.insert(0, p)


def load_env(env_path=None, override=False, *, mutate_environ=True, base_env=None):
    """Parse KEY=VALUE lines from testbed/config.env (or LAPIS_ENV) into a dict (and optionally os.environ)."""
    source_env = os.environ if base_env is None else base_env
    explicit = env_path or source_env.get("LAPIS_ENV")
    if explicit:
        target = Path(explicit)
    else:
        target = DEFAULT_ENV_FILE if DEFAULT_ENV_FILE.is_file() else DEFAULT_ENV_EXAMPLE
    loaded = {}
    if not target.is_file():
        return loaded
    if mutate_environ:
        os.environ.setdefault("LAPIS_REPO_ROOT", str(REPO_ROOT))
    expansion_env = dict(source_env)
    expansion_env.setdefault("LAPIS_REPO_ROOT", str(REPO_ROOT))
    sudo_user = expansion_env.get("SUDO_USER")
    if sudo_user:
        try:
            expansion_env["HOME"] = pwd.getpwnam(sudo_user).pw_dir
        except KeyError as exc:
            raise RuntimeError(f"SUDO_USER {sudo_user!r} is not a local account") from exc
    for raw in target.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        val = _expand_shell_value(val, expansion_env)
        loaded[key] = val
        expansion_env[key] = val
        if mutate_environ and (override or key not in os.environ):
            os.environ[key] = val
    return loaded


def get_env(key, default=None):
    return os.environ.get(key, default)


def get_env_int(key, default=0):
    val = os.environ.get(key)
    if val is None or val == "":
        return default
    return int(val)


def get_env_list(key, default=()):
    val = os.environ.get(key)
    if not val:
        return list(default)
    return [x.strip() for x in val.split(",") if x.strip()]


setup_paths()
load_env()
