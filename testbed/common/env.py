"""Zero-dependency .env loader and cross-directory sys.path setup for the LAPIS 3-node testbed."""
import os
from pathlib import Path
import sys

TESTBED_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTBED_DIR.parent
DEFAULT_ENV_FILE = TESTBED_DIR / "config.env"


def setup_paths():
    """Ensure common, node1, node2, and node3 are importable from any working directory."""
    for sub in ("common", "node1", "node2", "node3"):
        p = str(TESTBED_DIR / sub)
        if p not in sys.path:
            sys.path.insert(0, p)


def load_env(env_path=None, override=False):
    """Parse KEY=VALUE lines from testbed/config.env (or LAPIS_ENV) into a dict and os.environ."""
    target = Path(env_path or os.environ.get("LAPIS_ENV") or DEFAULT_ENV_FILE)
    loaded = {}
    if not target.is_file():
        return loaded
    for raw in target.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        os.environ.setdefault("LAPIS_REPO_ROOT", str(REPO_ROOT))
        val = os.path.expandvars(val)
        loaded[key] = val
        if override or key not in os.environ:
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
