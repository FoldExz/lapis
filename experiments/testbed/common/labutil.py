"""Small helpers shared by the 3-node testbed programs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env as _env  # noqa: F401  (auto-loads experiments/testbed/config.env and sets sys.path)

ROOT = Path(os.environ.get("LAPIS_LAB_ROOT", str(Path.home() / "lapis-lab")))


def run(argv, check=True, timeout=30):
    """Run an argv list (never a shell string) and return CompletedProcess with text output."""
    if not isinstance(argv, (list, tuple)) or not all(isinstance(a, str) for a in argv):
        raise TypeError("argv must be a list of strings")
    return subprocess.run(list(argv), check=check, capture_output=True, text=True, timeout=timeout)


def save(path, record):
    """Atomic JSON write: unique temp file, fsync, rename, fsync directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp",
                                     delete=False, encoding="utf-8") as f:
        tmp = Path(f.name)
        try:
            json.dump(record, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stamp():
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot_id = "unknown"
    return {"boot_id": boot_id, "wall_ns": time.time_ns(), "mono_ns": time.monotonic_ns()}


def monotonic_clock_id():
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    time_namespace = os.stat("/proc/self/ns/time").st_ino
    return f"{boot_id}/{time_namespace}"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_proc_stat():
    """Read aggregate and per-core CPU counters for one coherent procfs snapshot."""
    cpus = {}
    keys = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    try:
        for line in Path("/proc/stat").read_text().splitlines():
            if not line.strip():
                continue
            label, *fields = line.split()
            if label != "cpu" and not (label.startswith("cpu") and label[3:].isdigit()):
                continue
            vals = [int(value) for value in fields[:8]]
            if len(vals) < 7:
                continue
            counters = dict(zip(keys, vals))
            counters["total"] = sum(vals)
            counters["active"] = counters["total"] - counters["idle"] - counters["iowait"]
            cpus[label] = counters
    except (OSError, ValueError):
        return None
    aggregate = cpus.pop("cpu", None)
    return {**aggregate, "per_core": cpus} if aggregate is not None else None


def read_proc_meminfo():
    """Read MemTotal, MemFree, MemAvailable, Buffers, Cached, Slab (in KiB) from /proc/meminfo."""
    path = Path("/proc/meminfo")
    if not path.is_file():
        return None
    wanted = {
        "MemTotal": "mem_total_kb",
        "MemFree": "mem_free_kb",
        "MemAvailable": "mem_avail_kb",
        "Buffers": "buffers_kb",
        "Cached": "cached_kb",
        "Slab": "slab_kb",
    }
    out = {}
    try:
        for line in path.read_text().splitlines():
            key, _, rest = line.partition(":")
            if key in wanted:
                parts = rest.strip().split()
                if parts:
                    out[wanted[key]] = int(parts[0])
    except (OSError, ValueError):
        return None
    if "mem_total_kb" in out and "mem_avail_kb" in out:
        out["mem_used_kb"] = max(0, out["mem_total_kb"] - out["mem_avail_kb"])
    return out or None


def read_proc_loadavg():
    """Read 1m/5m/15m load averages from /proc/loadavg."""
    path = Path("/proc/loadavg")
    if not path.is_file():
        return None
    try:
        parts = path.read_text().strip().split()
        if len(parts) >= 3:
            return {"load1": float(parts[0]), "load5": float(parts[1]), "load15": float(parts[2])}
    except (OSError, ValueError):
        return None
    return None


def read_host_metrics():
    """Capture an O(1), zero-polling host snapshot of CPU ticks, memory (KiB), and loadavg."""
    return {
        "wall_ns": time.time_ns(),
        "cpu": read_proc_stat(),
        "mem": read_proc_meminfo(),
        "loadavg": read_proc_loadavg(),
    }


def _read_single_pid_stats(pid):
    stat_p = Path(f"/proc/{pid}/stat")
    status_p = Path(f"/proc/{pid}/status")
    info = {"pid": int(pid)}
    try:
        st = stat_p.read_text()
        lparen = st.find("(")
        rparen = st.rfind(")")
        if lparen < 0 or rparen < 0:
            return None
        info["comm"] = st[lparen + 1:rparen]
        after = st[rparen + 2:].split()
        # after[1]=ppid, after[11]=utime, after[12]=stime
        info["ppid"] = int(after[1])
        info["utime_ticks"] = int(after[11])
        info["stime_ticks"] = int(after[12])
        info["cpu_ticks"] = info["utime_ticks"] + info["stime_ticks"]
    except (OSError, ValueError, IndexError):
        return None
    try:
        for line in status_p.read_text().splitlines():
            if line.startswith("VmRSS:"):
                info["rss_kb"] = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                info["hwm_kb"] = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return info


def read_proc_tree_stats(root_pid):
    """Read kernel-tracked RSS, Peak RSS (VmHWM), and CPU ticks for root_pid (preferring non-sudo descendants)."""
    if not isinstance(root_pid, int) or root_pid <= 0:
        return None
    all_procs = {}
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            st = _read_single_pid_stats(int(entry.name))
            if st:
                all_procs[st["pid"]] = st
    except OSError:
        pass
    if root_pid not in all_procs:
        st = _read_single_pid_stats(root_pid)
        if st:
            all_procs[root_pid] = st
    tree_pids = {root_pid}
    added = True
    while added:
        added = False
        for pid, st in all_procs.items():
            if pid not in tree_pids and st.get("ppid") in tree_pids:
                tree_pids.add(pid)
                added = True
    descendants = [all_procs[p] for p in sorted(tree_pids) if p in all_procs and p != root_pid]
    non_sudo = [t for t in descendants if t.get("comm") != "sudo"]
    targets = non_sudo if non_sudo else (descendants if descendants else ([all_procs[root_pid]] if root_pid in all_procs else []))
    if not targets:
        return None
    return {
        "root_pid": int(root_pid),
        "pids": [t["pid"] for t in targets],
        "comms": [t.get("comm", "") for t in targets],
        "rss_kb": sum(t.get("rss_kb", 0) for t in targets),
        "hwm_kb": sum(t.get("hwm_kb", 0) for t in targets),
        "utime_ticks": sum(t.get("utime_ticks", 0) for t in targets),
        "stime_ticks": sum(t.get("stime_ticks", 0) for t in targets),
        "cpu_ticks": sum(t.get("cpu_ticks", 0) for t in targets),
    }


def summarize_host_delta(before, after):
    """Compute CPU%, softirq%, steal%, memory (MB/%), and load1 from before/after procfs snapshots."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return None
    out = {}
    cb, ca = before.get("cpu"), after.get("cpu")
    if isinstance(cb, dict) and isinstance(ca, dict):
        dtot = ca.get("total", 0) - cb.get("total", 0)
        if dtot > 0:
            out["cpu_util_pct"] = round(100.0 * (ca.get("active", 0) - cb.get("active", 0)) / dtot, 3)
            out["softirq_pct"] = round(100.0 * (ca.get("softirq", 0) - cb.get("softirq", 0)) / dtot, 3)
            out["steal_pct"] = round(100.0 * (ca.get("steal", 0) - cb.get("steal", 0)) / dtot, 3)
            out["total_ticks"] = dtot
            out["active_ticks"] = ca.get("active", 0) - cb.get("active", 0)
        before_cores, after_cores = cb.get("per_core", {}), ca.get("per_core", {})
        loads = []
        for core in before_cores.keys() & after_cores.keys():
            old, new = before_cores[core], after_cores[core]
            ticks = new["total"] - old["total"]
            active = new["active"] - old["active"]
            if ticks > 0 and 0 <= active <= ticks:
                loads.append(100.0 * active / ticks)
        if loads:
            out["max_core_util_pct"] = round(max(loads), 3)
    mb, ma = before.get("mem"), after.get("mem")
    if isinstance(mb, dict) and isinstance(ma, dict):
        tot_kb = ma.get("mem_total_kb") or mb.get("mem_total_kb") or 0
        if tot_kb > 0:
            out["mem_total_mb"] = round(tot_kb / 1024.0, 1)
            if "mem_used_kb" in mb:
                out["mem_used_mb_before"] = round(mb["mem_used_kb"] / 1024.0, 1)
            if "mem_used_kb" in ma:
                out["mem_used_mb_after"] = round(ma["mem_used_kb"] / 1024.0, 1)
                out["mem_used_pct_after"] = round(100.0 * ma["mem_used_kb"] / tot_kb, 2)
            if "mem_avail_kb" in mb and "mem_avail_kb" in ma:
                out["mem_avail_delta_mb"] = round((ma["mem_avail_kb"] - mb["mem_avail_kb"]) / 1024.0, 1)
    lb, la = before.get("loadavg"), after.get("loadavg")
    if isinstance(lb, dict) and "load1" in lb:
        out["load1_before"] = lb["load1"]
    if isinstance(la, dict) and "load1" in la:
        out["load1_after"] = la["load1"]
    return out or None


TCP_MIB_FIELDS = (
    "ActiveOpens", "PassiveOpens", "AttemptFails", "EstabResets", "CurrEstab",
    "InSegs", "OutSegs", "RetransSegs", "InErrs", "OutRsts",
    "ListenOverflows", "ListenDrops", "SyncookiesSent", "SyncookiesRecv", "SyncookiesFailed",
)
HOST_TCP_MIB_FIELDS = (
    "PassiveOpens", "AttemptFails", "ListenOverflows", "ListenDrops", "SyncookiesSent", "SyncookiesFailed",
)


def _parse_softnet_rows(path="/proc/net/softnet_stat"):
    out = []
    for idx, line in enumerate(Path(path).read_text().splitlines()):
        cols = line.split()
        if len(cols) >= 3:
            out.append({
                "cpu": idx,
                "processed": int(cols[0], 16),
                "dropped": int(cols[1], 16),
                "time_squeeze": int(cols[2], 16),
            })
    return out


def read_proc_softnet_per_cpu(path="/proc/net/softnet_stat"):
    """Read per-CPU packet processed, dropped, and time_squeeze counters from /proc/net/softnet_stat."""
    try:
        return _parse_softnet_rows(path)
    except (OSError, ValueError):
        return []


def read_proc_softnet(path="/proc/net/softnet_stat"):
    """Read aggregate processed, dropped, and time_squeeze counters from /proc/net/softnet_stat."""
    p = Path(path)
    if not p.is_file():
        return None
    try:
        rows = _parse_softnet_rows(p)
    except (OSError, ValueError):
        return None
    return {
        "processed": sum(r["processed"] for r in rows),
        "dropped": sum(r["dropped"] for r in rows),
        "time_squeeze": sum(r["time_squeeze"] for r in rows),
    }


def read_proc_udp_drops(ports, *, default=None, path=None):
    """Sum receive queue drops for the requested ports across available families."""
    want = {int(ports)} if isinstance(ports, int) else {int(p) for p in ports}
    total = 0
    read = False
    for filename in ("/proc/net/udp", "/proc/net/udp6") if path is None else (path,):
        try:
            lines = Path(filename).read_text().splitlines()[1:]
        except FileNotFoundError:
            continue
        except OSError:
            return default
        read = True
        for line in lines:
            cols = line.split()
            try:
                if len(cols) >= 13 and int(cols[1].rsplit(":", 1)[1], 16) in want:
                    total += int(cols[-1])
            except (ValueError, IndexError):
                return default
    return total if read else default


def read_proc_tcp_mib(wanted=TCP_MIB_FIELDS, snmp_path="/proc/net/snmp", netstat_path="/proc/net/netstat"):
    """Read TCP MIB counters from /proc/net/snmp and /proc/net/netstat (RFC 4987 / RFC 9411)."""
    want = set(wanted)
    out = {}
    for proc_file, prefix in ((snmp_path, "Tcp:"), (netstat_path, "TcpExt:")):
        try:
            lines = [ln.split() for ln in Path(proc_file).read_text().splitlines() if ln.startswith(prefix)]
            if len(lines) >= 2 and len(lines[0]) == len(lines[1]):
                for key, val in zip(lines[0][1:], lines[1][1:]):
                    if key in want:
                        out[key] = int(val)
        except (OSError, ValueError):
            pass
    return out
