"""Protocol invariants, exclusive ownership, and artifact provenance."""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import stat
import subprocess
from contextlib import contextmanager
from pathlib import Path
import tempfile
from tempfile import NamedTemporaryFile

from experiments.benchmarks import baselines, engine_names

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PROTOCOL = ROOT / "experiments/protocols/eval_protocol.json"
ANALYZER_VERSION = "2026-12-virtio-sat-v2"
GROUPS = tuple(f"S{i}" for i in range(1, 12))
CAPABILITY_KEYS = {"inline", "host", "ipv4", "ipv6"}
SUPERVISED = {"dt", "rf", "mlp"}
TRACKS_BY_MODEL = {
    "rule": "deterministic",
    "hst": "adaptive_inline_ml",
    "loda": "adaptive_inline_ml",
    **dict.fromkeys(SUPERVISED, "supervised_reference_ml"),
}
BASELINE_NAMES = {
    "none", "nftables", "nftables-tuned", "xdpfw", "xdp-filter",
    "ebpf-firewall", "suricata", "suricata-tuned", "snort3", "snort3-tuned",
}
SCENARIOS = {
    "S1.1", "S1.2", "S1.3", "S2.1", "S2.2", "S2.3", "S2.4", "S2.4b", "S2.5", "S2.6",
    "S3.1", "S3.2", "S3.3", "S4.1", "S4.2", "S4.3", "S4.4", "S5.1", "S5.2",
    "S6.1", "S6.2", "S7.1", "S7.2", "S8.1", "S8.1b", "S8.2", "S8.3", "S8.4",
    "S9.1", "S9.2", "S10", "S11",
}
TIMING_KEYS = {"baseline_s", "sustain_s", "recovery_s", "overhead_s"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_keys(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"duplicate JSON member {name!r}")
        result[name] = value
    return result


def reject_non_finite(value):
    raise ValueError(f"non-finite JSON number {value}")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_keys,
                      parse_constant=reject_non_finite)


def load_protocol(path=DEFAULT_PROTOCOL):
    protocol = read_json(path)
    validate_protocol(protocol)
    return protocol


def capability_contract(protocol):
    fallback = {
        name: entry["capabilities"] for name, entry in protocol["engines"].items()
        if "capabilities" in entry
    }
    capabilities = getattr(baselines, "BASELINE_CAPABILITIES", fallback)
    require(capabilities == fallback, "baseline capabilities disagree with the protocol")
    for flags in capabilities.values():
        require(set(flags) == CAPABILITY_KEYS and all(type(flag) is bool for flag in flags.values()),
                "baseline flags must be inline, host, ipv4 and ipv6 booleans")
    return capabilities


def engine_contract(protocol):
    entries = {name: row for name, row in protocol["engines"].items() if "track" in row}
    tracks = {name: row["track"] for name, row in entries.items()}
    supervised = {name for name, row in entries.items() if row["allow_supervised_engines"]}
    imported_tracks = getattr(engine_names, "LAPIS_ENGINE_TRACKS", tracks)
    imported_supervised = getattr(engine_names, "SUPERVISED_LAPIS_ENGINES", supervised)
    # The shadow control can be present in the shared registry without entering the campaign.
    require({name: track for name, track in imported_tracks.items() if name != "lapis-shadow-rule"}
            == tracks, "LAPIS engine tracks disagree with the protocol")
    require(set(imported_supervised) == supervised,
            "supervised selectors disagree with the protocol")
    return imported_tracks, set(imported_supervised)


def validate_protocol(protocol):
    try:
        _validate(protocol)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"incomplete or malformed protocol: {exc}") from exc


def _validate(protocol):
    engines = protocol["engines"]
    selectors = {
        f"lapis-{mode}-{model}": {
            "mode": mode, "macro_engine": model,
            "track": "adaptive_inline_ml" if mode == "two-tier" and model == "rule" else track,
            "allow_supervised_engines": model in SUPERVISED,
        }
        for mode in ("macro-only", "two-tier") for model, track in TRACKS_BY_MODEL.items()
    }
    require(set(engines) == selectors.keys() | BASELINE_NAMES, "expected the 22 active engines")
    for engine, expected in selectors.items():
        require(engines[engine] == expected and type(engines[engine]["allow_supervised_engines"]) is bool,
                f"invalid LAPIS selector {engine}")
    for engine in BASELINE_NAMES:
        expected = {"inline": True, "host": True, "ipv4": True, "ipv6": engine != "ebpf-firewall"}
        require(engines[engine] == {"capabilities": expected}, f"invalid capabilities for {engine}")
    capabilities = capability_contract(protocol)
    engine_contract(protocol)

    scenarios = protocol["scenarios"]
    require(set(scenarios) == SCENARIOS, "incomplete scenario catalog")
    for key, scenario in scenarios.items():
        require(bool(scenario["title"]) and scenario["topology"] in {"inline", "host", "offline"},
                f"invalid scenario {key}")
        unique_subset(scenario["families"], {"ipv4", "ipv6"}, f"{key} families")
        variants = scenario["variants"]
        require(isinstance(variants, list) and variants and all(isinstance(v, str) for v in variants)
                and len(set(variants)) == len(variants), f"invalid variants for {key}")
    require(scenarios["S4.4"]["acl_path"] == "xdp.frags" and scenarios["S4.4"]["gro"] is True
            and scenarios["S4.4"]["require_non_linear"] is True, "S4.4 requires non-linear ACL evidence")
    require(all(scenarios[key]["families"] == ["ipv6"] for key in ("S5.1", "S5.2")),
            "S5 is IPv6 only")
    require(scenarios["S1.2"]["frames"] == {
        "ipv4": [64, 128, 256, 512, 1024, 1280, 1518, "IMIX"],
        "ipv6": [64, 84, 128, 256, 512, 1024, 1280, 1518, "IMIX"],
    } and scenarios["S1.2"]["ipv6_minimum_frames"] == {"64": "l3_only", "84": "udp_with_frame_id"},
        "invalid dual-stack frame sweep")
    require(scenarios["S6.1"]["actions"] == ["permit-inspect", "permit-bypass", "drop", "reject", "redirect"]
            and scenarios["S6.2"]["variants"] == ["0", "100", "512", "1024"], "invalid ACL catalog")
    require(all(scenarios[key]["micro_readiness"] ==
                {"states": ["verified", "verified_host"], "observations": 128}
                for key in ("S7.1", "S7.2")), "invalid micro warm-up")
    require(scenarios["S8.1"]["supervised_labels"] == dict.fromkeys(SUPERVISED, "zero_shot_synthetic_baseline")
            and scenarios["S8.2"]["topology"] == "offline", "invalid domain shift catalog")
    require(scenarios["S9.2"]["topology"] == "host" and scenarios["S9.2"]["variants"] == ["H1", "H2_H3"],
            "S9.2 requires host topology and both host phases")

    schedules = protocol["schedules"]
    for name, schedule in schedules.items():
        require(set(schedule) == TIMING_KEYS and
                all(type(value) is int and value >= 0 for value in schedule.values()),
                f"invalid timing for {name}")
    require(protocol["wire_max"] == {
        "target_pps": 0, "smoke_s": 120, "core_s": 300, "finalist_s": 600, "core_repeats": [10],
    }, "invalid Wire-Max policy")
    for name, sustain in (("smoke_wire_max", 120), ("confirmatory", 300), ("finalist_wire_max", 600)):
        require(schedules[name]["sustain_s"] == sustain, f"invalid {name} sustain")
    policy = protocol["statistics"]
    minimum = policy["minimum_paired_repeats"]
    require(type(minimum) is int and minimum >= 10, "confirmatory tests require at least ten paired repeats")
    require(policy["alpha"] == 0.05 and policy["bootstrap_resamples"] == 10000
            and policy["generator_tx_loss_max_pct"] == 0.1, "invalid statistics policy")
    # Best attainable two-sided signed-rank p-value, assuming all pairs are
    # informative. This checks whether the first Holm rejection is reachable.
    require(math.ldexp(2.0, -minimum) < policy["alpha"] / (len(engines) - 1),
            "minimum paired repeats cannot reach the first Holm-Bonferroni threshold")
    for name in ("smoke", "smoke_wire_max", "fragment", "functional", "chaos", "confirmatory"):
        require(schedules[name]["recovery_s"] >= 45, f"{name}: recovery must cover the block TTL and settling time")

    profiles = protocol["profiles"]
    require({key: row["name"] for key, row in profiles.items()} ==
            {"smoke": "A", "core": "B", "extended": "B-Ext", "soak": "C"}, "invalid profiles")
    smoke = profiles["smoke"]
    runs = smoke["runs"]
    require(smoke["repeats"] == 1 and len(runs) == 18 and
            {row["scenario"].split(".")[0] for row in runs} == set(GROUPS[:-1]),
            "smoke must contain 18 runs across S1–S10")
    for row in runs:
        require(row["engine"] in engines and row["variant"] in scenarios[row["scenario"]]["variants"],
                "invalid smoke run")
    require(len({(row["scenario"], row["engine"], row["variant"]) for row in runs}) == 18,
            "smoke must contain 18 distinct runs")
    wire = [row for row in runs if row["scenario"] == "S1.3"]
    require(len(wire) == 1 and wire[0]["variant"] == "wire_max" and
            wire[0]["schedule"] == "smoke_wire_max", "invalid smoke Wire-Max run")

    core = profiles["core"]
    require(core["recommended_repeats"] >= core["repeats"] >= minimum, "invalid paired repeats")
    seen_core = set()
    hw_vsq = protocol.get("hardware_profiles", {}).get("virtio_single_queue", {})
    s12_rates = tuple(int(r) for r in (hw_vsq.get("search_rates_pps") or (25000, 50000, 100000)))
    for batch in core["batches"]:
        unique_subset(batch["engines"], engines, "core engines")
        unique_subset(batch["scenarios"], scenarios, "core scenarios")
        require(batch["schedule"] in schedules and batch["repeats"] in (1, 3, "paired"),
                "invalid core batch schedule or repeats")
        require(set(batch["budget_hours"]) == {str(core["repeats"])} and
                all(type(value) in (int, float) and math.isfinite(value) and value >= 0
                    for value in batch["budget_hours"].values()), "invalid core batch budget")
        batch_reps = core["repeats"] if batch["repeats"] == "paired" else batch["repeats"]
        sched_timing = schedules[batch["schedule"]]
        batch_seconds = 0
        for key in batch["scenarios"]:
            spec = scenarios[key]
            selected = batch.get("variants", spec["variants"])
            unique_subset(selected, spec["variants"], f"{key} core variants")
            for variant in selected:
                identifier = (key, variant)
                require(identifier not in seen_core, f"duplicate core case {identifier}")
                seen_core.add(identifier)
            if key == "S1.3" and "wire_max" in selected:
                require(batch["schedule"] == "confirmatory" and batch["repeats"] == "paired",
                        "core Wire-Max must be paired with a 300-second sustain")
            strata_counts = {}
            for eng in batch["engines"]:
                flags = capabilities.get(eng, dict.fromkeys(("inline", "host", "ipv4", "ipv6"), True))
                fams = [f for f in spec["families"] if flags[f] and flags.get(spec["topology"], True)]
                if spec["topology"] == "offline" and eng in capabilities:
                    fams = []
                if not fams:
                    continue
                stratum = "dual_stack" if set(fams) == {"ipv4", "ipv6"} else fams[0]
                strata_counts[stratum] = strata_counts.get(stratum, 0) + 1
                t = dict(sched_timing)
                if key == "S1.2":
                    trials = len(s12_rates) * sum(len(spec["frames"][f]) for f in fams)
                    trial_s = max(60, -(-t["sustain_s"] // trials))
                    t["sustain_s"] = trial_s * trials
                batch_seconds += sum(t.values()) * batch_reps * len(selected)
            if batch["repeats"] == "paired":
                require(all(cnt >= 2 for cnt in strata_counts.values()),
                        f"core confirmatory batch {key} has single-engine orphan stratum: {strata_counts}")
        expected_h = batch_seconds / 3600.0
        declared_h = float(batch["budget_hours"][str(core["repeats"])])
        require(abs(expected_h - declared_h) <= 0.05,
                f"core batch {batch['scenarios']} budget_hours {declared_h} disagrees with scheduled {expected_h:.3f}")
    require({key.split(".")[0] for key, _ in seen_core} == set(GROUPS[:-1]) and
            ("S1.3", "wire_max") in seen_core, "incomplete core coverage")
    extended = profiles["extended"]
    require(extended["recommended_repeats"] >= extended["repeats"] >= minimum, "invalid extended repeats")
    low, high = extended["budget_hours"]
    require(0 < low <= high, "invalid extended budget")
    seen_extended = set()
    for batch in extended["batches"]:
        unique_subset(batch["scenarios"], scenarios, "extended scenarios")
        require(batch["schedule"] in schedules and batch["repeats"] in (1, 3, "paired"),
                "invalid extended batch schedule or repeats")
        for key in batch["scenarios"]:
            require(key != "S11" and not scenarios[key].get("covered_by")
                    and not scenarios[key].get("optional"), "invalid extended scenario")
            variants = batch.get("variants", scenarios[key]["variants"])
            unique_subset(variants, scenarios[key]["variants"], f"{key} extended variants")
            for variant in variants:
                require((key, variant) not in seen_extended, "duplicate extended case")
                seen_extended.add((key, variant))
    expected_extended = {
        (key, variant) for key, row in scenarios.items()
        if key != "S11" and not row.get("covered_by") and not row.get("optional")
        for variant in row["variants"]
    }
    require(seen_extended == expected_extended, "incomplete extended coverage")
    soak = profiles["soak"]
    require((soak["repeats"], soak["scenario"], soak["nightly_s"], soak["release_s"])
            == (1, "S11", 1800, [14400, 86400]) and
            soak["engines"] == ["lapis-two-tier-rule", "lapis-two-tier-loda"], "invalid soak profile")


def unique_subset(values, allowed, label):
    require(isinstance(values, list) and values and len(values) == len(set(values))
            and set(values).issubset(allowed), f"invalid {label}")


def _default_testbed_lock_dir() -> Path:
    """Return a host-global per-UID lock directory independent of --out-dir."""
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        rdir = Path(runtime)
        if rdir.is_dir() and not rdir.is_symlink():
            return rdir
    # Private 0o700 per-UID directory in tmpdir so detached tmux/SSH/cron sessions
    # with different --out-dir values still serialize on the shared physical testbed.
    lock_dir = Path(tempfile.gettempdir()) / f"lapis-testbed-lock-{os.geteuid()}"
    lock_dir.mkdir(mode=0o700, exist_ok=True)
    dinfo = lock_dir.lstat()
    if (not stat.S_ISDIR(dinfo.st_mode) or dinfo.st_uid != os.geteuid() or
            (stat.S_IMODE(dinfo.st_mode) & 0o777) != 0o700):
        raise PermissionError(f"unsafe testbed lock directory: {lock_dir}")
    return lock_dir


@contextmanager
def testbed_lock(path=None, *, out_dir=None):
    if path is None:
        path = _default_testbed_lock_dir() / ".lapis-testbed.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError(f"unsafe testbed lock: {path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            holder = ""
            try:
                holder = os.pread(fd, 256, 0).decode("utf-8", errors="replace").strip()
            except OSError:
                pass
            detail = f" ({holder})" if holder else ""
            raise BlockingIOError(f"testbed lock held: {path}{detail}") from exc
        os.ftruncate(fd, 0)
        os.pwrite(fd, f"pid={os.getpid()} out_dir={out_dir or ''}\n".encode("utf-8"), 0)
        yield
    finally:
        os.close(fd)


def git_head():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def runtime_provenance(cfg, runner):
    from experiments.testbed.common.labutil import sha256_file

    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True)
    uname = runner.run(["uname", "-a"], timeout=5)
    artifacts = {}
    for name, cfg_key in (
        ("lapis.bpf.o", "lapis_obj"),
        ("lapis_run", "lapis_run_bin"),
        ("lapisctl", "lapisctl_bin"),
    ):
        path = cfg.get(cfg_key)
        artifacts[name] = sha256_file(path) if path and Path(path).is_file() else None
    return {
        "git_dirty": bool(dirty.strip()),
        "uname": uname.stdout.strip() if uname.returncode == 0 else None,
        "artifact_sha256": artifacts,
    }


def acquisition_fingerprint(run, *, hardware_profile, protocol_sha256, git_head_sha,
                            provenance=None, xdp_attach_mode=None, nic_configuration=None,
                            cooldown=None, cooldown_s=None, quiescence_thresholds=None):
    """Deterministic SHA-256 over acquisition environment, build identity, schedule, cooldown/quiescence, and workload."""
    prov = provenance if isinstance(provenance, dict) else {}
    cd = cooldown if isinstance(cooldown, dict) else {}
    eff_cooldown_s = cooldown_s if cooldown_s is not None else cd.get("cooldown_s")
    eff_quiescence = (
        quiescence_thresholds
        if quiescence_thresholds is not None
        else cd.get("thresholds") or cd.get("quiescence_thresholds")
    )
    raw_sched = run.get("schedule")
    schedule = {str(k): raw_sched[k] for k in sorted(raw_sched)} if isinstance(raw_sched, dict) else None
    payload = {
        "protocol_sha256": protocol_sha256,
        "hardware_profile": hardware_profile,
        "git_head": git_head_sha,
        "artifact_sha256": prov.get("artifact_sha256") or {},
        "uname": prov.get("uname"),
        "xdp_attach_mode": xdp_attach_mode,
        "nic_configuration": nic_configuration,
        "cooldown_s": None if eff_cooldown_s is None else float(eff_cooldown_s),
        "quiescence_thresholds": eff_quiescence,
        "run_identity": {
            "profile": run.get("profile"),
            "scenario": run.get("scenario"),
            "variant": run.get("variant"),
            "engine": run.get("engine"),
            "topology": run.get("topology"),
            "family": run.get("family"),
            "seed": run.get("seed"),
            "block_id": run.get("block_id"),
            "block_order": run.get("block_order"),
            "workload_fingerprint": run.get("workload_fingerprint"),
            "schedule": schedule,
            "target_pps": run.get("target_pps"),
        },
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(data, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
