# Seven-protocol benign workload probes

This package (`experiments/testbed/node1/benign/`) generates concurrent benign client traffic across seven protocols (`http`, `https`, `ssh`, `dns`, `udp`, `icmp`, and `arp`) for LAPIS v5 (ABI 15) live benchmarks and release-gate validation.

Each protocol runs in its own `multiprocessing` (`spawn`) worker with an isolated `asyncio` event loop, fixed absolute scheduling slots (preventing coordinated omission), bounded in-flight concurrency (`policy.py`), and post-run record serialization so disk I/O never stalls the measurement path. The live benchmarks call `python3 -m benign` with the Node 1 testbed directory on `PYTHONPATH`.

From the repository root on the isolated Node 1 testbed, run:

```bash
sudo -n env PYTHONPATH="$PWD/experiments/testbed/node1" python3 -m benign \
  --job benign-job.json --benign-cfg benign-cfg.json --out benign-results.json --isolated-confirmed
```

`--benign-cfg` is optional. The job JSON can set `phase_seconds`, `benign_pattern`, `benign_sources`, and `benign_rates`. Use the configuration overrides for endpoints and credentials. The report contains per-operation records and per-protocol summaries.

## Verify the package import

Run the following command from the repository root to verify the module import and supported protocol list:

```bash
python3 -c 'from experiments.testbed.node1.benign import probes; print(probes.KINDS)'
```

Expected output:

```text
('http', 'https', 'ssh', 'dns', 'udp', 'icmp', 'arp')
```

## Python API

The `probes` module exposes three entry points:

- `launch(cfg)`: Validates `seconds` (`1..900`) and per-protocol `rates` (all seven protocols present, each `<= 200` operations/s), runs an initial preflight probe per protocol unless `skip_preflight` is true, synchronizes all seven child processes on a shared monotonic start timestamp (`start_ns`), and returns a run handle.
- `finish(handle)`: Collects per-operation records from all seven workers (spilling runs with `> 1,000` rows or `> 90 s` duration through temporary JSON files to avoid pipe stalls), terminates child processes cleanly, and returns the flat list of operation records.
- `report(rows, phases)`: Aggregates per-protocol, per-phase summaries (`requested`, `outcomes`, `p95_success_ms`, `p99_success_ms`, `success_bytes`, `client_ips_submitted`, `service_effect_usable`, and completion metrics from `benchmark_metrics.benign_completion`).

## Defaults, concurrency bounds, and traffic patterns

- **Default protocol rates (`defaults.py`):** `http: 5`, `https: 2`, `ssh: 0.25`, `dns: 10`, `udp: 20`, `icmp: 1`, `arp: 0.5` operations/s.
- **Default source pool (`defaults.py`):** Loaded from `LAPIS_BENIGN_SOURCES` (default `192.168.10.100` through `192.168.10.107`). Use `select_sources(pool, count, seed, diverse=True)` to sample clients evenly across multiple `/24` subnets.
- **Bounded concurrency (`policy.py`):** Caps in-flight requests per protocol using `MAX_CONCURRENT_DATAGRAMS = 24` (`inflight_limit(kind, rate)`), returning `2` for `ssh` and bounded headroom for datagram and HTTP/HTTPS probes.
- **Traffic patterns (`probes.py`):** Supports steady slots, sub-second micro-bursts (`pattern: "burst"`), smooth diurnal ramps (`pattern: "diurnal"`), scheduled payload size shifts (`cron_shift_at_s`), and controlled fault injection (`imperfect`).

## Required caller configuration and system tools

Callers provide service credentials and host details in `cfg` or via `experiments/testbed/config.env` (`LAPIS_*` environment variables):

- **Endpoints and credentials:** `server` (`LAPIS_PROTECTED_IP`, default `192.168.20.3`), `gateway` (`LAPIS_GATEWAY_IP`, default `192.168.10.2`), `iface` (`LAPIS_NODE1_BENIGN_IFACE`, default `ens21`), `cafile` (TLS CA certificate for HTTPS), `ssh_user` (`LAPIS_BENIGN_SSH_USER`), `ssh_key`, and `known_hosts`.
- **System binaries:** `ssh` (for SSH probes) and `ping` (for ICMP probes) are required on `PATH`. ARP probes default to raw IEEE 802.3 60-byte frames via `arp_probe_60b()` (requiring raw-socket privileges) or invoke `arping` when configured via `cfg["arping"]`.
