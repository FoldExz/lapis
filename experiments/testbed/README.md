# LAPIS 3-node testbed

This guide explains how to configure, verify, and operate the isolated 3-VM network testbed under `experiments/testbed/` for LAPIS `0.x` evaluations conforming to [RFC 9411 Section 4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4) and [RFC 6815](https://www.rfc-editor.org/rfc/rfc6815.html).

## Hardware and network topology

The reference testbed uses Ubuntu Server 24.04 LTS guests with 4 GB RAM and single-queue VirtIO NICs at MTU 1500. The device under test uses native XDP (`XDP_FLAGS_DRV_MODE`). Copy [config.env.example](config.env.example) to `config.env` and set the interface names, IP addresses, and MAC addresses for your lab. See the [reference topology](../../paper/figures/testbed_topology.svg).

| Node and role | Interface | IP / MAC | Function |
| :--- | :--- | :--- | :--- |
| **Node 1** (`3 vCPU`) | `ens21` | `192.168.10.100..107/24` (`bc:24:11:81:19:8b`) | Raw-Ethernet multi-attack stimulus, 7-protocol benign client, and 4 isolated DNS reflectors (`198.18.0.2, .6, .10, .14` on `ddr0h..ddr3h`) |
| **Node 1** | `ens19` | `10.0.0.101/24` | Out-of-band (OOB) SSH orchestration and management |
| **Node 2 — LAPIS DUT** (`2 vCPU`) | `ens18` (`outside_if`) | `192.168.10.2/24` (`bc:24:11:62:80:25`) | External ingress XDP hook and `ingress.pcap` capture |
| **Node 2 — LAPIS DUT** | `ens20` (`inside_if`) | `192.168.20.2/24` (`bc:24:11:0d:a6:a6`) | Internal ingress (reverse evidence) and egress to Node 3 (`egress.pcap`) |
| **Node 2 — LAPIS DUT** | `ens19` | `10.0.0.102/24` | OOB SSH orchestration and management |
| **Node 3 — Server** (`2 vCPU`) | `ens18` | `192.168.20.3/24` (`bc:24:11:09:05:7e`) | Target services: UDP Echo `9000–9002`, DNS `53`, HTTP `8080`, HTTPS `8443`, SSH `22` |
| **Node 3 — Server** | `ens19` | `10.0.0.103/24` | OOB management and `/run/lapis-node3.json` service-counter snapshots |

## Configure `config.env` and `LAPIS_*` overrides

All Python scripts under `experiments/testbed/` load defaults from `experiments/testbed/config.env` via `experiments/testbed/common/env.py`, and shell scripts source it directly. To run on your own lab hosts without modifying tracked files, export `LAPIS_*` environment variables or pass `--env <CUSTOM_CONFIG_ENV>` to supported runners:

```bash
export LAPIS_NODE1_SSH="user@10.0.0.101"
export LAPIS_NODE2_SSH="user@10.0.0.102"
export LAPIS_NODE3_SSH="user@10.0.0.103"
export LAPIS_BENIGN_SSH_USER="user"
export LAPIS_REPO_ROOT="/opt/lapis"
```

Common override variables:

| Variable | Default in `config.env` | Purpose |
| :--- | :--- | :--- |
| `LAPIS_NODE1_SSH`, `LAPIS_NODE2_SSH`, `LAPIS_NODE3_SSH` | `user@<NODE_IP>` (`10.0.0.101..103`) | OOB SSH targets (`BatchMode=yes`, non-interactive `sudo -n`) |
| `LAPIS_NODE1_IFACE`, `LAPIS_NODE1_BENIGN_IFACE` | `ens21` | Node 1 attack and benign client NIC |
| `LAPIS_NODE2_OUTSIDE_IF`, `LAPIS_NODE2_INSIDE_IF` | `ens18`, `ens20` | Node 2 external and internal dataplane NICs |
| `LAPIS_NODE3_IFACE` | `ens18` | Node 3 protected service NIC |
| `LAPIS_GATEWAY_IP`, `LAPIS_PROTECTED_IP` | `192.168.10.2`, `192.168.20.3` | Node 2 outside gateway and Node 3 protected target IP |
| `LAPIS_BENIGN_SOURCES` | `192.168.10.100..107` | Comma-separated benign client source IPv4 pool |
| `LAPIS_REFLECTOR_IPS` | `198.18.0.2, .6, .10, .14` | Controlled RFC 6890 DNS reflector addresses on Node 1 |
| `LAPIS_BENIGN_SSH_USER` | Lab SSH username | Username for Node 1 -> Node 3 SSH benign probes |

## Module layout

| Path | Role |
| :--- | :--- |
| `config.env` | Centralized `set -u`-safe dual-stack IP, MAC, interface, SSH target, and binary path defaults (`0.x` active contract) |
| `setup_testbed_v2.sh` | Idempotent clean-slate dual-stack provisioner & preflight (`--mode inline-3vm \| host-2vm \| check`) for `node1`, local `node2`, and VIP-bound target daemons (`nginx`, `coredns`, `udp_echo_srv`, benchmark `sshd`) |
| `setup_disjoint_topology.sh` | Legacy IPv4 disjoint-`/24` reflector helper (`ddr0h..ddr3h`) |
| `common/` | `env.py` (`config.env` loader), `labutil.py`, `bpf_metrics.py`, `node1_util.py`, and `runner_util.py` |
| `node1/` | `multi_attack_gen.py` (5-vector adaptive morphing generator), `burst_sender.py` (high-PPS breaking-point sender), `paced_gen.py`, `ablation_gen.py`, `frames.py`, `reflector.py`, `reflector_lifecycle.py`, and [benign/](node1/benign/README.md) |
| `node2/` | `capture_wire.py`, `verify_arrivals.py`, and `pcap_check.py` |
| `node3/` | `udp_echo_srv.c` (C11/POSIX `epoll` + `recvmmsg`/`sendmmsg` dual-stack VIP-bound UDP Echo daemon) and `node3_service.py` (auxiliary legacy harness) |
| `tests/unit/testbed_and_eval/` | Automated unit and regression suite (`make test-testbed`) |

## Provision and verify the dual-stack testbed

Run the idempotent v2 provisioner and read-only preflight from Node 2:

```bash
bash experiments/testbed/setup_testbed_v2.sh --mode inline-3vm
bash experiments/testbed/setup_testbed_v2.sh --mode check
```

Run the testbed and evaluation protocol unit suite locally (no VMs required):

```bash
make test-testbed
```

## Live campaigns

For live evaluations with the active contract, run campaigns through [experiments/benchmarks/eval_protocol.py](../benchmarks/eval_protocol.py) or the benchmark runners (`live_ablation.py`, `multi_attack_bench.py`, `breaking_point.py`, and `compare_host_2vm.py`) documented in [experiments/benchmarks/README.md](../benchmarks/README.md).
