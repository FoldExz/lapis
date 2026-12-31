# LAPIS 3-node testbed

This guide explains how to configure, verify, and operate the isolated 3-VM dual-stack network testbed under `experiments/testbed/` for LAPIS `0.x` evaluations conforming to [RFC 9411 Section 4](https://www.rfc-editor.org/rfc/rfc9411.html#section-4) and [RFC 6815](https://www.rfc-editor.org/rfc/rfc6815.html).

## Hardware and network topology

The reference testbed uses Ubuntu Server 24.04 LTS (Linux 6.8) or Ubuntu Server 26.04 LTS (Linux 7.0) guests with 4 GB RAM and single-queue (`virtio_single_queue`) or multi-queue (`virtio_multi_queue`, 4 combined queues + 4 spare `XDP_TX` queues on Node 2) VirtIO NICs at MTU 1500 (`XDP_FLAGS_DRV_MODE` on Node 2). Copy [config.env.example](config.env.example) to `experiments/testbed/config.env` and adjust interfaces, IPs, and MACs for your lab (visualized in [paper/figures/testbed_topology.svg](../../paper/figures/testbed_topology.svg)).

| Node and role | Interface | Active default in `config.env.example` | Function |
| :--- | :--- | :--- | :--- |
| **Node 1** (`4 vCPU`) | `ens21` | Benign pool `198.18.10.10..17` (`2001:2:0:10::10..17`), DNS reflectors `198.18.200.{2,6,10,14}` | Raw-Ethernet multi-attack stimulus, `lapis_txgen`, 7-protocol benign client, and isolated DNS reflectors |
| **Node 1** | `ens19` | `10.0.0.101/24` | Out-of-band (OOB) SSH orchestration and management |
| **Node 2 — LAPIS DUT** (`2 vCPU`) | `ens18` (`outside_if`) | Outside transit gateway (`192.168.10.2/24`, `2001:2:0:1::2/64`) | External ingress XDP hook and `ingress.pcap` capture |
| **Node 2 — LAPIS DUT** | `ens20` (`inside_if`) | Inside transit gateway (`192.168.20.2/24`, `2001:2:0:2::2/64`) | Internal ingress (reverse evidence) and egress to Node 3 |
| **Node 2 — LAPIS DUT** | `ens19` | `10.0.0.102/24` | OOB SSH orchestration and management |
| **Node 3 — Server** (`2 vCPU`) | `ens18` | Protected VIP `198.18.20.10` / `2001:2:0:20::10` | Target services: UDP Echo `9000–9002` (`udp_echo_srv`), DNS `53` (`coredns`), HTTP `8080` / HTTPS `8443` (`nginx`), benchmark SSH `2222` |
| **Node 3 — Server** | `ens19` | `10.0.0.103/24` | OOB management and target service-counter snapshots |

## Configure `config.env` and `LAPIS_*` overrides

Python helpers under `experiments/testbed/` load defaults via `experiments/testbed/common/env.py`, which checks `LAPIS_ENV` first, then `experiments/testbed/config.env`, and falls back to `experiments/testbed/config.env.example` when `config.env` is absent. Shell provisioners and `campaign.orchestrator` accept `--config <PATH>`:

```bash
export LAPIS_ENV="$PWD/experiments/testbed/config.env"
export LAPIS_NODE1_SSH="user@10.0.0.101"
export LAPIS_NODE2_SSH="user@10.0.0.102"
export LAPIS_NODE3_SSH="user@10.0.0.103"
export LAPIS_BENIGN_SSH_USER="user"
```

Common override variables (`experiments/testbed/config.env.example`):

| Variable | Default in `config.env.example` | Purpose |
| :--- | :--- | :--- |
| `LAPIS_NODE1_SSH`, `LAPIS_NODE2_SSH`, `LAPIS_NODE3_SSH` | `user@10.0.0.101..103` | OOB SSH targets (`BatchMode=yes`, non-interactive `sudo -n`) |
| `LAPIS_NODE1_IFACE`, `LAPIS_NODE1_BENIGN_IFACE` | `ens21` | Node 1 attack and benign client NIC |
| `LAPIS_NODE2_OUTSIDE_IF`, `LAPIS_NODE2_INSIDE_IF` | `ens18`, `ens20` | Node 2 external and internal dataplane NICs |
| `LAPIS_NODE3_IFACE` | `ens18` | Node 3 protected service NIC |
| `LAPIS_PROTECTED_IP` | `198.18.20.10` | Protected IPv4 VIP on Node 3 |
| `LAPIS_BENIGN_SOURCES` | `198.18.10.10..17` | Comma-separated benign client IPv4 pool |
| `LAPIS_REFLECTOR_IPS` | `198.18.200.2, .6, .10, .14` | Controlled RFC 6890 DNS reflector addresses on Node 1 |
| `LAPIS_BENCH_SSH_PORT` | `2222` | Dedicated benchmark `sshd` port (keeps management `sshd :22` untouched) |
| `LAPIS_BENIGN_SSH_USER` | Lab SSH username | Username for Node 1 → Node 3 SSH benign probes |

## Module layout

| Path | Role |
| :--- | :--- |
| `config.env.example` | Tracked template for dual-stack IP, MAC, interface, SSH target, and binary path defaults (`0.x` active contract); copy to gitignored `config.env` for local overrides |
| `setup_testbed_v2.sh` | Idempotent dual-stack provisioner and preflight (`--mode inline-3vm \| host-2vm \| check \| teardown`, `--config <PATH>`) for Node 1, Node 2, and VIP-bound Node 3 daemons (`nginx`, `coredns`, `udp_echo_srv`, benchmark `sshd :2222`) |
| `common/` | `env.py`, `labutil.py`, `bpf_metrics.py`, `benchmark_metrics.py`, `ml_schedule.py`, `pcap_reader.py`, `node1_util.py`, `runner_util.py` |
| `node1/` | `lapis_txgen.c` (compiled C packet generator built via `Makefile`), `multi_attack_gen.py`, `burst_sender.py`, `paced_gen.py`, `ablation_gen.py`, `ml_warmup.py`, `frames.py`, `reflector.py`, `reflector_lifecycle.py`, and [benign/](node1/benign/README.md) |
| `node2/` | `capture_wire.py`, `verify_arrivals.py`, `pcap_check.py` |
| `node3/` | `udp_echo_srv.c` (C11/POSIX `epoll` + `recvmmsg`/`sendmmsg` dual-stack VIP-bound UDP Echo daemon) |
| `tests/unit/testbed_and_eval/` | Automated unit and regression suite (`make test-testbed`) |

## Provision and verify the dual-stack testbed

Run the idempotent provisioner and read-only preflight from Node 2:

```bash
bash experiments/testbed/setup_testbed_v2.sh --mode inline-3vm --config experiments/testbed/config.env
bash experiments/testbed/setup_testbed_v2.sh --mode check --config experiments/testbed/config.env
```

To tear down testbed configuration cleanly, run `--mode teardown`.

Run the testbed and evaluation unit suite locally (no VMs required):

```bash
make test-testbed
```

## Live campaigns

Run live dual-stack evaluations through `python3 -m experiments.benchmarks.campaign.orchestrator` as documented in [experiments/benchmarks/README.md](../benchmarks/README.md).
