# LAPIS quickstart tutorial

**Document Type:** Tutorial

In this tutorial, you build LAPIS `0.x`, run the smoke tests, and launch `lapis_run` in standby mode. Then you inspect the daemon and validate a candidate change with `lapisctl`.

## Prerequisites

You need Linux `>= 6.4`, root (`sudo`) access, `bpffs` mounted at `/sys/fs/bpf`, `clang-18`, `cc`, `make`, `openssl`, `bpftool`, `python3` (`>= 3.10`), and development headers for `libbpf`, `libelf`, `zlib`, and OpenSSL. For egress attachment, Linux `>= 6.6` is recommended for native `tcx/egress`. Pass `--tc-clsact` to `lapis_run` on Linux 6.4 and 6.5. Run all commands from the repository root.

## Step 1: Build LAPIS and run the smoke tests

Run the `ae-smoke` target to verify your host environment (`scripts/check_env.sh`), compile the BPF object and userspace binaries (`make all`), and execute the host-mode smoke test suite (`make test-host`):

```bash
make ae-smoke
```

The initial environment check stage prints `Environment check passed.`, followed by build output and passing host unit test summaries (exit code `0`).

After `make ae-smoke` finishes cleanly, the compiled binaries `build/lapis_run`, `build/lapisctl`, and `build/lapis.bpf.o` are ready to use.

## Step 2: Launch the daemon in standby mode

Start `lapis_run` in standby mode so it loads the BPF object and opens the default Unix domain control socket at `/run/lapis/lapisd.sock` without attaching to any network interface:

```bash
sudo ./build/lapis_run build/lapis.bpf.o --standby /run/lapis/lapis.jsonl
```

Leave this terminal open while the daemon runs, and open a second terminal in the repository root for the remaining steps.

## Step 3: Inspect daemon status

In the second terminal, query the daemon health and configuration state with `lapisctl`:

```bash
sudo ./build/lapisctl inspect status
```

On an interactive terminal, `lapisctl` prints a formatted status summary similar to this:

```text
  Health      standby  (running=yes, attached=no)
  Dataplane   inline (none)  XDP=none  protected=0.0.0.0
  Detection   two-tier  engine=r-plus  pending_confirm=no
```

When piped or captured in a script, `lapisctl` prints a raw key-value line. Look for `running=yes`, `attached=no`, and `health=standby`.

## Step 4: Run a safe candidate transaction cycle

Next, read the current candidate generation, stage a candidate edit (`SET window-ms 2000`), dry-run validate it, and discard it so the running configuration stays untouched.

1. Read the current candidate generation value:

```bash
sudo ./build/lapisctl inspect running
```

Note the `candidate_gen=<N>` value printed on an interactive terminal (or `candidate_generation=<N>` when piped/scripted; it is initialized from monotonic nanoseconds since boot, not `1`), and substitute it for `<GEN>` below.

2. Stage a candidate window duration change:

```bash
sudo ./build/lapisctl tx stage <GEN> "SET window-ms 2000"
```

Expected output (with `<NEXT_GEN>` equal to `<GEN> + 1`):

```text
OK generation=<NEXT_GEN>
```

3. Dry-run compile and validate the staged candidate without activating it:

```bash
sudo ./build/lapisctl tx validate
```

Expected output:

```text
OK valid
```

4. Discard the uncommitted candidate so the daemon returns cleanly to the running baseline:

```bash
sudo ./build/lapisctl tx discard
```

Expected output:

```text
OK candidate discarded
```

## Step 5: Stop the daemon cleanly

Return to the first terminal running `lapis_run` and press `Ctrl+C` (or send `SIGTERM` from the second terminal). The daemon drains its ring buffer, removes its control socket (`/run/lapis/lapisd.sock`), releases its lock file, and exits cleanly.

## Next steps

- Browse the guides and specifications in the [LAPIS documentation hub](../README.md).
- Follow the [Production deployment guide](../operations/deployment_production.md) to install systemd units and attach LAPIS to live network interfaces.
- Review the [CLI and HTTP API reference](../reference/cli_and_api.md) for the complete `lapisctl` command set and WebUI HTTP endpoints.
