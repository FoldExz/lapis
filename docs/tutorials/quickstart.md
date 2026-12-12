# LAPIS v5 quickstart tutorial

**Document Type:** Tutorial
**ABI Target:** LAPIS v5 (ABI 15)

In this tutorial, you build LAPIS v5 (ABI 15), run the smoke test suite, launch `lapis_run` in standby mode, inspect daemon status with `lapisctl`, and execute a safe, non-mutating candidate transaction cycle.

## Prerequisites

You need a Linux host with kernel 5.15 or newer, root (`sudo`) access, mounted `bpffs` at `/sys/fs/bpf`, `clang-18`, `cc`, `bpftool`, `python3` (3.10 or newer), and development headers for `libbpf`, `libelf`, `zlib`, and OpenSSL. Run all commands from the repository root directory.

## Step 1: Build and smoke-verify LAPIS v5

Run the `ae-smoke` target to verify your host environment (`scripts/check_env.sh`), compile the BPF object and userspace binaries (`make all`), and execute the host-mode smoke test suite (`make test-host`):

```bash
make ae-smoke
```

Expected final output from the environment check and build stages looks similar to this:

```text
Environment check passed.
```

After `make ae-smoke` finishes cleanly, the compiled binaries `build/lapis_run`, `build/lapisctl`, and `build/lapis.bpf.o` are ready to use.

## Step 2: Launch the daemon in standby mode

Start `lapis_run` in standby mode so it loads the BPF object and opens the default Unix domain control socket at `/run/lapis/lapisd.sock` without attaching to any network interface:

```bash
sudo ./build/lapis_run build/lapis.bpf.o --standby /tmp/lapis.jsonl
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

When piped or captured in a script, `lapisctl` outputs the raw key-value line beginning with `OK running=yes attached=no ... health=standby abi=15 ... v5_mode=two-tier macro_engine=r-plus build_profile=v5`.

## Step 4: Run a safe candidate transaction cycle

Next, read the current candidate generation, stage a candidate edit (`SET window-ms 2000`), dry-run validate it, and discard it so the running configuration stays untouched.

1. Read the current `candidate_generation` value:

```bash
sudo ./build/lapisctl inspect running
```

Note the `candidate_generation` number printed in the output (for example, `1` on a fresh start), and substitute it for `<GEN>` below.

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

Return to the first terminal running `lapis_run` and press `Ctrl+C` (or send `SIGTERM` from the second terminal). The daemon drains its ring buffer, removes its control socket lock, and exits cleanly.

## Next steps

- Browse the [LAPIS v5 documentation hub](../README.md) to explore all guides and specifications.
- Follow the [Production deployment guide](../operations/deployment_production.md) to install systemd units and attach LAPIS to live network interfaces.
- Review the [CLI and HTTP API reference](../reference/cli_and_api.md) for the complete `lapisctl` command set and WebUI HTTP endpoints.
