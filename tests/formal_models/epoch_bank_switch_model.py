#!/usr/bin/env python3
"""Model showing why a single per-CPU epoch tag skips active CPUs during settle."""
NCPU = 8
PPS_PER_CPU = 200_000
SETTLE_NS = 2_000_000


def run(scheme):
    bank = [[0, 0] for _ in range(NCPU)]
    cpu_ep = [0] * NCPU                         # spec scheme
    tag = [[-1, -1] for _ in range(NCPU)]       # fixed scheme: epoch held in each bank
    epoch = 1
    truth = 0

    def write(c, n):
        b = epoch & 1
        if scheme == "spec":
            if cpu_ep[c] != epoch:
                bank[c][b] = 0
                cpu_ep[c] = epoch
        else:
            if tag[c][b] != epoch:
                bank[c][b] = 0
                tag[c][b] = epoch
        bank[c][b] += n

    for c in range(NCPU):                       # one full window at epoch 1
        write(c, PPS_PER_CPU)
        truth += PPS_PER_CPU
    old, epoch = epoch, epoch + 1               # t1: epoch bump
    for c in range(NCPU):                       # settle: every active CPU sees packets
        write(c, int(PPS_PER_CPU * SETTLE_NS / 1e9))
    seen = 0                                    # t2: aggregate the OLD bank
    for c in range(NCPU):
        ok = (cpu_ep[c] == old) if scheme == "spec" else (tag[c][old & 1] == old)
        if ok:
            seen += bank[c][old & 1]
    return truth, seen


if __name__ == "__main__":
    for s in ("spec", "tag"):
        t, v = run(s)
        print(f"{s:5s} truth={t:>9d} aggregated={v:>9d} ({100*v/t:5.1f}%)")
