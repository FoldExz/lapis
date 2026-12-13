#!/usr/bin/env python3
"""Check epoch bank accounting at settle, writer drain and reuse."""
from itertools import product
NCPU = 8
PPS_PER_CPU = 200_000
SETTLE_NS = 2_000_000


def run(scheme, active_during_settle):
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
    for c in active_during_settle:
        write(c, int(PPS_PER_CPU * SETTLE_NS / 1e9))
    seen = 0                                    # t2: aggregate the OLD bank
    for c in range(NCPU):
        ok = (cpu_ep[c] == old) if scheme == "spec" else (tag[c][old & 1] == old)
        if ok:
            seen += bank[c][old & 1]
    return truth, seen


def check_bank_reuse():
    # Each writer holds its epoch from entry until publication. Model the
    # rotation/aggregation guards at each possible writer-completion order.
    for n in range(NCPU + 1):
        for completed in product((False, True), repeat=n):
            old_epoch, epoch = 1, 2
            old_bank, new_bank = old_epoch & 1, epoch & 1
            active = [[0, 0] for _ in range(NCPU)]
            counts = [[0, 0] for _ in range(NCPU)]
            tags = [[0, 0] for _ in range(NCPU)]
            for cpu, done in enumerate(completed):
                active[cpu][old_bank] = int(not done)
                tags[cpu][old_bank] = old_epoch
                counts[cpu][old_bank] = 3 if done else 2
                tags[cpu][new_bank] = epoch
                counts[cpu][new_bank] = 1

            def busy(bank):
                return any(cpu[bank] for cpu in active)

            def aggregate(target):
                bank = target & 1
                if epoch != target + 1 or busy(bank):
                    return None
                return sum(row[bank] for row, tag in zip(counts, tags) if tag[bank] == target)

            assert busy((epoch + 1) & 1) == (not all(completed))
            assert aggregate(old_epoch) == (3 * n if all(completed) else None)
            for cpu, done in enumerate(completed):
                if not done:
                    counts[cpu][old_bank] += 1
                    active[cpu][old_bank] = 0
            assert not busy((epoch + 1) & 1)
            assert aggregate(old_epoch) == 3 * n
            epoch += 1
            assert aggregate(old_epoch) is None
            # On first write to the reused bank, clear its old value.
            tags[0][old_bank] = epoch
            counts[0][old_bank] = 7
            assert aggregate(epoch - 1) == n
            epoch += 1
            assert aggregate(epoch - 1) == 7  # idle CPUs retain stale tags
    print("epoch model: 511 writer-drain/reuse states passed")


if __name__ == "__main__":
    for active in product((False, True), repeat=NCPU):
        cpus = [cpu for cpu, used in enumerate(active) if used]
        truth, seen = run("tag", cpus)
        assert seen == truth == NCPU * PPS_PER_CPU
        truth, seen = run("spec", cpus)
        assert seen == truth - len(cpus) * PPS_PER_CPU
    for s in ("spec", "tag"):
        t, v = run(s, range(NCPU))
        print(f"{s:5s} truth={t:>9d} aggregated={v:>9d} ({100*v/t:5.1f}%)")
    print("epoch model: 256 settle CPU masks passed")
    check_bank_reuse()
