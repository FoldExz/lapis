#!/usr/bin/env python3
"""Host primitives vs independent Python references."""
import math, os, random, subprocess, sys, pathlib, unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "codegen"))
import hsip_ref
BIN = ROOT / os.environ.get("LAPIS_TEST_OUT", "build") / "prim_test"
M64 = (1 << 64) - 1


def run(mode, text):
    return subprocess.run([str(BIN), mode], input=text, capture_output=True, text=True, check=True).stdout.split("\n")[:-1]


def mix64(x):
    x &= M64
    x ^= x >> 30; x = (x * 0xbf58476d1ce4e5b9) & M64
    x ^= x >> 27; x = (x * 0x94d049bb133111eb) & M64
    return x ^ (x >> 31)


def gcra_ref(T, tau, arrivals):
    """Textbook GCRA virtual scheduling (ITU-T I.371): TAT updated only when conforming."""
    tat, out = 0, []
    for ta in arrivals:
        if ta < tat - tau:
            out.append(0)
        else:
            tat = max(tat, ta) + T
            out.append(1)
    return out


class Prim(unittest.TestCase):
    def test_gcra_matches_reference(self):
        rnd = random.Random(7)
        for T, burst in ((1_000_000, 1), (1_000_000, 20), (100_000, 5), (50_000_000, 3)):
            tau = (burst - 1) * T
            t, arr = 0, []
            for _ in range(5000):
                t += rnd.choice((0, 1, 10_000, 90_000, 400_000, 1_200_000, 70_000_000))
                arr.append(t)
            got = [int(v) for v in run("gcra", f"{T} {tau}\n" + "\n".join(map(str, arr)))]
            self.assertEqual(got, gcra_ref(T, tau, arr))

    def test_gcra_long_run_rate(self):
        # 1000 pps offered at 10x rate for 2 s => ~ rate*2 + burst conforming
        T, burst = 1_000_000, 10
        arr = [i * 100_000 for i in range(20000)]
        got = sum(int(v) for v in run("gcra", f"{T} {(burst-1)*T}\n" + "\n".join(map(str, arr))))
        self.assertAlmostEqual(got, 2000 + burst, delta=3)

    def test_mix_hll(self):
        xs = [0, 1, 2, 0xdeadbeef, M64, 12345678901234]
        for x, line in zip(xs, run("mix", "\n".join(map(str, xs)))):
            h, idx, rho = map(int, line.split())
            self.assertEqual(h, mix64(x))
            self.assertEqual(idx, h >> 54)
            w = ((h << 10) | (1 << 9)) & M64
            self.assertEqual(rho, 64 - w.bit_length() + 1)
            self.assertTrue(1 <= rho <= 55)

    def test_qlog_monotone_and_range(self):
        xs = list(range(0, 100000)) + [2 ** k + d for k in range(17, 32) for d in (-1, 0, 1)]
        xs = sorted(set(x for x in xs if 0 <= x < 2 ** 32))
        ys = [int(v) for v in run("qlog", "\n".join(map(str, xs)))]
        self.assertTrue(all(a <= b for a, b in zip(ys, ys[1:])))
        self.assertEqual(ys[xs.index(8)], 8)
        self.assertLessEqual(max(ys), 239)

    def test_isqrt(self):
        rnd = random.Random(3)
        xs = [0, 1, 2, 3, 4, 15, 16, 17, 10 ** 12, 2 ** 62, 2 ** 64 - 1] + [rnd.getrandbits(rnd.randint(1, 64)) for _ in range(2000)]
        for x, v in zip(xs, run("isqrt", "\n".join(map(str, xs)))):
            self.assertEqual(int(v), math.isqrt(x), x)

    def test_hll_integer_estimator_error(self):
        """The timer's integer estimator (spec 6.2) using production C mix/hll_idx/hll_rho and math_lut.h."""
        import re
        lut_src = (ROOT / "include" / "lapis" / "ml" / "math_lut.h").read_text(encoding="utf-8")
        m_ln = re.search(r"LN_TAB\[1025\]\s*=\s*\{([^}]+)\}", lut_src)
        m_pow = re.search(r"HLL_POW\[64\]\s*=\s*\{([^}]+)\}", lut_src)
        self.assertIsNotNone(m_ln, "LN_TAB missing from include/lapis/ml/math_lut.h")
        self.assertIsNotNone(m_pow, "HLL_POW missing from include/lapis/ml/math_lut.h")
        tab = [int(tok.strip()) for tok in m_ln.group(1).split(",") if tok.strip()]
        hll_pow = [int(tok.strip().rstrip("ULul")) for tok in m_pow.group(1).split(",") if tok.strip()]
        self.assertEqual(len(tab), 1025)
        self.assertEqual(len(hll_pow), 64)
        self.assertEqual(tab, [0] + [round(1024 * math.log(1024 / z)) for z in range(1, 1025)])
        self.assertEqual(hll_pow, [1 << (32 - min(r, 32)) for r in range(64)])

        rnd = random.Random(11)
        worst = 0.0
        for n in (100, 1000, 5000, 50000):
            keys = [rnd.getrandbits(64) for _ in range(n)]
            regs = [0] * 1024
            for line in run("mix", "\n".join(map(str, keys))):
                _, idx, rho = map(int, line.split())
                if rho > regs[idx]:
                    regs[idx] = rho
            S = sum(hll_pow[r & 63] for r in regs)
            zeros = regs.count(0)
            E = (755542 << 32) // S
            if E <= 2560 and zeros:
                E = tab[zeros]
            worst = max(worst, abs(E - n) / n)
        self.assertLess(worst, 0.10)

    def test_shares_invariants(self):
        """Per-CPU budget shares: sum exactly 65536, floor 1/(4n) for every CPU, no share above the whole budget."""
        rng = random.Random(7)
        cases = [(1, 0, [0]), (1, 5, [123456]), (2, 0, [0, 0]), (2, 0, [1000, 0]), (4, 3, [0, 0, 0, 0])]
        for _ in range(300):
            n = rng.randint(1, 16)
            cases.append((n, rng.randint(0, 50), [rng.choice([0, rng.randint(0, 10**6), rng.randint(0, 2**33)]) for _ in range(n)]))
        for n, add, cnt in cases:
            text = f"{n} {add} " + " ".join(map(str, cnt)) + "\n"
            num = [int(x) for x in run("shares", text)]
            floor = 65536 // (4 * n)
            self.assertEqual(len(num), n)
            self.assertEqual(sum(num), 65536, (n, add, cnt, num))
            self.assertTrue(all(v >= floor for v in num), (n, cnt, num))
            self.assertTrue(all(v <= 65536 for v in num))
            if n == 1:
                self.assertEqual(num, [65536])
            # shares follow the weights (up to the floor and rounding)
            w = [((c + add) & 0xFFFFFFFF) for c in cnt]
            if sum(w) > 0 and n > 1:
                rest = 65536 - n * floor
                ref = [floor + rest * wi // sum(w) for wi in w]
                for got, exp in zip(num, ref):
                    self.assertLessEqual(abs(got - exp), n, (n, cnt, num, ref))

    def test_cookie_matches_reference(self):
        """chal_cookie (HalfSipHash-2-4) vs the Python reference, which is itself pinned to the published empty-message vector."""
        self.assertEqual(hsip_ref.halfsiphash24(bytes(range(8)), b"").to_bytes(4, "little").hex(), "a9359f5b")
        rnd = random.Random(7)
        rows = [(rnd.getrandbits(64), rnd.getrandbits(32), rnd.getrandbits(32), rnd.getrandbits(16), rnd.getrandbits(16)) for _ in range(2000)]
        got = run("cookie", "".join("%d %d %d %d %d\n" % r for r in rows))
        self.assertEqual([int(x) for x in got], [hsip_ref.cookie(*r) for r in rows])

    def test_siphash_matches_openssl(self):
        """Production SipHash-2-4 compared with an independent OpenSSL implementation."""
        rng = random.Random(20261111)
        rows = [(bytes(range(16)), bytes(range(32)))]
        rows += [(rng.randbytes(16), rng.randbytes(32)) for _ in range(256)]
        words = [tuple(int.from_bytes(b[i:i+8], "little") for b in (k, m) for i in range(0, len(b), 8)) for k, m in rows]
        got = [int(v) for v in run("siphash", "".join(" ".join(map(str, w))+"\n" for w in words))]
        for result, (key, msg) in zip(got, rows):
            ref = subprocess.run(["openssl", "mac", "-macopt", "hexkey:"+key.hex(),
                                  "-macopt", "size:8", "-macopt", "c-rounds:2",
                                  "-macopt", "d-rounds:4", "SIPHASH"],
                                 input=msg, capture_output=True, check=True).stdout.decode().strip()
            self.assertEqual(result, int.from_bytes(bytes.fromhex(ref), "little"))

    def test_siphash_matches_hsip_ref(self):
        """Production SipHash-2-4 matches pure-Python hsip_ref.sip24_4w reference (A17-7)."""
        rng = random.Random(20261208)
        rows = [(0x0706050403020100, 0x0f0e0d0c0b0a0908, 0, 1, 2, 3)]
        rows += [tuple(rng.getrandbits(64) for _ in range(6)) for _ in range(128)]
        got = [int(v) for v in run("siphash", "".join(" ".join(map(str, w)) + "\n" for w in rows))]
        self.assertEqual(got, [hsip_ref.sip24_4w(*w) for w in rows])

    def test_contention(self):
        out = subprocess.run([str(BIN)], capture_output=True, text=True, check=True).stdout
        self.assertIn("prim_test OK", out)


if __name__ == "__main__":
    unittest.main()
