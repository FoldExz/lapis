"""Integer bank scoring and synthetic E13 controller replay."""

from collections import defaultdict

from e13_format5 import CLASSES, Q14, SECOND

FLOOR = (15, 150, 500, 300, 80)
SELECTORS = ("DT", "RF", "MLP")
NORMAL, SUSPECT, ATTACK = range(3)


def tree_vote(tree, enc):
    index = 0
    while True:
        node = tree["nodes"][index]
        f = node["feature"]
        if f == 255:
            return node["label"]
        index = node["left"] if enc[f] <= node["threshold"] else node["right"]


def mlp_score(margin):
    return 500 + ((max(-32000, min(32000, margin)) + (63 if margin > 0 else 0)) >> 6)


def bank_scores(entry, enc):
    mlp = entry["mlp"]
    scaled = [x * s >> 14 for x, s in zip(enc, mlp["scale"])]
    margin = mlp["intercept"]
    mul = 1 if entry["dt"]["format"] & 1 else 256
    for bias, weight, output in zip(mlp["bias"], mlp["weight"], mlp["output"]):
        if output:
            hidden = max(0, (bias * 256 + mul * sum(x * w for x, w in zip(scaled, weight))) >> 8)
            margin += (hidden * output) >> 14
    return (
        1000 * tree_vote(entry["dt"], enc),
        1000 * sum(tree_vote(tree, enc) for tree in entry["rf"]) // entry["rf_count"],
        mlp_score(margin),
    )


def context(row, legacy_cap=None):
    """Replay projection with a frozen baseline and no policy-derived L4 counters."""
    obs = row["observation"]
    p, u, v, d, h, rate = (obs[key] for key in ("P", "U", "V", "D", "H", "l3_rate"))
    cls = row["cls"]
    pps, ppsu = p * SECOND // d, u * SECOND // d
    # The legacy success counter is unavailable. Approximate it with observable
    # context match (DNS) or structural fraction (other classes).
    required = row["coverage"]["state_required"]
    vs = 1000 * v // p
    if cls == 4 and required:
        vs = 1000 * row["coverage"]["state_matched"] // required
    inputs = dict(pps=pps, floor_pps=FLOOR[cls], l3_rate=rate, unvr_permille=1000*u//p,
                  pool_permille=min(0x7fffffff, ppsu * 1000 // rate), vs_permille=vs,
                  l4_pressure=False)
    if legacy_cap:
        inputs.update(legacy_cap)
    inputs["ratio"] = min(0x7fffffff, Q14 * p * 1000 // h)
    inputs["ppsu"] = ppsu
    return inputs


def safety_cap(cls, c):
    safe = c["pool_permille"] < 600 and not c["l4_pressure"]
    healthy = safe and c["vs_permille"] >= (800 if cls == 4 else 700)
    if healthy and c["unvr_permille"] <= 50:
        return NORMAL
    if c["pps"] < c["floor_pps"] or (healthy and c["unvr_permille"] <= 150):
        return SUSPECT
    return ATTACK


def levels(score, cap):
    return (min(cap, ATTACK if score >= 650 else SUSPECT if score >= 450 else NORMAL),
            min(cap, ATTACK if score >= 500 else SUSPECT if score >= 350 else NORMAL))


def q_log2(x):
    if x < 8:
        return x
    power = x.bit_length() - 1
    return (power - 2) * 8 + ((x >> (power - 3)) & 7)


def legacy_encoding(row, c):
    """Format-3 proxy. The SYN fraction and new-source churn are absent."""
    p = row["observation"]["P"]
    return [
        q_log2(c["pps"]), q_log2(c["ppsu"]), c["unvr_permille"],
        c["vs_permille"] if row["cls"] != 2 else 0, 0, 0,
        1000 * row["observation"]["S1"] // p, 1000 * row["observation"]["S8"] // p,
        row["enc"][8], 0, 0, q_log2(c["ratio"]), q_log2(c["pool_permille"]),
    ]


def rule_levels(cls, c, stay=False):
    ratio, vs, pool = (c[key] for key in ("ratio", "vs_permille", "pool_permille"))
    floor_ok = c["pps"] >= c["floor_pps"] // (2 if stay else 1)
    if cls == 2:
        attack = ratio >= (2000 if stay else 4000) and vs <= (650 if stay else 300)
        suspect = ratio >= (1000 if stay else 2000) or vs <= (800 if stay else 600)
    elif cls == 4:
        attack = floor_ok and vs <= (750 if stay else 500)
        suspect = vs <= (900 if stay else 800)
    else:
        attack = floor_ok and (ratio >= (2000 if stay else 4000) or pool >= (450 if stay else 900))
        suspect = ratio >= (1000 if stay else 2000) or pool >= (300 if stay else 600)
    return ATTACK if attack else SUSPECT if suspect else NORMAL


def ml_levels(cls, c, score, prev, dwell):
    """Unsampled entry/stay, including the timer's corroboration and dwell."""
    raw, stay = levels(score, ATTACK)
    cap = safety_cap(cls, c)
    corroboration = rule_levels(cls, c)
    if raw == ATTACK and cap == ATTACK and corroboration < SUSPECT:
        if c["pool_permille"] < 600 and c["vs_permille"] >= (800 if cls == 4 else 700) and not c["l4_pressure"]:
            raw = SUSPECT
    raw, stay = min(raw, cap), min(stay, cap)
    if prev == NORMAL and raw == SUSPECT and dwell < 3 and corroboration < SUSPECT:
        raw = NORMAL
    elif prev > NORMAL and cap >= prev and stay < prev:
        if dwell < 3 or (prev == ATTACK and rule_levels(cls, c, True) == ATTACK):
            stay = prev
    return raw, stay


def replay(trace, use_mlp, hard_override=True):
    mode = since = debt = stable = 0
    out = []
    for i, (cls, c, score) in enumerate(trace):
        raw, stay = (ml_levels(cls, c, score, mode, i + 1 - since if since else 3) if use_mlp
                     else (rule_levels(cls, c), rule_levels(cls, c, True)))
        floor_ok = c["pps"] >= c["floor_pps"]
        debt = min(4, debt + 2) if raw == ATTACK and floor_ok else max(0, debt - 1)
        level = SUSPECT if raw == ATTACK and (debt < 4 or not floor_ok) else raw
        prev = mode
        if level > mode:
            mode, stable = mode + 1, 0
        elif level < mode and stay < mode:
            stable += 1
            if stable >= 5:
                mode, stable = mode - 1, 0
        else:
            stable = 0
        override = hard_override and floor_ok and (c["pool_permille"] >= 950 or c["l4_pressure"])
        if override:
            if mode != ATTACK:
                since = i + 1
            mode, stable = ATTACK, 0
        if mode != prev:
            since = i + 1
        out.append(mode)
    return out


def transitions(modes):
    changes, flaps = [], 0
    for i, cur in enumerate(modes):
        prev = modes[i - 1] if i else NORMAL
        if prev == cur:
            continue
        if any(b == prev and a == cur and i - time <= 5 for time, a, b in changes[-5:]):
            flaps += 1
        changes.append((i, prev, cur))
    return len(changes), flaps


def attack_counts(bank, holdout):
    result = {name: {model: {"positives": 0, "detected": 0, "capped": 0, "proposed": 0}
                     for model in SELECTORS} for name in CLASSES}
    for row in holdout:
        if not row["ground_truth"]["y"]:
            continue
        cls = row["cls"]
        c = context(row)
        cap = safety_cap(cls, c)
        for model, score in zip(SELECTORS, bank_scores(bank[cls], row["enc"])):
            counts = result[row["class"]][model]
            entry, _ = ml_levels(cls, c, score, NORMAL, 3)
            counts["positives"] += 1
            counts["proposed"] += score >= 650
            counts["capped"] += score >= 650 and cap < ATTACK
            counts["detected"] += entry == ATTACK
    return result


def near_threshold_replay(bank, holdout):
    traces = defaultdict(list)
    for row in holdout:
        cls = row["cls"]
        c = context(row)
        traces[row["trace_id"], cls].append((row["window"], row["ground_truth"]["y"],
                                            (cls, c, bank_scores(bank[cls], row["enc"])[2])))
    result = {name: dict(traces=0, windows=0, r_transitions=0, r_flaps=0, mlp_transitions=0, mlp_flaps=0,
                         r_attacks=0, mlp_attacks=0, positives=0, r_benign_attacks=0, mlp_benign_attacks=0)
              for name in CLASSES}
    for (_, cls), rows in traces.items():
        if {y for _, y, _ in rows} != {0, 1}:
            continue
        # Select mixed traces near at least one frozen entry/stay MLP threshold or
        # within 10% of a class's LAPIS-R entry threshold.
        targets = ((("ratio", 4000), ("ratio", 2000), ("vs_permille", 300), ("vs_permille", 600))
                   if cls == 2 else (("vs_permille", 500), ("vs_permille", 800))
                   if cls == 4 else (("pool_permille", 600), ("pool_permille", 900),
                                     ("ratio", 2000), ("ratio", 4000)))
        if not any(min(abs(score - s) for s in (350, 450, 500, 650)) <= 50 or
                   any(abs(c[key] - v) * 10 <= v for key, v in targets)
                   for _, _, (_, c, score) in rows):
            continue
        rows.sort(key=lambda row: row[0])
        trace = [sample for _, _, sample in rows]
        metrics = result[CLASSES[cls]]
        metrics["traces"] += 1
        metrics["windows"] += len(trace)
        metrics["positives"] += sum(y for _, y, _ in rows)
        for name, use_mlp in (("r", False), ("mlp", True)):
            modes = replay(trace, use_mlp)
            changes, flips = transitions(modes)
            metrics[name + "_transitions"] += changes
            metrics[name + "_flaps"] += flips
            metrics[name + "_attacks"] += sum(y and mode == ATTACK for (_, y, _), mode in zip(rows, modes))
            metrics[name + "_benign_attacks"] += sum(not y and mode == ATTACK for (_, y, _), mode in zip(rows, modes))
    return result
