"""Integer reference encoder and split reader for the E13 format-5 corpus."""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path

FORMAT = 5
CLASSES = ("C_ARP", "C_ICMP", "C_TCP", "C_UDP", "C_DNS")
SPLITS = ("train", "validation", "holdout")
ACTIVE_SLOTS = (2, 3, 6, 7, 8, 11, 12)
MASKED_SLOTS = frozenset({0, 1, 4, 5, 9, 10})
Q14 = 1 << 14
SECOND = 10**9
UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
HISTORY_WINDOWS = 31
OBSERVER = "e13-format5-synthetic-aggregate-v1"
DATA_DIR = Path(__file__).resolve().parent / "data" / "e13_format5"


def baseline(history: list[int]) -> int:
    if len(history) != HISTORY_WINDOWS or any(
        type(p) is not int or not 0 <= p <= UINT32_MAX for p in history
    ):
        raise ValueError("expected 31 complete offered history counts")
    h = Q14 * history[0]
    for p in history[1:]:
        h = (7 * h + Q14 * p) // 8
    return h


def abstain_reason(obs: dict) -> str | None:
    for key, reason in (
        ("complete_window", "partial_window"),
        ("single_epoch", "mixed_epoch"),
        ("complete_state", "missing_required_state"),
        ("complete_sources", "missing_source_id"),
        ("capacity_scope_matches", "capacity_scope_mismatch"),
    ):
        if obs.get(key) is not True:
            return reason
    p, u, v, s1, s8, bc, duration, h, capacity = (
        obs[key] for key in ("P", "U", "V", "S1", "S8", "Bc", "D", "H", "l3_rate")
    )
    if any(type(x) is not int for x in (p, u, v, s1, s8, bc, duration, h, capacity)):
        return "invalid_arithmetic"
    if not 0 <= p <= UINT32_MAX:
        return "invalid_arithmetic"
    if p < 128:
        return "too_few_packets"
    if h == 0:
        return "cold_baseline"
    if capacity == 0:
        return "unconfigured_capacity"
    if not (
        0 <= u <= v <= p and 0 < s1 <= s8 <= p and s8 <= 8 * s1
        and 0 <= bc <= Q14 * p and 0 < duration <= UINT64_MAX
        and 0 < h <= Q14 * UINT32_MAX and 0 < capacity <= UINT32_MAX
    ):
        return "invalid_arithmetic"
    return None


def encode(obs: dict) -> list[int] | None:
    """Encode only offered counters. Python integers preserve exact wide quotients."""
    if abstain_reason(obs) is not None:
        return None
    p, h = obs["P"], obs["H"]
    x = Q14 * p
    a = obs["U"] * SECOND
    k = obs["l3_rate"] * obs["D"]
    enc = [0] * 13
    for slot, key in ((2, "U"), (3, "V"), (6, "S1"), (7, "S8")):
        enc[slot] = Q14 * obs[key] // p
    enc[8] = obs["Bc"] // p
    enc[11] = Q14 * max(0, x - h) // max(x, h)
    enc[12] = Q14 * a // (a + k)
    return enc


def validate_input(enc: list[int]) -> None:
    if (
        not isinstance(enc, list) or len(enc) != 13
        or any(type(x) is not int or not 0 <= x <= Q14 for x in enc)
        or any(enc[i] != 0 for i in MASKED_SLOTS)
    ):
        raise ValueError("invalid E13 format-5 training vector")


@contextmanager
def corpus_lock(directory: Path, *, exclusive: bool = False):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_split(directory: Path, split: str):
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    with gzip.open(directory / f"{split}.jsonl.gz", "rt", encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)
