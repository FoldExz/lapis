# SPDX-License-Identifier: BSD-2-Clause
"""JSONL live tailing, checkpoint persistence, and epoch-by-epoch replay workers."""

import errno
import json
import os
import pathlib
import stat
import sys
import tempfile
import time

from .eval_collect import _bounded_glob, _facade_attr
from .state import _decode_event

DEFAULT_WATCH_PATTERN = "lapis*.jsonl"
MAX_RECORD_BYTES = 64 * 1024


def _open_readonly_nofollow(name, flags=0):
    open_flags = os.O_RDONLY | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.open(name, open_flags)


def _find_latest_jsonl(watch_dir, watch_pattern=DEFAULT_WATCH_PATTERN, on_error=None):
    candidates = []
    root = pathlib.Path(watch_dir)
    for path in _bounded_glob(root, watch_pattern, 2, on_error):
        try:
            info = path.lstat()
            if stat.S_ISREG(info.st_mode):
                candidates.append((info.st_mtime_ns, path))
        except OSError as exc:
            if on_error is not None:
                on_error(path, exc)
    return max(candidates)[1] if candidates else None


def _tail_anchor(fp, offset):
    size = min(offset, 128)
    return os.pread(fp.fileno(), size, offset - size).hex() if size else ""


def _read_tail_checkpoint(path):
    try:
        with open(path, "r", encoding="utf-8", opener=_open_readonly_nofollow) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OSError("Tail checkpoint must be a regular file")
            return json.loads(stream.read(8192))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[exporter] invalid tail checkpoint {path}: {exc}", file=sys.stderr)
        return None


def _save_tail_checkpoint(path, checkpoint):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            delete=False,
        ) as stream:
            temp = pathlib.Path(stream.name)
            json.dump(checkpoint, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temp.replace(path)
        temp = None
        return True
    except OSError as exc:
        print(f"[exporter] cannot save tail checkpoint {path}: {exc}", file=sys.stderr)
        return False
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def _read_tail_chunk(fp, offset, discarding, max_record_bytes, state, stop_event, rewind=True):
    more = False
    read_error = None
    try:
        for _ in range(4096):
            if stop_event.is_set():
                break
            line = fp.readline(max_record_bytes + 1)
            if not line:
                break
            terminated = line.endswith(b"\n")
            if discarding or len(line) > max_record_bytes:
                offset += len(line)
                discarding = not terminated
            elif terminated:
                state.ingest_line(line.decode("utf-8", errors="replace"))
                offset += len(line)
            else:
                if rewind:
                    fp.seek(offset)
                break
        else:
            more = True
    except OSError as exc:
        read_error = exc
    return offset, discarding, more, read_error


def tail_worker(
    state,
    stop_event,
    jsonl_path=None,
    watch_dir=None,
    poll_s=0.25,
    watch_pattern=DEFAULT_WATCH_PATTERN,
    state_file=None,
):
    """Continuously tail a single JSONL file or automatically follow newest JSONL in watch_dir."""
    explicit = pathlib.Path(jsonl_path) if jsonl_path else None
    target = explicit
    current_path = None
    current_identity = None
    offset = 0
    anchor = ""
    discarding = False
    fp = None
    checkpoint_path = pathlib.Path(state_file) if state_file else None
    saved = _read_tail_checkpoint(checkpoint_path) if checkpoint_path else None
    next_checkpoint = 0.0
    next_scan = 0.0
    max_record_bytes = MAX_RECORD_BYTES
    denied_path = None

    def report_permission_denied(path, exc):
        nonlocal denied_path
        if exc.errno != errno.EACCES:
            return
        with state.lock:
            state.tail_permission_denied += 1
        if denied_path != path:
            print(f"[exporter] telemetry permission denied on {path}: {exc}", file=sys.stderr)
            denied_path = path

    def save_cursor():
        nonlocal saved
        checkpoint = {
            "path": str(current_path.absolute()),
            "identity": list(current_identity),
            "offset": offset,
            "anchor": anchor,
            "discarding": discarding,
            "baseline": state.stream_baseline(),
        }
        if checkpoint != saved and _save_tail_checkpoint(checkpoint_path, checkpoint):
            saved = checkpoint

    try:
        while not stop_event.is_set():
            if explicit is None and watch_dir and time.monotonic() >= next_scan:
                target = _find_latest_jsonl(watch_dir, watch_pattern, report_permission_denied) or target
                next_scan = time.monotonic() + 3.0
            reopen = fp is None or target != current_path
            if fp and not reopen:
                try:
                    info = current_path.stat()
                    reopen = (
                        (info.st_dev, info.st_ino) != current_identity
                        or info.st_size < offset
                        or _tail_anchor(fp, offset) != anchor
                    )
                except OSError as exc:
                    report_permission_denied(current_path, exc)
            if target and reopen:
                next_fp = None
                try:
                    open_fn = _facade_attr("open", open)
                    next_fp = open_fn(
                        target,
                        "rb",
                        opener=lambda name, flags: os.open(
                            name,
                            os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_NOFOLLOW", 0),
                        ),
                    )
                    info = os.fstat(next_fp.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise OSError("Telemetry source must be a regular file")
                    identity = (info.st_dev, info.st_ino)
                    if checkpoint_path and target.resolve() == checkpoint_path.resolve():
                        print("[exporter] tail checkpoint path matches the input file", file=sys.stderr)
                        checkpoint_path = None
                        saved = None
                    resume = (
                        fp is None
                        and target == current_path
                        and identity == current_identity
                        and info.st_size >= offset
                        and _tail_anchor(next_fp, offset) == anchor
                    )
                    baseline = None
                    if target == current_path:
                        baseline = state.stream_baseline()
                    if current_path is None and isinstance(saved, dict):
                        pos = saved.get("offset")
                        same_path = saved.get("path") == str(target.absolute())
                        if same_path:
                            baseline = saved.get("baseline")
                        resume = (
                            same_path
                            and saved.get("identity") == list(identity)
                            and type(pos) is int
                            and 0 <= pos <= info.st_size
                            and saved.get("anchor") == _tail_anchor(next_fp, pos)
                        )
                        if resume:
                            offset, anchor = pos, saved["anchor"]
                            discarding = saved.get("discarding") is True
                    if resume:
                        next_fp.seek(offset)
                except OSError as exc:
                    report_permission_denied(target, exc)
                    if next_fp:
                        next_fp.close()
                else:
                    denied_path = None
                    if fp:
                        try:
                            if _tail_anchor(fp, offset) == anchor:
                                for _ in range(16):
                                    if stop_event.is_set():
                                        break
                                    offset, discarding, drained_more, drain_err = _read_tail_chunk(
                                        fp,
                                        offset,
                                        discarding,
                                        max_record_bytes,
                                        state,
                                        stop_event,
                                        rewind=False,
                                    )
                                    if drain_err is not None or not drained_more:
                                        break
                        except OSError:
                            pass
                        fp.close()
                    if target == current_path:
                        baseline = state.stream_baseline()
                    if not resume or current_path is None:
                        state.reset_run_stream(target, baseline)
                    current_path = target
                    current_identity = identity
                    if not resume:
                        offset = 0
                        anchor = ""
                        discarding = False
                    fp = next_fp
            more = False
            if fp:
                read_failed = False
                offset, discarding, more, read_err = _read_tail_chunk(
                    fp, offset, discarding, max_record_bytes, state, stop_event, rewind=True
                )
                if read_err is not None:
                    read_failed = True
                    print(f"[exporter] tail read error on {current_path}: {read_err}", file=sys.stderr)
                try:
                    anchor = _tail_anchor(fp, offset)
                except OSError:
                    anchor = None
                if anchor is None:
                    fp.close()
                    fp = None
                elif checkpoint_path and time.monotonic() >= next_checkpoint:
                    save_cursor()
                    next_checkpoint = time.monotonic() + 1.0
                if fp and read_failed:
                    fp.close()
                    fp = None
            stop_event.wait(0 if more else poll_s)
    finally:
        if fp:
            if checkpoint_path and anchor is not None:
                save_cursor()
            fp.close()


def replay_worker(state, stop_event, replay_path, speed=1.0, loop=True):
    """Replay a recorded lapis-events.jsonl epoch-by-epoch via bounded line streaming."""
    path = pathlib.Path(replay_path)
    step_s = max(0.05, 1.0 / max(0.1, speed))
    max_record_bytes = MAX_RECORD_BYTES
    while not stop_event.is_set():
        try:
            fp = open(path, "rb", opener=_open_readonly_nofollow)
        except OSError as exc:
            print(f"[exporter] replay read error on {path}: {exc}", file=sys.stderr)
            if not loop:
                break
            stop_event.wait(2.0)
            continue
        try:
            info = os.fstat(fp.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OSError("Replay source must be a regular file")
            state.reset_run_stream(path)
            prev_epoch = None
            discarding = False
            while not stop_event.is_set():
                raw = fp.readline(max_record_bytes + 1)
                if not raw:
                    break
                terminated = raw.endswith(b"\n")
                if discarding or len(raw) > max_record_bytes:
                    discarding = not terminated
                    continue
                ev = _decode_event(raw.decode("utf-8", errors="replace"))
                if ev is None:
                    continue
                ep = ev.get("epoch")
                if ev.get("ev") == "verdict" and ep:
                    if prev_epoch is not None and ep != prev_epoch:
                        stop_event.wait(step_s)
                    prev_epoch = ep
                state.ingest_event(ev)
        except OSError as exc:
            print(f"[exporter] replay read error on {path}: {exc}", file=sys.stderr)
            if not loop:
                break
            stop_event.wait(2.0)
            continue
        finally:
            fp.close()
        if not loop:
            break
        stop_event.wait(2.0)
