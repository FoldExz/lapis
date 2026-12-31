#!/usr/bin/env python3
"""Scan a directory or .tar.gz archive for anonymity and double-blind leaks."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

FORBIDDEN_BASENAMES = {".git", "CITATION.cff"}
FORBIDDEN_SUBPATHS = (("docs", "audits"),)
IMAGE_EXTS = {".png", ".webp", ".jpg"}
ALLOWED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "localhost"}
ALLOWED_FILE_URI_PATHS = {"tests/unit/webui/test_webui_auth.py"}
SYSTEMD_UNIT_SUFFIXES = (".service", ".socket", ".target", ".timer")
LOCAL_SKIP_DIRS = {
    "node_modules", "build", "validation", ".venv", "venv", "__pycache__",
    ".pytest_cache", "dont touch",
}
LOCAL_SKIP_PATHS = {".github/context-mode", "experiments/results"}

# Build literal needle strings without embedding raw trigger substrings in source.
NEEDLE_HOME = "/" + "home/"
NEEDLE_USERS = "/" + "Users/"
NEEDLE_WIN_USERS = "C:\\" + "Users\\"
NEEDLE_FILE_URI = "file:" + "///"
NEEDLE_CONV_URI = "conversation:" + "//"

TEXT_NEEDLES = (
    NEEDLE_HOME,
    NEEDLE_USERS,
    NEEDLE_FILE_URI,
    NEEDLE_CONV_URI,
)

EMAIL_RE_STR = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
EMAIL_RE_BYTES = re.compile(rb"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
# RFC 6598 Shared Address Space (100.64.0.0/10, commonly used by Tailscale/CGNAT).
CGNAT_RE_STR = re.compile(r"(?<![0-9.])(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![0-9.])")
CGNAT_RE_BYTES = re.compile(rb"(?<![0-9.])(100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![0-9.])")


def normalize_rel(rel: str) -> str:
    parts = [p for p in Path(rel).parts if p not in ("", ".")]
    return "/".join(parts)


def strip_archive_root(rel: str, has_single_root: bool) -> str:
    parts = [p for p in Path(rel).parts if p not in ("", ".")]
    if has_single_root and len(parts) > 1:
        return "/".join(parts[1:])
    return "/".join(parts)


def is_forbidden_path(rel_path: str) -> str | None:
    parts = [p for p in Path(rel_path).parts if p not in ("", ".")]
    if not parts:
        return None
    for part in parts:
        if part in FORBIDDEN_BASENAMES:
            return f"forbidden path component '{part}'"
    for sub in FORBIDDEN_SUBPATHS:
        n = len(sub)
        for i in range(len(parts) - n + 1):
            if tuple(parts[i : i + n]) == sub:
                return f"forbidden path '{'/'.join(sub)}'"
    return None


def is_cgnat_allowlisted(rel_path: str, ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return True
    norm = normalize_rel(rel_path)
    if norm.startswith("docs/reference/rfc"):
        return True
    # Allow RFC 6598 network literal (100.64.0.0/10) and documented lab CGNAT pool (100.64.24.0/24).
    if ip == "100.64.0.0" or ip.startswith("100.64.24."):
        return True
    return False


def is_email_allowlisted(rel_path: str, domain: str) -> bool:
    norm = normalize_rel(rel_path)
    if norm.startswith("docs/reference/rfc"):
        return True
    if Path(norm).name == "licenses.md":
        return True
    dom = domain.lower().rstrip(".")
    return dom in ALLOWED_EMAIL_DOMAINS or any(
        dom.endswith(f".{allowed}") for allowed in ALLOWED_EMAIL_DOMAINS
    )


def scan_image_bytes(rel_path: str, data: bytes) -> list[str]:
    findings: list[str] = []
    for needle in TEXT_NEEDLES:
        if needle.encode("ascii") in data:
            findings.append(f"{rel_path}: image bytes contain '{needle}'")
    if NEEDLE_WIN_USERS.lower().encode("ascii") in data.lower():
        findings.append(f"{rel_path}: image bytes contain '{NEEDLE_WIN_USERS}'")
    for m in EMAIL_RE_BYTES.finditer(data):
        domain = m.group(1).decode("ascii", errors="replace")
        if not is_email_allowlisted(rel_path, domain):
            email = m.group(0).decode("ascii", errors="replace")
            findings.append(f"{rel_path}: image bytes contain non-allowlisted email '{email}'")
    for m in CGNAT_RE_BYTES.finditer(data):
        ip = m.group(1).decode("ascii", errors="replace")
        if not is_cgnat_allowlisted(rel_path, ip):
            findings.append(f"{rel_path}: image bytes contain non-allowlisted CGNAT/Tailscale IP '{ip}'")
    return findings


def scan_text_bytes(rel_path: str, data: bytes) -> list[str]:
    if b"\x00" in data:
        return []
    findings: list[str] = []
    norm = normalize_rel(rel_path)
    text = data.decode("utf-8", errors="replace")
    for needle in TEXT_NEEDLES:
        if needle == NEEDLE_FILE_URI and norm in ALLOWED_FILE_URI_PATHS:
            continue
        if needle in text:
            findings.append(f"{rel_path}: contains '{needle}'")
    if NEEDLE_WIN_USERS.lower() in text.lower():
        findings.append(f"{rel_path}: contains '{NEEDLE_WIN_USERS}'")
    for m in EMAIL_RE_STR.finditer(text):
        domain = m.group(1)
        if domain.lower().endswith(SYSTEMD_UNIT_SUFFIXES):
            continue
        if not is_email_allowlisted(rel_path, domain):
            findings.append(f"{rel_path}: contains non-allowlisted email '{m.group(0)}'")
    for m in CGNAT_RE_STR.finditer(text):
        ip = m.group(1)
        if not is_cgnat_allowlisted(rel_path, ip):
            findings.append(f"{rel_path}: contains non-allowlisted CGNAT/Tailscale IP '{ip}'")
    return findings


def scan_directory(root: Path, *, from_archive: bool = False) -> tuple[int, list[str]]:
    findings: list[str] = []
    scanned_files = 0

    top_entries = list(root.iterdir())
    has_single_root = from_archive and len(top_entries) == 1 and top_entries[0].is_dir()
    tracked = None
    tracked_dirs = set()
    if not from_archive and (root / ".git").exists():
        index = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
        tracked = set(os.fsdecode(index).split("\0")) - {""}
        tracked_dirs = {parent.as_posix() for path in tracked for parent in Path(path).parents}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        for dname in list(dirnames):
            full_rel = normalize_rel(str(rel_dir / dname))
            if tracked is not None and full_rel not in tracked_dirs:
                dirnames.remove(dname)
                continue
            if not from_archive and (
                dname in LOCAL_SKIP_DIRS or dname.startswith("build-")
                or full_rel in LOCAL_SKIP_PATHS
            ):
                dirnames.remove(dname)
                continue
            reason = is_forbidden_path(full_rel)
            if reason:
                findings.append(f"{full_rel}: {reason}")
                if dname == ".git":
                    dirnames.remove(dname)

        for fname in filenames:
            fpath = Path(dirpath) / fname
            raw_rel = normalize_rel(str(rel_dir / fname))
            if tracked is not None and raw_rel not in tracked:
                continue
            check_rel = strip_archive_root(raw_rel, has_single_root)
            reason = is_forbidden_path(raw_rel)
            if reason:
                findings.append(f"{raw_rel}: {reason}")
                continue
            if fpath.is_symlink():
                continue
            try:
                data = fpath.read_bytes()
            except OSError as exc:
                findings.append(f"{raw_rel}: failed to read ({exc})")
                continue
            scanned_files += 1
            ext = fpath.suffix.lower()
            if ext in IMAGE_EXTS:
                findings.extend(scan_image_bytes(check_rel, data))
            else:
                findings.extend(scan_text_bytes(check_rel, data))

    return scanned_files, findings


def scan_tarball(archive_path: Path) -> tuple[int, list[str]]:
    findings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="lapis-anon-") as tmpdir:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                norm_name = normalize_rel(member.name)
                reason = is_forbidden_path(norm_name)
                if reason:
                    findings.append(f"{norm_name}: {reason}")
            if sys.version_info >= (3, 12):
                tf.extractall(tmpdir, filter="data")
            else:
                root_real = os.path.realpath(tmpdir)
                safe_members = []
                for m in tf.getmembers():
                    if m.issym() or m.islnk() or m.isdev():
                        continue
                    dest = os.path.realpath(os.path.join(root_real, m.name))
                    if dest != root_real and not dest.startswith(root_real + os.sep):
                        raise ValueError(f"Unsafe tar member path: {m.name}")
                    safe_members.append(m)
                tf.extractall(tmpdir, members=safe_members)
        scanned_files, dir_findings = scan_directory(Path(tmpdir), from_archive=True)
        findings.extend(dir_findings)
    # Deduplicate while preserving order
    seen: set[str] = set()
    unique_findings: list[str] = []
    for item in findings:
        if item not in seen:
            seen.add(item)
            unique_findings.append(item)
    return scanned_files, unique_findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Check directory or .tar.gz for anonymity leaks.")
    parser.add_argument("target", help="Git checkout (tracked files), plain directory, or .tar.gz archive")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target not found: {target}", file=sys.stderr)
        return 2

    if target.is_dir():
        scanned_files, findings = scan_directory(target)
    elif target.is_file() and (target.name.endswith(".tar.gz") or target.name.endswith(".tgz")):
        scanned_files, findings = scan_tarball(target)
    else:
        print(f"ERROR: target must be a directory or .tar.gz archive: {target}", file=sys.stderr)
        return 2

    if findings:
        print(f"ANONYMITY CHECK FAILED ({len(findings)} issue(s) across {scanned_files} files):")
        for item in findings:
            print(f"  - {item}")
        return 1

    print(f"ANONYMITY CHECK PASSED ({scanned_files} files scanned, 0 leaks found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
