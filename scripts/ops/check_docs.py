#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Documentation integrity and style guardrail for LAPIS 0.x.

Checks:
  1. Internal relative Markdown links and heading anchors across all docs.
  2. Backticked repo-relative file paths in active (non-paper) Markdown docs.
  3. Naming and style invariants (LAPIS 0.x track, engine R prose naming,
     no standalone '---' horizontal rules, no fragile hardcoded src/:line refs).
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "dont touch",
    "third_party",
    "validation",
    "build",
    "build-debug",
    "build-asan",
}
EXCLUDED_PREFIXES = (
    "experiments/results/",
    "paper/design_refs/",
)
EXCLUDED_FILES = {"src/webui/static/dist/assets/licenses.md"}

PATH_PREFIXES = (
    "src/",
    "include/",
    "docs/",
    "scripts/",
    "experiments/",
    "deploy/",
    "ml/",
    "tests/",
    "paper/",
    ".github/",
)

# Example git branch names that intentionally start with docs/
IGNORED_BACKTICK_TOKENS = {
    "docs/control-plane-examples",
}


def is_git_ignored(rel_path: str) -> bool:
    for candidate in (rel_path, rel_path + "/"):
        res = subprocess.run(
            ["git", "check-ignore", "-q", candidate],
            cwd=REPO_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode == 0:
            return True
    return False


def slugify(heading: str) -> str:
    text = heading.strip().lower()
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^\)]+\)", r"\1", text)
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s+", "-", text)
    return text


def collect_markdown_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(REPO_ROOT.rglob("*.md")):
        rel = path.relative_to(REPO_ROOT)
        rel_posix = rel.as_posix()
        if any(part in EXCLUDED_DIRS for part in rel.parts):
            continue
        if rel_posix.startswith(EXCLUDED_PREFIXES):
            continue
        if rel_posix in EXCLUDED_FILES:
            continue
        if is_git_ignored(rel_posix):
            continue
        files.append(path)
    return files


def extract_anchors(md_files: list[pathlib.Path]) -> dict[pathlib.Path, set[str]]:
    anchors_by_file: dict[pathlib.Path, set[str]] = {}
    for path in md_files:
        seen: dict[str, int] = {}
        anchors: set[str] = set()
        in_code = False
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            m = re.match(r"^#{1,6}\s+(.*)$", line)
            if m:
                slug = slugify(m.group(1))
                if slug in seen:
                    seen[slug] += 1
                    anchors.add(f"{slug}-{seen[slug]}")
                else:
                    seen[slug] = 0
                    anchors.add(slug)
        anchors_by_file[path] = anchors
    return anchors_by_file


def main() -> int:
    md_files = collect_markdown_files()
    anchors_by_file = extract_anchors(md_files)

    errors: list[str] = []
    total_links = 0
    link_re = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)]+)\)")

    for path in md_files:
        rel = path.relative_to(REPO_ROOT).as_posix()
        is_paper = rel.startswith("paper/")
        in_code = False
        for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if line.strip().startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue

            # 1. Internal Markdown links & anchors
            for m in link_re.finditer(line):
                target = m.group(2).strip().split()[0]
                if target.startswith(("http://", "https://", "mailto:", "tel:")):
                    continue
                total_links += 1
                if "#" in target:
                    path_part, anchor = target.split("#", 1)
                else:
                    path_part, anchor = target, None
                target_file = path if path_part == "" else (path.parent / path_part).resolve()
                if not target_file.exists():
                    try:
                        target_rel = target_file.relative_to(REPO_ROOT).as_posix()
                    except ValueError:
                        target_rel = None
                    if not (target_rel and is_git_ignored(target_rel)):
                        errors.append(f"[LINK] {rel}:{lineno}: missing target '{target}'")
                elif anchor and target_file.suffix == ".md":
                    if target_file in anchors_by_file and anchor.lower() not in anchors_by_file[target_file]:
                        errors.append(f"[ANCHOR] {rel}:{lineno}: missing anchor '#{anchor}' in '{target}'")

            if is_paper:
                continue

            # 2. Backticked repo-relative paths
            for tok in re.findall(r"`([^`]+)`", line):
                tok = tok.strip()
                if tok in IGNORED_BACKTICK_TOKENS:
                    continue
                if any(ch in tok for ch in (" ", "*", "<", "{", "$")):
                    continue
                if tok.startswith(PATH_PREFIXES):
                    clean = tok.rstrip("/").split(":")[0]
                    if not (REPO_ROOT / clean).exists() and not is_git_ignored(clean):
                        errors.append(f"[PATH] {rel}:{lineno}: missing repo path '{tok}'")

            # 3. Naming & style guardrails
            if re.search(r"\bLAPIS\s+v5\b|\bv5\.x\b|\b5\.0\.0\b", line):
                errors.append(f"[VERSION] {rel}:{lineno}: use 'LAPIS 0.x' instead of v5/5.0.0")
            if line.strip() == "---":
                errors.append(f"[STYLE] {rel}:{lineno}: standalone '---' horizontal rule forbidden")
            no_backticks = re.sub(r"`[^`]*`", "", line)
            if re.search(r"\bLAPIS-R\+|\bR\+", no_backticks):
                errors.append(f"[ENGINE] {rel}:{lineno}: use 'R' in prose (quote literal tokens in backticks)")
            if re.search(r"`src/[^`]+:\d+", line):
                errors.append(f"[LINE-REF] {rel}:{lineno}: avoid fragile hardcoded src/:line reference")

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(f"DOCS CHECK FAILED: {len(errors)} issue(s) across {len(md_files)} files", file=sys.stderr)
        return 1

    print(f"DOCS CHECK PASSED ({len(md_files)} markdown files, {total_links} internal links verified, 0 issues)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
