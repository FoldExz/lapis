#!/usr/bin/env python3
"""Build the verified benign support manifest without rewriting recorded evidence."""

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "resume-20261129"
sys.path.insert(0, str(HERE.parents[2]))
from eval_suite.v3_capture_evidence import digest, read


def relative(path):
    return os.path.relpath(path, HERE)


def sessions():
    initial = read(OLD / "arp-live-support-plan.json")
    live = HERE / "benign-native"
    for folder, data in ((OLD, initial), (live, read(live / "arp-support-plan.json"))):
        for session in data["sessions"]:
            root = folder / Path(session["events"]).parent
            session["events"] = relative(folder / session["events"])
            for direction in ("ingress", "reverse"):
                session[direction]["pcap"] = relative(folder / session[direction]["pcap"])
            names = ("collection.json", "commands.jsonl", "links-active.json", "events.jsonl", "lapis.conf",
                     "ingress.log", "reverse.log", "forwarded.log", "forwarded.pcap")
            session["capture_evidence"] = {"directory": relative(root), "sha256": {name: digest(root / name) for name in names}}
            yield session


if __name__ == "__main__":
    plan = read(OLD / "arp-live-support-plan.json")
    plan["sessions"] = list(sessions())
    print(json.dumps(plan, indent=2))
