#!/usr/bin/env python3
"""Run TLC over the formal models and verify recorded outcomes and metrics.

docs/formal/metrics.json is the authority for WHICH (spec, cfg) pairs run
and what outcome and state-space shape each check must have. Normal entries
must complete without an error. An entry with ``expected_invariant_violation``
is a negative control and must produce that exact counterexample. Every entry
records the distinct state count and search depth of the last accepted run,
except a negative control violated in an initial state, where TLC reports
neither; a
mismatch fails the build with instructions, so a spec edit that changes the
state space must consciously update the recorded metrics (and the roadmap
table that mirrors them). This also catches accidental state-space explosions.

An entry whose count is not reproducible here says ``"completion_only": true``
and records neither: it must complete without a counterexample, and its count
is not checked. That is for a configuration under both SYMMETRY and VIEW,
where the count depends on the order of exploration, too large to record on
the one worker the runner uses. A negative control always records its
counterexample.

Usage:
  scripts/run-formal-tests.py                # docs/formal/metrics.json
  scripts/run-formal-tests.py --deep         # docs/formal/metrics_deep.json
  scripts/run-formal-tests.py --shard 2/3    # the second of three shards

TLC checks each model on one worker, so CI splits the run list into shards
that run as parallel jobs. Every shard computes the same split from the
recorded metrics, and together the shards run every entry exactly once.

The TLC jar is found via $TLA2TOOLS_JAR, then .tools/tla2tools.jar,
tla2tools.jar, ~/tla/tla2tools.jar (same lookup the Makefile used).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAL_DIR = ROOT / "docs" / "formal"

# Parsed against comma-stripped output. TLC's intermediate Progress lines use
# comma-grouped digits, while the final summary has no parenthesized rate.
SUMMARY_RE = re.compile(
    r"^(\d+) states generated (\d+) distinct states found "
    r"(\d+) states left on queue\.$",
    re.MULTILINE,
)
DEPTH_RE = re.compile(r"depth of the complete state graph search is (\d+)")
SUCCESS = "Model checking completed. No error has been found."


def find_jar() -> Path:
    env = os.environ.get("TLA2TOOLS_JAR", "")
    candidates = [env] if env else []
    candidates += [
        str(ROOT / ".tools" / "tla2tools.jar"),
        "tla2tools.jar",
        str(Path.home() / "tla" / "tla2tools.jar"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    sys.exit(
        "Error: tla2tools.jar not found. "
        "Set TLA2TOOLS_JAR=/path/to/tla2tools.jar."
    )


def check_entry(entry: dict) -> str | None:
    """Return what is wrong with a completion_only entry, or None."""
    if not entry.get("completion_only"):
        return None
    if "expected_invariant_violation" in entry:
        return "completion_only is not for a negative control"
    if "distinct_states" in entry or "depth" in entry:
        return "completion_only records no distinct_states or depth"
    return None


def run_entry(jar: Path, entry: dict) -> list[str]:
    spec = entry["spec"]
    cfg = entry.get("cfg", spec)
    label = spec if cfg == spec else f"{spec} ({cfg}.cfg)"
    expected_violation = entry.get("expected_invariant_violation")
    if expected_violation:
        label += f" [expects {expected_violation} violation]"
    print(f"Running TLC for {label}")
    # TLC makes a tlc-<n> directory under java.io.tmpdir on every run and
    # never removes it, so each `make formal-test` used to leave one per
    # entry in /tmp. Give each run its own temporary directory and remove it
    # afterwards.
    with tempfile.TemporaryDirectory(prefix="aplane-tlc-") as java_tmp:
        proc = subprocess.run(
            [
                "java",
                "-XX:+UseParallelGC",
                f"-Djava.io.tmpdir={java_tmp}",
                "-cp",
                str(jar),
                "tlc2.TLC",
                "-cleanup",
                "-noGenerateSpecTE",
                "-config",
                str(FORMAL_DIR / f"{cfg}.cfg"),
                str(FORMAL_DIR / f"{spec}.tla"),
            ],
            capture_output=True,
            text=True,
        )
    output = (proc.stdout + proc.stderr).replace(",", "")
    problems: list[str] = []
    if expected_violation:
        violation_text = f"Invariant {expected_violation} is violated"
        if violation_text not in output:
            sys.stdout.write(output)
            problems.append(
                f"{label}: TLC did not produce the expected invariant violation "
                f"(see output above)"
            )
            return problems
        if SUCCESS in output or proc.returncode == 0:
            sys.stdout.write(output)
            problems.append(
                f"{label}: TLC reported success while an invariant violation "
                f"was expected"
            )
            return problems
        # A spec without transitions can only break in an initial state, and
        # then TLC reports no state count or depth, so its entry records none.
        if f"{violation_text} by the initial state" in output:
            if "distinct_states" in entry or "depth" in entry:
                problems.append(
                    f"{label}: the violation is in an initial state, where TLC "
                    f"reports no state count or depth; record none"
                )
            return problems
    elif SUCCESS not in output or proc.returncode != 0:
        sys.stdout.write(output)
        problems.append(f"{label}: TLC did not complete cleanly (see output above)")
        return problems
    if entry.get("completion_only"):
        return problems

    summary = SUMMARY_RE.search(output)
    depth = DEPTH_RE.search(output)
    if not summary or not depth:
        problems.append(f"{label}: could not parse state count/depth from TLC output")
        return problems

    got = {"distinct_states": int(summary.group(2)), "depth": int(depth.group(1))}
    for key in ("distinct_states", "depth"):
        if got[key] != entry[key]:
            problems.append(
                f"{label}: {key} = {got[key]}, recorded {entry[key]} — the spec "
                f"changed shape. If intentional, update the entry in "
                f"docs/formal/{metrics_name} and the roadmap's module table."
            )
    return problems


def parse_shard(value: str) -> tuple[int, int]:
    match = re.fullmatch(r"(\d+)/(\d+)", value)
    if not match or not 1 <= int(match.group(1)) <= int(match.group(2)):
        raise argparse.ArgumentTypeError(f"want I/N with 1 <= I <= N, got {value!r}")
    return int(match.group(1)), int(match.group(2))


def shard_entries(entries: list[dict], index: int, total: int) -> list[dict]:
    """Return shard index of total, in run-list order.

    The recorded distinct state count stands in for each run's cost: entries
    go largest first to the shard with the least so far, ties to the lower
    shard, so the split depends only on the metrics file.
    """
    loads = [0] * total
    owner = [0] * len(entries)
    order = sorted(
        range(len(entries)),
        key=lambda i: (-entries[i].get("distinct_states", 0), i),
    )
    for i in order:
        shard = min(range(total), key=lambda k: (loads[k], k))
        loads[shard] += entries[i].get("distinct_states", 0)
        owner[i] = shard
    return [entry for i, entry in enumerate(entries) if owner[i] == index - 1]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run TLC over the formal models.")
    parser.add_argument("--deep", action="store_true", help="use metrics_deep.json")
    parser.add_argument("--shard", type=parse_shard, metavar="I/N",
                        help="run only shard I of N")
    args = parser.parse_args()
    metrics_name = "metrics_deep.json" if args.deep else "metrics.json"
    metrics_path = FORMAL_DIR / metrics_name
    entries = json.loads(metrics_path.read_text())
    for entry in entries:
        if problem := check_entry(entry):
            sys.exit(f"{metrics_name}: {entry.get('cfg', entry['spec'])}: {problem}")
    selected = shard_entries(entries, *args.shard) if args.shard else entries
    jar = find_jar()
    failures: list[str] = []
    for entry in selected:
        failures.extend(run_entry(jar, entry))
    if failures:
        print("\nFormal outcome/metrics check FAILED:")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(1)
    scope = f" (shard {args.shard[0]}/{args.shard[1]} of {len(entries)})" if args.shard else ""
    print(
        f"All {len(selected)} TLC runs{scope} matched recorded outcomes and metrics "
        f"({metrics_name})."
    )
