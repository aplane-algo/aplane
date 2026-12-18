#!/usr/bin/env -S python3 -I
"""Run the race tests with coverage, whole or as one of N shards.

Usage:
  scripts/run-race-tests.py run [--shard I/N] PACKAGE...
  scripts/run-race-tests.py merge PROFILE...      # merged profile to stdout
  scripts/run-race-tests.py record GO_TEST_JSON

`make race-cover-test` runs `run` over the packages scripts/test-packages.sh
selects and leaves the coverage profile in coverage.out. CI splits the run
across parallel jobs, `run --shard I/N` in each, and `merge` joins their
profiles for upload.

The signing package runs far longer than any other under the race detector,
and nearly all of it on one CPU, since its tests are sequential. So with more
than one shard its top-level tests (go test -list) are dealt out across the
shards, and each shard runs its share with -run beside its share of the other
packages. Every shard computes the same split, and run checks that each
package and each signing test falls in exactly one shard.

The split weighs each package and each signing test by its run time in
scripts/race-test-durations.json, heaviest first to the lightest shard so
far. One without a recorded time weighs the median of those recorded, so a
new test or package still lands in a shard; `record` rewrites the file from
`go test -json` output of a race run once the shards drift apart.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DURATIONS = ROOT / "scripts" / "race-test-durations.json"
COVERAGE = ROOT / "coverage.out"
SPLIT_PACKAGE = "github.com/aplane-algo/aplane/internal/signerapp/signing"
# -timeout applies to each test binary. Under the race detector with
# coverage, the signing package outgrows go test's default 10 minutes.
GO_TEST = ["go", "test", "-race", "-timeout", "45m", "-covermode=atomic"]
# go test -list also prints benchmarks, which -run doesn't select.
RUN_NAME = re.compile(r"(?:Test|Fuzz|Example)\w*")


def deal(names: list[str], weights: dict[str, float], total: int) -> list[list[str]]:
    """Deal names into total lists, heaviest first to the lightest so far.

    Ties go to the lower list, so the split depends only on the names and the
    weights. Each list comes out heaviest first, the order go test should
    start them in: it starts package runs in argument order.
    """
    default = statistics.median(weights.values()) if weights else 1.0
    loads = [0.0] * total
    lists: list[list[str]] = [[] for _ in range(total)]
    for name in sorted(names, key=lambda n: (-weights.get(n, default), n)):
        k = min(range(total), key=lambda i: (loads[i], i))
        lists[k].append(name)
        loads[k] += weights.get(name, default)
    return lists


def plan(
    packages: list[str], split_tests: list[str], durations: dict, total: int
) -> list[tuple[list[str], list[str]]]:
    """Return each shard's packages and its share of the signing tests.

    split_tests is empty unless the signing package is selected and there is
    more than one shard; then the signing package runs only by its tests.
    """
    if split_tests:
        packages = [p for p in packages if p != SPLIT_PACKAGE]
        tests = deal(split_tests, durations["signing_tests"], total)
    else:
        tests = [[] for _ in range(total)]
    return list(zip(deal(packages, durations["packages"], total), tests))


def run_pattern(tests: list[str]) -> str:
    return "^(" + "|".join(sorted(tests)) + ")$"


def check(shards: list[tuple[list[str], list[str]]], packages: list[str], split_tests: list[str]) -> list[str]:
    """Return a problem for each package or signing test not in exactly one shard.

    A test is in a shard when that shard's -run pattern selects it.
    """
    want = {p for p in packages if not (split_tests and p == SPLIT_PACKAGE)}
    placed = [p for pkgs, _ in shards for p in pkgs]
    patterns = [re.compile(run_pattern(tests)) for _, tests in shards if tests]
    named = {t for _, tests in shards for t in tests}
    problems = []
    for package in sorted(want | set(placed)):
        n, expected = placed.count(package), int(package in want)
        if n != expected:
            problems.append(f"package {package} is in {n} shards, not {expected}")
    for test in sorted(set(split_tests) | named):
        n, expected = sum(1 for p in patterns if p.search(test)), int(test in split_tests)
        if n != expected:
            problems.append(f"test {test} is in {n} shards, not {expected}")
    return problems


def go_env() -> dict[str, str]:
    return {**os.environ, "CGO_ENABLED": "1"}


def list_tests(package: str) -> list[str]:
    """Return what -run can select in package, built as the run builds it."""
    proc = subprocess.run(
        GO_TEST + ["-json", "-list", ".", package],
        stdout=subprocess.PIPE, text=True, env=go_env(), cwd=ROOT,
    )
    if proc.returncode != 0:
        sys.stdout.write(proc.stdout)
        sys.exit(f"go test -list {package} failed")
    names = []
    for line in proc.stdout.splitlines():
        event = json.loads(line)
        name = event.get("Output", "").strip()
        if event["Action"] == "output" and RUN_NAME.fullmatch(name):
            names.append(name)
    if not names:
        sys.exit(f"go test -list found no tests in {package}")
    return names


def merge(paths: list[Path]) -> str:
    """Merge coverage profiles, summing the counts of a block found in several.

    Shards running tests of one package each count that package's blocks; a
    package run whole appears in one profile only.
    """
    counts: dict[str, int] = {}
    for path in paths:
        lines = path.read_text().splitlines()
        if not lines or lines[0] != "mode: atomic":
            sys.exit(f"{path}: not an atomic-mode coverage profile")
        for line in lines[1:]:
            block, count = line.rsplit(" ", 1)
            counts[block] = counts.get(block, 0) + int(count)
    return "mode: atomic\n" + "".join(f"{block} {n}\n" for block, n in counts.items())


def run(packages: list[str], index: int, total: int) -> int:
    split = total > 1 and SPLIT_PACKAGE in packages
    split_tests = list_tests(SPLIT_PACKAGE) if split else []
    shards = plan(packages, split_tests, json.loads(DURATIONS.read_text()), total)
    problems = check(shards, packages, split_tests)
    if problems:
        sys.exit("race test shards don't cover the selection once:\n  " + "\n  ".join(problems))
    shard_packages, shard_tests = shards[index - 1]
    print(
        f"race tests, shard {index}/{total}: {len(shard_packages)} packages"
        + (f", {len(shard_tests)} of {len(split_tests)} signing tests" if split else ""),
        file=sys.stderr,
    )
    with tempfile.TemporaryDirectory(prefix="aplane-race-") as tmp, tempfile.TemporaryFile("w+") as log:
        split_profile, packages_profile = Path(tmp, "split.out"), Path(tmp, "packages.out")
        runs = []
        # The signing share runs beside the other packages, which use the CPUs
        # its sequential tests leave idle. Its output waits in a file until
        # both are done, so the two never interleave.
        if shard_tests:
            cmd = GO_TEST + [f"-coverprofile={split_profile}", "-run", run_pattern(shard_tests), SPLIT_PACKAGE]
            runs.append(subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=go_env(), cwd=ROOT))
        if shard_packages:
            cmd = GO_TEST + [f"-coverprofile={packages_profile}"] + shard_packages
            runs.append(subprocess.Popen(cmd, env=go_env(), cwd=ROOT))
        status = 0
        for proc in runs:
            status = proc.wait() or status
        log.seek(0)
        sys.stdout.write(log.read())
        sys.stdout.flush()
        COVERAGE.write_text(merge([p for p in (split_profile, packages_profile) if p.exists()]))
    return status


def record(path: Path) -> None:
    """Rewrite the durations file from go test -json output.

    A package weighs its test binary's run time. A signing test weighs its
    wall time from start to finish, parallel subtests included, less any time
    it waited paused as a parallel test.
    """
    packages: dict[str, float] = {}
    started: dict[str, datetime] = {}
    paused: dict[str, datetime] = {}
    tests: dict[str, float] = {}
    for line in path.read_text().splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        action, test = event["Action"], event.get("Test")
        if test is None:
            if action in ("pass", "fail", "skip") and "Elapsed" in event:
                packages[event["Package"]] = round(event["Elapsed"], 1)
            continue
        if event["Package"] != SPLIT_PACKAGE or "/" in test:
            continue
        when = datetime.fromisoformat(event["Time"])
        if action == "run":
            started[test] = when
        elif action == "pause":
            paused[test] = when
        elif action == "cont" and test in paused:
            started[test] += when - paused.pop(test)
        elif action in ("pass", "fail", "skip") and test in started:
            tests[test] = round((when - started.pop(test)).total_seconds(), 1)
    durations = {"packages": dict(sorted(packages.items())), "signing_tests": dict(sorted(tests.items()))}
    DURATIONS.write_text(json.dumps(durations, indent=1) + "\n")
    print(f"recorded {len(packages)} packages and {len(tests)} signing tests in {DURATIONS.relative_to(ROOT)}")


def parse_shard(value: str) -> tuple[int, int]:
    match = re.fullmatch(r"(\d+)/(\d+)", value)
    if not match or not 1 <= int(match.group(1)) <= int(match.group(2)):
        raise argparse.ArgumentTypeError(f"want I/N with 1 <= I <= N, got {value!r}")
    return int(match.group(1)), int(match.group(2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the race tests with coverage.")
    commands = parser.add_subparsers(dest="command", required=True)
    run_command = commands.add_parser("run", help="run the race tests and write coverage.out")
    run_command.add_argument("--shard", type=parse_shard, default=(1, 1), metavar="I/N",
                             help="run only shard I of N")
    run_command.add_argument("packages", nargs="+")
    merge_command = commands.add_parser("merge", help="print the merge of coverage profiles")
    merge_command.add_argument("profiles", nargs="+", type=Path)
    record_command = commands.add_parser("record", help="rewrite the durations file")
    record_command.add_argument("output", type=Path, help="go test -json output of a race run")
    args = parser.parse_args()
    if args.command == "run":
        sys.exit(run(args.packages, *args.shard))
    if args.command == "merge":
        sys.stdout.write(merge(args.profiles))
    else:
        record(args.output)


if __name__ == "__main__":
    main()
