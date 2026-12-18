#!/usr/bin/env -S python3 -I
"""Unit tests for scripts/run-race-tests.py's split of the race tests.

Run: python3 -I scripts/test-run-race-tests.py
"""

from __future__ import annotations

import importlib.util
import random
import tempfile
import unittest
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "run_race_tests", Path(__file__).resolve().with_name("run-race-tests.py")
)
rrt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rrt)

SIGNING = rrt.SPLIT_PACKAGE
PACKAGES = [f"example.com/p{i}" for i in range(40)] + [SIGNING]
# Names that prefix one another, so an unanchored -run pattern would select
# a test in two shards.
TESTS = ["TestA", "TestAB", "TestA_B", "TestB", "FuzzA", "ExampleA"] + [f"TestT{i}" for i in range(60)]
DURATIONS = {
    "packages": {SIGNING: 1500.0, "example.com/p0": 600.0, "example.com/p1": 300.0}
    | {f"example.com/p{i}": 1.0 for i in range(2, 10)},
    "signing_tests": {"TestT0": 400.0, "TestT1": 200.0, "TestA": 0.5, "TestAB": 30.0},
}


class SplitTest(unittest.TestCase):
    def test_shards_hold_the_selection_exactly_once(self):
        for total in range(1, 7):
            for packages in (PACKAGES, PACKAGES[:-1], PACKAGES[:3], [SIGNING]):
                split = total > 1 and SIGNING in packages
                tests = TESTS if split else []
                shards = rrt.plan(packages, tests, DURATIONS, total)
                self.assertEqual(len(shards), total)
                self.assertEqual(rrt.check(shards, packages, tests), [], (total, packages))
                ran = sorted(p for pkgs, _ in shards for p in pkgs)
                self.assertEqual(ran, sorted(p for p in packages if not (split and p == SIGNING)))
                self.assertEqual(sorted(t for _, ts in shards for t in ts), sorted(tests))

    def test_one_shard_runs_the_signing_package_whole(self):
        [(packages, tests)] = rrt.plan(PACKAGES, [], DURATIONS, 1)
        self.assertEqual(packages[0], SIGNING, "the heaviest package starts first")
        self.assertEqual(sorted(packages), sorted(PACKAGES))
        self.assertEqual(tests, [])

    def test_split_ignores_input_order(self):
        shuffled_packages, shuffled_tests = PACKAGES[:], TESTS[:]
        random.Random(1).shuffle(shuffled_packages)
        random.Random(2).shuffle(shuffled_tests)
        self.assertEqual(
            rrt.plan(PACKAGES, TESTS, DURATIONS, 3),
            rrt.plan(shuffled_packages, shuffled_tests, DURATIONS, 3),
        )

    def test_heaviest_go_to_different_shards_and_start_first(self):
        shards = rrt.plan(PACKAGES, TESTS, DURATIONS, 2)
        self.assertEqual([pkgs[0] for pkgs, _ in shards], ["example.com/p0", "example.com/p1"])
        self.assertEqual([tests[0] for _, tests in shards], ["TestT0", "TestT1"])

    def test_unrecorded_names_weigh_the_median(self):
        lists = rrt.deal(["a", "b", "new"], {"a": 1.0, "b": 3.0}, 2)
        # new weighs 2.0: after b (3.0) and new (2.0), a joins new's list.
        self.assertEqual(lists, [["b"], ["new", "a"]])
        self.assertEqual(rrt.deal(["x", "y"], {}, 2), [["x"], ["y"]])

    def test_check_reports_misplaced_packages_and_tests(self):
        shards = [(["example.com/p0", "example.com/p1"], ["TestA", "TestB"]), (["example.com/p1"], ["TestA"])]
        problems = rrt.check(shards, ["example.com/p0", "example.com/p1", "example.com/p2", SIGNING], ["TestA", "TestB", "TestC"])
        self.assertEqual(problems, [
            "package example.com/p1 is in 2 shards, not 1",
            "package example.com/p2 is in 0 shards, not 1",
            "test TestA is in 2 shards, not 1",
            "test TestC is in 0 shards, not 1",
        ])
        problems = rrt.check([([SIGNING], ["TestA"])], [SIGNING], ["TestA"])
        self.assertEqual(problems, [f"package {SIGNING} is in 1 shards, not 0"])
        problems = rrt.check([(["example.com/p0"], ["TestA", "TestZ"])], ["example.com/p0"], ["TestA"])
        self.assertEqual(problems, ["test TestZ is in 1 shards, not 0"])


class MergeTest(unittest.TestCase):
    def test_merge_sums_blocks_found_in_several_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp, "a.out"), Path(tmp, "b.out")
            a.write_text("mode: atomic\nx/s.go:1.1,2.2 1 0\nx/s.go:3.1,4.2 2 5\ny/p.go:1.1,1.9 1 1\n")
            b.write_text("mode: atomic\nx/s.go:1.1,2.2 1 3\nx/s.go:3.1,4.2 2 0\nz/q.go:2.1,2.5 1 0\n")
            self.assertEqual(
                rrt.merge([a, b]),
                "mode: atomic\nx/s.go:1.1,2.2 1 3\nx/s.go:3.1,4.2 2 5\ny/p.go:1.1,1.9 1 1\nz/q.go:2.1,2.5 1 0\n",
            )
            self.assertEqual(rrt.merge([]), "mode: atomic\n")

    def test_merge_refuses_another_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "set.out")
            path.write_text("mode: set\nx/s.go:1.1,2.2 1 1\n")
            with self.assertRaises(SystemExit):
                rrt.merge([path])


if __name__ == "__main__":
    unittest.main()
