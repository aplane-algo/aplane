#!/usr/bin/env -S python3 -I
"""Unit tests for scripts/run-formal-tests.py's checks of a run.

Run: python3 -I scripts/test-run-formal-tests.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import unittest
from pathlib import Path
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "run_formal_tests", Path(__file__).resolve().with_name("run-formal-tests.py")
)
rft = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rft)
rft.metrics_name = "metrics_deep.json"

COMPLETED = (
    rft.SUCCESS + "\n40 states generated, 12 distinct states found, 0 states left on queue.\n"
    "The depth of the complete state graph search is 5.\n"
)
VIOLATED = "Error: Invariant Safety is violated.\n"


def problems(entry: dict, output: str, code: int = 0) -> list[str]:
    done = subprocess.CompletedProcess([], code, output, "")
    with mock.patch.object(rft.subprocess, "run", return_value=done), contextlib.redirect_stdout(io.StringIO()):
        return rft.run_entry(Path("jar"), {"spec": "m", **entry})


class RunEntryTest(unittest.TestCase):
    def test_recorded_counts_are_compared(self):
        self.assertEqual(problems({"distinct_states": 12, "depth": 5}, COMPLETED), [])
        self.assertEqual(len(problems({"distinct_states": 13, "depth": 6}, COMPLETED)), 2)

    def test_completion_only_needs_a_run_without_a_counterexample(self):
        entry = {"completion_only": True}
        self.assertEqual(problems(entry, COMPLETED), [])
        self.assertEqual(len(problems(entry, VIOLATED, 12)), 1)
        self.assertEqual(len(problems(entry, COMPLETED, 1)), 1)

    def test_an_entry_without_counts_does_not_pass_unmarked(self):
        with self.assertRaises(KeyError):
            problems({}, COMPLETED)

    def test_completion_only_records_nothing_else(self):
        self.assertIsNone(rft.check_entry({"distinct_states": 12, "depth": 5}))
        self.assertIsNone(rft.check_entry({"completion_only": True}))
        for extra in ({"distinct_states": 12}, {"depth": 5}, {"expected_invariant_violation": "Safety"}):
            self.assertIsNotNone(rft.check_entry({"completion_only": True, **extra}), extra)


if __name__ == "__main__":
    unittest.main()
