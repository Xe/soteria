"""Tests for benchmark completeness and cross-runtime result validation."""
import contextlib
import csv
import io
from pathlib import Path
import runpy
import tempfile
import unittest

summarize = runpy.run_path(str(Path(__file__).with_name("summarize-memory-profiles.py")))["summarize"]
FIELDS = ["operation", "profile", "kib", "seed", "sample", "units", "ns_per_unit", "checksum"]


def matrix():
    rows = []
    for kib in (16, 64, 256, 1024):
        for profile in ("default", "memory"):
            for seed in (1, 17, 101, 1009):
                rows.append(["attempt", profile, kib, seed, 0, 1024, 1000, "abcd"])
        for operation in ("fill", "fold"):
            rows.append([operation, "helper", kib, 0, 0, 256, 1000, "abcd"])
    rows.append(["sha", "helper", 0, 0, 0, 16384, 1000, "abcd"])
    return rows


class SummaryTests(unittest.TestCase):
    def compare(self, other, expected_samples=1):
        with tempfile.TemporaryDirectory() as directory:
            paths = [str(Path(directory) / name) for name in ("a.csv", "b.csv")]
            for path, rows in zip(paths, [matrix(), other]):
                with open(path, "w", newline="") as output:
                    writer = csv.writer(output)
                    writer.writerow(FIELDS)
                    writer.writerows(rows)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                summarize(paths, expected_samples)
            return output.getvalue()

    def test_complete_matching_data(self):
        self.assertIn("All 41 workload checksums match", self.compare(matrix()))
        self.assertIn("1.00× | 100000", self.compare(matrix()))

    def test_matching_truncated_runs(self):
        with self.assertRaisesRegex(ValueError, "expected 5 samples, got 1"):
            self.compare(matrix(), expected_samples=5)

    def test_missing_profile(self):
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.compare(matrix()[1:])

    def test_duplicate_measurement(self):
        rows = matrix()
        rows.append(rows[0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.compare(rows)

    def test_checksum_mismatch(self):
        rows = matrix()
        rows[0][-1] = "ffff"
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.compare(rows)

    def test_invalid_timing(self):
        for invalid in ("nan", "inf", "0", "-1"):
            rows = matrix()
            rows[0][-2] = invalid
            with self.assertRaisesRegex(ValueError, "invalid measurement"):
                self.compare(rows)

    def test_wrong_helper_workload(self):
        rows = matrix()
        rows[-1][5] = 1024
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            self.compare(rows)


if __name__ == "__main__":
    unittest.main()
