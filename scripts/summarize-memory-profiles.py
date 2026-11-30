#!/usr/bin/env python3
"""Validate matching benchmark workloads and summarize their timing samples."""
import csv
import math
import statistics
import sys


def read(path):
    with open(path, newline="") as source:
        rows = list(csv.DictReader(source))
    result = {}
    for row in rows:
        key = (row["operation"], row["profile"], int(row["kib"]),
               int(row["seed"]), int(row["sample"]))
        if key in result:
            raise ValueError(f"{path}: duplicate workload {key}")
        ns = float(row["ns_per_unit"])
        if not math.isfinite(ns) or ns <= 0 or int(row["units"]) <= 0:
            raise ValueError(f"{path}: invalid measurement {key}")
        result[key] = (int(row["units"]), row["checksum"], ns)
    samples = sorted({key[4] for key in result})
    if not samples or samples != list(range(len(samples))):
        raise ValueError(f"{path}: missing samples")
    expected = set()
    for sample in samples:
        for kib in (16, 64, 256, 1024):
            for profile in ("default", "memory"):
                for seed in (1, 17, 101, 1009):
                    expected.add(("attempt", profile, kib, seed, sample))
            for operation in ("fill", "fold"):
                expected.add((operation, "helper", kib, 0, sample))
        expected.add(("sha", "helper", 0, 0, sample))
    if set(result) != expected:
        raise ValueError(f"{path}: incomplete or unexpected workload matrix")
    # All attempts must use the same batch count. Helper units follow the runner.
    units = result[("attempt", "default", 16, 1, 0)][0]
    for key, (count, digest, _) in result.items():
        expected_units = units if key[0] == "attempt" else units * 16 if key[0] == "sha" else units // 4
        if count != expected_units or (count, digest) != result[(*key[:4], 0)][:2]:
            raise ValueError(f"{path}: inconsistent repeated workload {key}")
    return result, samples


def summarize(paths, expected_samples=5):
    if not 1 <= expected_samples <= 100:
        raise ValueError("expected samples must be in 1..100")
    data = [read(path) for path in paths]
    for path, (_, samples) in zip(paths, data):
        if len(samples) != expected_samples:
            raise ValueError(f"{path}: expected {expected_samples} samples, got {len(samples)}")
    reference = {key: value[:2] for key, value in data[0][0].items()}
    for path, (rows, _) in zip(paths[1:], data[1:]):
        if {key: value[:2] for key, value in rows.items()} != reference:
            raise ValueError(f"{path}: runtime workload/checksum mismatch")
    print(f"All {len(reference)} workload checksums match across runtimes.\n")
    for path, (rows, samples) in zip(paths, data):
        print(f"### {path}\n")
        print("| KiB/lane | Mix | µs/nonce | Relative cost | Attempts in 100 ms |")
        print("| ---: | --- | ---: | ---: | ---: |")
        def mean(profile, kib, sample):
            return statistics.mean(rows[("attempt", profile, kib, seed, sample)][2]
                                   for seed in (1, 17, 101, 1009))
        for kib in (16, 64, 256, 1024):
            for profile in ("default", "memory"):
                ns = statistics.median(mean(profile, kib, s) for s in samples)
                ratio = statistics.median(mean(profile, kib, s) / mean("default", 16, s)
                                          for s in samples)
                print(f"| {kib} | {profile} | {ns / 1000:.2f} | {ratio:.2f}× | {1e8 / ns:.0f} |")
        print("\nHelper medians (µs/call; fill/fold: one lane, SHA: four lanes):\n")
        for operation, kib in [(op, kib) for kib in (16, 64, 256, 1024) for op in ("fill", "fold")] + [("sha", 0)]:
            ns = statistics.median(rows[(operation, "helper", kib, 0, s)][2] for s in samples)
            print(f"- {operation}, {kib} KiB: {ns / 1000:.3f}")
        print()


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: summarize-memory-profiles.py wasmtime.csv node.csv [expected_samples=5]")
    try:
        summarize(sys.argv[1:3], int(sys.argv[3]) if len(sys.argv) == 4 else 5)
    except (ValueError, KeyError, OSError) as error:
        sys.exit(str(error))
