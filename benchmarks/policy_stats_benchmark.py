#!/usr/bin/env python3
"""Benchmark policy progress statistics over one million hash strings.

The benchmark deliberately uses parseable MCF/Django-shaped strings instead
of running one million expensive KDFs.  The measured operation is exactly
the statistics path: metadata parsing plus version-table classification.
"""

from __future__ import print_function

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from passlib.policy import PolicyVersion, PolicyVersionTable, calculate_policy_statistics


def build_hashes(count):
    hashes = []
    append = hashes.append
    for index in range(count):
        kind = index % 10
        salt = "salt{:016d}".format(index)
        checksum = "check{:044d}".format(index)
        if kind < 6:
            append("$pbkdf2-sha256$29000${}${}".format(salt, checksum))
        elif kind < 9:
            append("$pbkdf2-sha256$12000${}${}".format(salt, checksum))
        else:
            append("$5$rounds=5000${}${}".format(salt, checksum))
    return hashes


def build_table():
    return PolicyVersionTable([
        PolicyVersion("v1", {
            "scheme": "pbkdf2_sha256",
            "rounds": 12000,
        }, effective_at=1704067200),
        PolicyVersion("v2", {
            "scheme": "pbkdf2_sha256",
            "rounds": 29000,
        }, effective_at=1735689600),
    ])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=1_000_000)
    parser.add_argument("--threshold", type=float, default=2.0)
    args = parser.parse_args(argv)

    build_started = time.perf_counter()
    hashes = build_hashes(args.count)
    build_elapsed = time.perf_counter() - build_started
    table = build_table()

    started = time.perf_counter()
    stats = calculate_policy_statistics(hashes, table)
    elapsed = time.perf_counter() - started

    report = {
        "count": args.count,
        "build_seconds": round(build_elapsed, 4),
        "statistics_seconds": round(elapsed, 4),
        "threshold_seconds": args.threshold,
        "passed": elapsed <= args.threshold,
        "total": stats["total"],
        "current": stats["current"],
        "pending": stats["pending"],
        "ahead": stats["ahead"],
        "unknown": stats["unknown"],
        "progress_percent": round(stats["progress_percent"], 4),
        "by_version": stats["by_version"],
        "by_state": stats["by_state"],
        "by_scheme": stats["by_scheme"],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
