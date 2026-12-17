"""Run versioned DistControl scenarios on driver results or recorded observations."""
import argparse
import csv
import json
import math
from pathlib import Path
import subprocess
import sys
import unittest

from scenarios import CASES

SPEC = Path(__file__).resolve().parents[1] / "docs" / "DistControl-1.0"


def key(case):
    return case.id + "/" + case.name


def strict_json(raw):
    return json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)


def read_csv(name):
    with (SPEC / name).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f, delimiter=";"))[1:]


def catalog():
    spec = read_csv("TESTS-v2.csv")
    groups = {r[0]: r[1] for r in spec}
    split = read_csv("VIRTUAL.csv") + read_csv("PHYSICAL.csv")
    if len(groups) != len(spec) or sorted(r[:5] for r in split) != sorted(r[:5] for r in spec):
        raise ValueError("Duplicate or missing rows in the lab split")
    if set(groups) != {c.id for c in CASES} or len(set(map(key, CASES))) != len(CASES):
        raise ValueError("Scenario coverage or unique ID error")
    return groups


def verify(case, actual):
    if not isinstance(actual, dict):
        raise AssertionError("Expected JSON object")
    for field, expected in case.expected.items():
        if field not in actual or strict_json(expected) != strict_json(actual[field]):
            raise AssertionError(f"{key(case)}: unexpected or missing field {field}")
    if case.id == "T055" and actual.get("owner") not in ("A", "unconfirmed"):
        raise AssertionError("Missing or incorrect owner")
    if case.id == "T051":
        if type(actual.get("seconds")) is not int or actual["seconds"] < 3600:
            raise AssertionError("T051 requires at least one hour")
        samples = actual.get("heartbeatMs")
        if not isinstance(samples, list) or len(samples) < 200 or any(
                type(t) not in (float, int) or not math.isfinite(t) or t < 0 for t in samples):
            raise AssertionError("Missing heartbeat measurements")
        if type(actual.get("errors")) is not int or actual["errors"] < 0:
            raise AssertionError("Missing error count")
        p95 = sorted(samples)[math.ceil(.95 * len(samples)) - 1]
        if p95 > 1000:
            raise AssertionError(f"Heartbeat p95 {p95} ms exceeds proposed 1000 ms")


def request(case, build):
    return {"case": key(case), "build": build, "given": case.given}


def observed(case, args, records):
    payload = request(case, args.build)
    if args.driver:
        process = subprocess.run([args.driver], input=strict_json(payload), text=True, encoding="utf-8",
                                 stdout=subprocess.PIPE, timeout=3900 if case.id == "T051" else 180)
        if process.returncode == 77:
            raise unittest.SkipTest("driver unavailable for this scenario")
        process.check_returncode()
        record = json.loads(process.stdout)
    else:
        if key(case) not in records:
            raise unittest.SkipTest("no observation")
        record = records[key(case)]
    if record["build"] != args.build or record["case"] != key(case):
        raise AssertionError("Wrong build or case")
    verify(case, record["actual"])


def main():
    groups = catalog()
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True)
    parser.add_argument("--only", nargs="+", choices=sorted(groups.keys() | set(groups.values())))
    parser.add_argument("--report", type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--driver")
    source.add_argument("--observations", type=Path)
    source.add_argument("--requests", action="store_true")
    args = parser.parse_args()
    selected = [c for c in CASES if not args.only or c.id in args.only or groups[c.id] in args.only]
    if args.requests:
        for case in selected:
            print(strict_json(request(case, args.build)))
        return 0
    records = {}
    if args.observations:
        valid = set(map(key, CASES))
        for line in args.observations.read_text(encoding="utf-8-sig").splitlines():
            record = json.loads(line)
            name = record["case"]
            if name in records or name not in valid:
                parser.error("Duplicate or unknown observation")
            records[name] = record
    suite = unittest.TestSuite()
    for case in selected:
        suite.addTest(unittest.FunctionTestCase(
            lambda c=case: observed(c, args, records), description=key(case)))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    summary = {key(c): "passed" for c in selected}
    for test, _ in result.skipped:
        summary[test.shortDescription()] = "blocked"
    for test, _ in result.failures + result.errors:
        summary[test.shortDescription()] = "failed"
    if args.report:
        args.report.write_text(json.dumps({"build": args.build, "cases": summary}, indent=2), encoding="utf-8")
    if not result.wasSuccessful():
        return 1
    return 2 if result.skipped or not result.testsRun else 0


if __name__ == "__main__":
    sys.exit(main())
