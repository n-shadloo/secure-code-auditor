#!/usr/bin/env python3
"""
run_evals.py - run offline deterministic script evaluations against seeded fixtures.

Reads evals/cases.json, materializes paired vulnerable/patched fixtures in an
isolated temporary directory, executes the bundled stdlib scanners, and checks
expected indicator matching without modifying the repository.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES_PATH = os.path.join(REPO_ROOT, "evals", "cases.json")
SCRIPTS = [
    os.path.join(REPO_ROOT, "scripts", "dangerous_patterns.py"),
    os.path.join(REPO_ROOT, "scripts", "baseline_and_lockfile_check.py"),
    os.path.join(REPO_ROOT, "scripts", "cicd_workflow_check.py"),
]


def _run_scanners(target_dir):
    rules = set()
    for script in SCRIPTS:
        proc = subprocess.run(
            [sys.executable, script, target_dir, "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError("%s returned %d: %s" % (script, proc.returncode, proc.stderr))
        records = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        if not records or records[-1].get("kind") != "summary":
            raise RuntimeError("%s missing trailing summary record" % script)
        for rec in records:
            if rec.get("kind") == "hit":
                rules.add(rec["rule"])
    return rules


def _materialize(base_dir, files_map):
    for rel_path, content in files_map.items():
        dest = os.path.join(base_dir, rel_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(content)


def main():
    with open(CASES_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    failures = []
    for case in data["fixtures"]:
        cid = case["id"]
        with tempfile.TemporaryDirectory() as tmp:
            vuln_dir = os.path.join(tmp, "vulnerable")
            patch_dir = os.path.join(tmp, "patched")
            _materialize(vuln_dir, case["vulnerable"]["files"])
            _materialize(patch_dir, case["patched"]["files"])

            vuln_rules = _run_scanners(vuln_dir)
            patch_rules = _run_scanners(patch_dir)

            expected_vuln = set(case["vulnerable"]["expected_rules"])
            expected_patch = set(case["patched"]["expected_rules"])

            if not expected_vuln.issubset(vuln_rules):
                failures.append("%s vulnerable missing %s (got %s)"
                                % (cid, sorted(expected_vuln - vuln_rules), sorted(vuln_rules)))
                print("[FAIL] %s vulnerable: got %s" % (cid, sorted(vuln_rules)))
            else:
                print("[ok  ] %s vulnerable -> matched %s" % (cid, sorted(expected_vuln)))

            if patch_rules != expected_patch:
                failures.append("%s patched expected %s (got %s)"
                                % (cid, sorted(expected_patch), sorted(patch_rules)))
                print("[FAIL] %s patched: unexpected %s" % (cid, sorted(patch_rules)))
            else:
                print("[ok  ] %s patched -> clean (0 hits)" % cid)

    if failures:
        for f in failures:
            print("ERROR:", f)
        return 1
    print("# All %d seeded evaluation pairs passed." % len(data["fixtures"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
