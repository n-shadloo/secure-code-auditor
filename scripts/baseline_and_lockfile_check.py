#!/usr/bin/env python3
"""
baseline_and_lockfile_check.py - read-only offline CVE baseline & lockfile audit.

Parses requirements*.txt, pyproject.toml, uv.lock, pylock.toml (PEP 751),
package-lock.json, and .github/dependabot.yml using only the Python standard
library. Reports package versions below November 2026 patched floors,
dependency-confusion index settings, missing lockfile hashes, missing uv release
cooldowns, and Dependabot uv.lock coverage blind spots.

It reads files only. It makes NO network calls, imports nothing from the target
project, and never modifies anything. Every hit is a TRIAGE lead to verify.

Usage:
    python scripts/baseline_and_lockfile_check.py path/to/project
    python scripts/baseline_and_lockfile_check.py . --json
    python scripts/baseline_and_lockfile_check.py . --sarif
    python scripts/baseline_and_lockfile_check.py --selftest

Requires Python 3.9 or later. Exit code is always 0 (1 on failed --selftest).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import namedtuple

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.9/3.10 fallback
    tomllib = None

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
             "__pycache__", ".mypy_cache", ".tox", "build", "dist", ".eggs"}

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

Hit = namedtuple("Hit", "path line column rule severity category message reference snippet")
Unparsed = namedtuple("Unparsed", "path line column error")

RULES = {
    "PKG001": ("cve-baseline", "HIGH", "a03-software-supply-chain.md",
               "Django version is below November 2026 patched floor (6.1.3, 6.0.10, 5.2.19) or EOL"),
    "PKG002": ("cve-baseline", "MEDIUM", "security-hardening-libraries.md",
               "DRF or django-oauth-toolkit version is below current baseline (DRF >=3.18.3, DOT >=3.4.1)"),
    "PKG003": ("cve-baseline", "HIGH", "a07-authentication-failures.md",
               "django-allauth version is below 65.19.4 (CVE-2026-97764) or 65.23.0 (CVE-2026-137993)"),
    "PKG004": ("cve-baseline", "HIGH", "fastapi-and-asgi-services.md",
               "Starlette <= 1.0.1 is exposed to CVE-2026-48710 (<1.0.1) or CVE-2026-48817 (<=1.0.1)"),
    "PKG005": ("cve-baseline", "HIGH", "nextjs-rsc-and-bff.md",
               "Next.js or React Server Components package is below patched CVE-2025-29927 / CVE-2025-55182 floor"),
    "PKG006": ("cve-baseline", "LOW", "security-hardening-libraries.md",
               "Package is stale, deprecated for new use, or behind major breaking security update"),
    "LCK001": ("supply-chain", "HIGH", "a03-software-supply-chain.md",
               "Multiple indexes without explicit pinning (--extra-index-url or unmarked uv index) invite dependency confusion"),
    "LCK002": ("supply-chain", "MEDIUM", "a03-software-supply-chain.md",
               "Missing lockfile hash pins (--hash) or uv exclude-newer release cooldown window"),
    "LCK003": ("supply-chain", "LOW", "a03-software-supply-chain.md",
               "Dependabot pip ecosystem omits uv.lock updates unless Renovate or exported requirements cover it"),
}

RULE_CWES = {
    "PKG001": "CWE-1395",
    "PKG002": "CWE-1395",
    "PKG003": "CWE-180",
    "PKG004": "CWE-288",
    "PKG005": "CWE-502",
    "PKG006": "CWE-1104",
    "LCK001": "CWE-427",
    "LCK002": "CWE-494",
    "LCK003": "CWE-1395",
}

REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([0-9]+(?:\.[0-9]+){1,3})")
VER_RE = re.compile(r"^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?")
STALE_REJECT_PACKAGES = {"bleach", "defusedxml", "django-ratelimit", "django-defender"}


def _norm_pkg(name):
    return name.strip().lower().replace("_", "-")


def _parse_ver(text):
    if not text:
        return None
    cleaned = text.strip().lstrip("vV^~>=<! ")
    match = VER_RE.match(cleaned)
    if not match:
        return None
    return tuple(int(part) if part is not None else 0 for part in match.groups())


def _sanitize(text):
    return re.sub(r"[\x00-\x1f\x7f]", "", text.strip())[:160]


def check_package_version(path, line, pkg_name, ver_str, snippet):
    """Evaluate a resolved/exact package version against the November 2026 baseline."""
    name = _norm_pkg(pkg_name)
    ver = _parse_ver(ver_str)
    if ver is None:
        return []

    hits = []
    if name == "django":
        if ver < (5, 2, 0):
            hits.append(("PKG001", "HIGH", "Django %s is end-of-life (<5.2 LTS); upgrade to 5.2.19 LTS, 6.0.10, or 6.1.3" % ver_str))
        elif ver[:2] == (5, 2) and ver < (5, 2, 19):
            hits.append(("PKG001", "HIGH", "Django %s < 5.2.19 misses Oct/Nov 2026 security fixes" % ver_str))
        elif ver[:2] == (6, 0) and ver < (6, 0, 10):
            hits.append(("PKG001", "HIGH", "Django %s < 6.0.10 misses Oct/Nov 2026 security fixes (incl. CVE-2026-113733)" % ver_str))
        elif ver[:2] == (6, 1) and ver < (6, 1, 3):
            hits.append(("PKG001", "HIGH", "Django %s < 6.1.3 misses Oct/Nov 2026 security fixes" % ver_str))
    elif name == "djangorestframework":
        if ver < (3, 18, 3):
            hits.append(("PKG002", "MEDIUM", "djangorestframework %s < 3.18.3 (Oct 6, 2026 security/regression floor)" % ver_str))
    elif name == "django-oauth-toolkit":
        if ver < (3, 4, 1):
            hits.append(("PKG002", "MEDIUM", "django-oauth-toolkit %s < 3.4.1 (strict RFC 9700 §2.1 redirects & 3.4.0 security fixes)" % ver_str))
    elif name == "django-allauth":
        if (0, 25, 0) <= ver < (65, 19, 4):
            hits.append(("PKG003", "HIGH", "django-allauth %s < 65.19.4 is exposed to CVE-2026-97764 (CWE-180 diacritic rate-limit bypass)" % ver_str))
        elif ver < (65, 23, 0):
            hits.append(("PKG003", "MEDIUM", "django-allauth %s < 65.23.0 misses CVE-2026-137993 fix" % ver_str))
    elif name == "starlette":
        if ver < (1, 0, 1):
            hits.append(("PKG004", "HIGH", "starlette %s < 1.0.1 is exposed to CVE-2026-48710 (Host URL bypass) and CVE-2026-48817" % ver_str))
        elif ver == (1, 0, 1):
            hits.append(("PKG004", "HIGH", "starlette %s <= 1.0.1 is exposed to CVE-2026-48817 (HTTPEndpoint verb getattr dispatch)" % ver_str))
    elif name in ("react", "react-dom", "react-server-dom-webpack", "react-server-dom-turbopack", "react-server-dom-parcel"):
        if ver in ((19, 0, 0), (19, 1, 0), (19, 1, 1), (19, 2, 0)):
            hits.append(("PKG005", "HIGH", "%s %s is exposed to CVE-2025-55182 (React2Shell CVSS 10.0 RCE)" % (name, ver_str)))
    elif name == "next":
        if ((11, 1, 4) <= ver < (12, 3, 5)
                or (13, 0, 0) <= ver < (13, 5, 9)
                or (14, 0, 0) <= ver < (14, 2, 25)
                or (15, 0, 0) <= ver < (15, 2, 3)):
            hits.append(("PKG005", "HIGH", "next %s is below patched CVE-2025-29927 floor (middleware x-middleware-subrequest bypass)" % ver_str))
    elif name == "social-auth-app-django":
        if ver < (8, 1, 0):
            hits.append(("PKG006", "LOW", "social-auth-app-django %s < 8.1.0 (8.0.0 dropped session methods & 8.1.0 adds atomic email claims)" % ver_str))
    elif name in STALE_REJECT_PACKAGES:
        hits.append(("PKG006", "LOW", "%s %s is rejected/inactive for new use in security-hardening-libraries.md" % (name, ver_str)))

    out = []
    for rule, sev, msg in hits:
        cat, _, ref, _ = RULES[rule]
        out.append(Hit(path, line, 1, rule, sev, cat, msg, ref, _sanitize(snippet)))
    return out


def scan_requirements_text(path, text):
    """Inspect a requirements*.txt file for pins, hashes, and --extra-index-url."""
    hits = []
    lines = text.splitlines()
    saw_pinned = False
    saw_hash = False
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "--extra-index-url" in stripped or "--trusted-host" in stripped:
            cat, sev, ref, msg = RULES["LCK001"]
            hits.append(Hit(path, idx, 1, "LCK001", sev, cat, msg, ref, _sanitize(stripped)))
        if "--hash=" in stripped:
            saw_hash = True
        match = REQ_PIN_RE.match(stripped)
        if match:
            saw_pinned = True
            hits.extend(check_package_version(path, idx, match.group(1), match.group(2), stripped))
    if saw_pinned and not saw_hash:
        cat, sev, ref, msg = RULES["LCK002"]
        hits.append(Hit(path, 1, 1, "LCK002", sev, cat,
                        "requirements file pins dependencies without --hash= integrity verification",
                        ref, _sanitize(lines[0] if lines else path)))
    return hits


def scan_lockfile_packages(path, text):
    """Parse [[package]] name/version blocks from uv.lock or PEP 751 pylock.toml."""
    hits = []
    pkg_name = None
    pkg_line = 1
    pkg_ver = None
    in_pkg = False
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped in ("[[package]]", "[[packages]]"):
            if in_pkg and pkg_name and pkg_ver:
                hits.extend(check_package_version(path, pkg_line, pkg_name, pkg_ver, "%s==%s" % (pkg_name, pkg_ver)))
            in_pkg = True
            pkg_name = None
            pkg_ver = None
            pkg_line = idx
            continue
        if stripped.startswith("[") and stripped not in ("[[package]]", "[[packages]]"):
            if in_pkg and pkg_name and pkg_ver:
                hits.extend(check_package_version(path, pkg_line, pkg_name, pkg_ver, "%s==%s" % (pkg_name, pkg_ver)))
            in_pkg = False
            continue
        if in_pkg:
            if stripped.startswith("name"):
                m = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', stripped)
                if m:
                    pkg_name = m.group(1)
            elif stripped.startswith("version"):
                m = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', stripped)
                if m:
                    pkg_ver = m.group(1)
    if in_pkg and pkg_name and pkg_ver:
        hits.extend(check_package_version(path, pkg_line, pkg_name, pkg_ver, "%s==%s" % (pkg_name, pkg_ver)))
    return hits


def scan_pyproject_text(path, text):
    """Check pyproject.toml [tool.uv.index] explicit=true and exclude-newer cooldowns."""
    hits = []
    data = None
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except Exception as exc:
            return [], Unparsed(path, 0, 0, str(exc))

    if isinstance(data, dict):
        uv_cfg = data.get("tool", {}).get("uv", {})
        indexes = uv_cfg.get("index", []) if isinstance(uv_cfg, dict) else []
        for idx_entry in indexes if isinstance(indexes, list) else []:
            if isinstance(idx_entry, dict) and not idx_entry.get("default", False) and idx_entry.get("explicit") is not True:
                cat, sev, ref, msg = RULES["LCK001"]
                hits.append(Hit(path, 1, 1, "LCK001", sev, cat,
                                "[[tool.uv.index]] entry '%s' omits explicit = true (dependency-confusion risk)"
                                % idx_entry.get("name", "secondary"), ref, "[[tool.uv.index]]"))
        if isinstance(uv_cfg, dict) and "exclude-newer" not in uv_cfg and indexes:
            cat, sev, ref, _ = RULES["LCK002"]
            hits.append(Hit(path, 1, 1, "LCK002", sev, cat,
                            "[tool.uv] omits exclude-newer cooldown window", ref, "[tool.uv]"))
        deps = data.get("project", {}).get("dependencies", []) if isinstance(data.get("project"), dict) else []
        for dep in deps if isinstance(deps, list) else []:
            m = REQ_PIN_RE.match(str(dep))
            if m:
                hits.extend(check_package_version(path, 1, m.group(1), m.group(2), str(dep)))
    else:
        # Lightweight line-based fallback for Python 3.9/3.10 without tomllib
        in_uv_index = False
        has_explicit = False
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if stripped == "[[tool.uv.index]]":
                if in_uv_index and not has_explicit:
                    cat, sev, ref, msg = RULES["LCK001"]
                    hits.append(Hit(path, idx, 1, "LCK001", sev, cat, msg, ref, stripped))
                in_uv_index = True
                has_explicit = False
            elif stripped.startswith("["):
                if in_uv_index and not has_explicit:
                    cat, sev, ref, msg = RULES["LCK001"]
                    hits.append(Hit(path, idx, 1, "LCK001", sev, cat, msg, ref, stripped))
                in_uv_index = False
            elif in_uv_index and re.match(r"^explicit\s*=\s*true\b", stripped):
                has_explicit = True
        if in_uv_index and not has_explicit:
            cat, sev, ref, msg = RULES["LCK001"]
            hits.append(Hit(path, 1, 1, "LCK001", sev, cat, msg, ref, "[[tool.uv.index]]"))
    return hits, None


def scan_package_lock_json(path, text):
    """Parse package-lock.json for vulnerable React/Next.js versions."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        return [], Unparsed(path, 0, 0, str(exc))
    hits = []
    if not isinstance(data, dict):
        return hits, None
    packages = data.get("packages", {})
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            pkg_name = pkg_path.split("node_modules/")[-1]
            ver = meta.get("version")
            if pkg_name and isinstance(ver, str):
                hits.extend(check_package_version(path, 1, pkg_name, ver, "%s@%s" % (pkg_name, ver)))
    deps = data.get("dependencies", {})
    if isinstance(deps, dict) and not packages:
        for pkg_name, meta in deps.items():
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                hits.extend(check_package_version(path, 1, pkg_name, meta["version"], "%s@%s" % (pkg_name, meta["version"])))
    return hits, None


def scan_pip_conf(path, text):
    hits = []
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.lower().startswith("extra-index-url"):
            cat, sev, ref, msg = RULES["LCK001"]
            hits.append(Hit(path, idx, 1, "LCK001", sev, cat, msg, ref, _sanitize(stripped)))
    return hits


def scan_file(path, has_uv_lock=False):
    base = os.path.basename(path).lower()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return [], Unparsed(path, 0, 0, str(exc))

    if base.startswith("requirements") and base.endswith(".txt"):
        return scan_requirements_text(path, text), None
    if base in ("uv.lock", "pylock.toml"):
        return scan_lockfile_packages(path, text), None
    if base == "pyproject.toml":
        return scan_pyproject_text(path, text)
    if base == "package-lock.json":
        return scan_package_lock_json(path, text)
    if base in ("pip.conf", "pip.ini"):
        return scan_pip_conf(path, text), None
    if base in ("dependabot.yml", "dependabot.yaml"):
        hits = []
        if has_uv_lock and 'package-ecosystem: "pip"' in text.replace("'", '"') and '"uv"' not in text.replace("'", '"'):
            cat, sev, ref, msg = RULES["LCK003"]
            hits.append(Hit(path, 1, 1, "LCK003", sev, cat, msg, ref, 'package-ecosystem: "pip"'))
        return hits, None
    return [], None


def is_target_file(filename):
    low = filename.lower()
    return (
        (low.startswith("requirements") and low.endswith(".txt"))
        or low in ("pyproject.toml", "uv.lock", "pylock.toml", "package-lock.json",
                   "pip.conf", "pip.ini", "dependabot.yml", "dependabot.yaml")
    )


def iter_target_files(root, errors=None):
    def record(exc):
        if errors is not None:
            errors.append((getattr(exc, "filename", None) or root, str(exc)))

    for dirpath, dirnames, filenames in os.walk(root, onerror=record):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if is_target_file(name):
                yield os.path.join(dirpath, name)


def build_sarif(per_file, scan_root="."):
    rules_meta = []
    rule_index = {}
    cwe_ids = []
    cwe_index = {}
    for rule_id in sorted(RULES):
        category, severity, reference, default_msg = RULES[rule_id]
        level = "error" if severity == "HIGH" else ("warning" if severity == "MEDIUM" else "note")
        cwe_id = RULE_CWES[rule_id]
        if cwe_id not in cwe_index:
            cwe_index[cwe_id] = len(cwe_ids)
            cwe_ids.append(cwe_id)
        rule_index[rule_id] = len(rules_meta)
        rules_meta.append({
            "id": rule_id,
            "name": "%s.%s" % (category, rule_id),
            "shortDescription": {"text": default_msg},
            "defaultConfiguration": {"level": level},
            "properties": {"category": category, "reference": "references/%s" % reference},
        })
    results = []
    for _, hits in per_file:
        for hit in hits:
            level = "error" if hit.severity == "HIGH" else ("warning" if hit.severity == "MEDIUM" else "note")
            uri = hit.path.replace(os.sep, "/")
            if scan_root and os.path.isdir(scan_root):
                rel = os.path.relpath(hit.path, scan_root).replace(os.sep, "/")
                if not rel.startswith(".."):
                    uri = rel
            cwe_id = RULE_CWES[hit.rule]
            results.append({
                "ruleId": hit.rule,
                "ruleIndex": rule_index[hit.rule],
                "level": level,
                "message": {"text": "%s (see references/%s)" % (hit.message, hit.reference)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": max(1, hit.line), "startColumn": max(1, hit.column)},
                    }
                }],
                "taxa": [{"id": cwe_id, "index": cwe_index[cwe_id], "toolComponent": {"name": "CWE", "index": 0}}],
                "properties": {"severity": hit.severity, "category": hit.category, "reference": "references/%s" % hit.reference},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "secure-code-auditor-baseline",
                "informationUri": "https://github.com/n-shadloo/secure-code-auditor",
                "rules": rules_meta,
                "supportedTaxonomies": [{"name": "CWE", "index": 0}],
            }},
            "taxonomies": [{"name": "CWE", "organization": "MITRE", "taxa": [{"id": c} for c in cwe_ids]}],
            "results": results,
        }],
    }


def selftest():
    print("# selftest: baseline_and_lockfile_check.py")
    fixtures = [
        ("PKG001 vulnerable Django 6.0.8", {"PKG001"}, "req", "Django==6.0.8\n# sha\n--hash=sha256:abc\n"),
        ("PKG003 vulnerable django-allauth 65.19.0", {"PKG003"}, "req", "django-allauth==65.19.0 --hash=sha256:abc\n"),
        ("PKG004 vulnerable Starlette 1.0.1", {"PKG004"}, "req", "starlette==1.0.1 --hash=sha256:abc\n"),
        ("PKG005 React2Shell in package-lock", {"PKG005"}, "pkg",
         '{"packages": {"node_modules/react-server-dom-webpack": {"version": "19.2.0"}, "node_modules/next": {"version": "15.2.0"}}}'),
        ("LCK001 extra-index-url + missing hash", {"LCK001", "LCK002"}, "req",
         "--extra-index-url https://pypi.org/simple\nDjango==6.0.10\n"),
        ("LCK002 + PKG002 DOT 3.4.0 lockfile", {"PKG002"}, "lock",
         '[[package]]\nname = "django-oauth-toolkit"\nversion = "3.4.0"\n'),
        ("negative: patched November 2026 hashed requirements", set(), "req",
         "Django==6.1.3 --hash=sha256:deadbeef\ndjangorestframework==3.18.3 --hash=sha256:cafebabe\n"
         "django-allauth==65.23.0 --hash=sha256:beef\nstarlette==1.1.0 --hash=sha256:feed\n"),
        ("negative: patched React 19.2.1 & Next 15.2.3", set(), "pkg",
         '{"packages": {"node_modules/react-server-dom-webpack": {"version": "19.2.1"}, "node_modules/next": {"version": "15.2.3"}}}'),
    ]
    failures = []
    passed = 0
    for name, expected, kind, content in fixtures:
        if kind == "req":
            hits = scan_requirements_text("<%s>" % name, content)
        elif kind == "lock":
            hits = scan_lockfile_packages("<%s>" % name, content)
        elif kind == "pkg":
            hits, _ = scan_package_lock_json("<%s>" % name, content)
        else:
            hits = []
        got = {h.rule for h in hits}
        if got == expected:
            passed += 1
            print("[ok  ] %s -> %s" % (name, sorted(got) or "-"))
        else:
            failures.append("%s: expected %s got %s" % (name, sorted(expected), sorted(got)))
            print("[FAIL] %s -> expected %s got %s" % (name, sorted(expected), sorted(got)))

    py_hits, _ = scan_pyproject_text("pyproject.toml",
                                     '[tool.uv]\n[[tool.uv.index]]\nname = "corp"\nurl = "https://corp.invalid/simple"\n')
    if {"LCK001", "LCK002"} <= {h.rule for h in py_hits}:
        passed += 1
        print("[ok  ] LCK001+LCK002 pyproject uv index/cooldown check")
    else:
        failures.append("pyproject uv check missed LCK001/LCK002")

    sarif = build_sarif([("req.txt", py_hits)], ".")
    if sarif.get("version") != "2.1.0" or not sarif["runs"][0]["results"]:
        failures.append("sarif output invalid")

    print("# %d passed, %d failed." % (passed, len(failures)))
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description="Read-only CVE baseline & Python/Node lockfile checker.")
    parser.add_argument("path", nargs="?", help="Directory or file to scan; defaults to .")
    parser.add_argument("--json", action="store_true", help="Emit JSON Lines")
    parser.add_argument("--sarif", action="store_true", help="Emit OASIS SARIF 2.1.0")
    parser.add_argument("--min-severity", choices=["LOW", "MEDIUM", "HIGH"], default="LOW")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    root = args.path or "."
    walk_errors = []
    missing = False
    if os.path.isfile(root):
        targets = [root]
    elif os.path.isdir(root):
        targets = list(iter_target_files(root, walk_errors))
    else:
        targets = []
        missing = True
        if not args.json and not args.sarif:
            print("Not a file or directory: %s" % root, file=sys.stderr)

    has_uv_lock = any(os.path.basename(t).lower() in ("uv.lock", "pylock.toml") for t in targets)
    threshold = SEVERITY_ORDER[args.min_severity]
    per_file = []
    unparsed = []
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    total = 0

    for target in sorted(targets):
        hits, failure = scan_file(target, has_uv_lock=has_uv_lock)
        if failure is not None:
            unparsed.append(failure)
            continue
        kept = [h for h in hits if SEVERITY_ORDER[h.severity] >= threshold]
        if kept:
            per_file.append((target, kept))
            total += len(kept)
            for h in kept:
                counts[h.severity] += 1

    if args.sarif:
        print(json.dumps(build_sarif(per_file, root), indent=2, sort_keys=True))
        return 0

    if args.json:
        if missing:
            print(json.dumps({"kind": "error", "file": root, "error": "not a file or directory"}, sort_keys=True))
        for _, hits in per_file:
            for h in hits:
                print(json.dumps({
                    "kind": "hit", "file": h.path, "line": h.line, "column": h.column,
                    "rule": h.rule, "severity": h.severity, "category": h.category,
                    "message": h.message, "reference": h.reference, "snippet": h.snippet,
                }, sort_keys=True))
        for f in unparsed:
            print(json.dumps({"kind": "unparsed", "file": f.path, "line": f.line,
                              "column": f.column, "error": f.error}, sort_keys=True))
        print(json.dumps({
            "kind": "summary", "path": root, "files_discovered": len(targets),
            "files_scanned": len(targets) - len(unparsed), "files_unparsed": len(unparsed),
            "hits": total, "walk_errors": len(walk_errors),
        }, sort_keys=True))
        return 0

    for target, hits in per_file:
        print("\n%s" % target)
        for h in hits:
            print("  %s:%d:%d: [%s] %s (%s) %s (%s)"
                  % (h.path, h.line, h.column, h.severity, h.rule, h.category, h.message, h.reference))
            print("      | %s" % h.snippet)
    print("\n# %d indicator(s): %d high, %d medium, %d low." % (total, counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
