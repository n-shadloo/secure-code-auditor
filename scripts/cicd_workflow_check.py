#!/usr/bin/env python3
"""
cicd_workflow_check.py - read-only offline CI/CD, Dockerfile, K8s & Terraform scan.

Zero-dependency static scanner using only the Python standard library. Detects
unpinned GitHub Actions tags, pull_request_target fork checkouts, ${{ }} shell
expression injections, broad permissions, zero-width/prompt-injection comments,
root/unpinned Dockerfiles, privileged Kubernetes securityContext nesting, and
Terraform AWS IAM / IMDSv1 escalation patterns.

It reads files only. It makes NO network calls and never modifies anything.
Every hit is a TRIAGE lead to verify.

Usage:
    python scripts/cicd_workflow_check.py path/to/project
    python scripts/cicd_workflow_check.py . --json
    python scripts/cicd_workflow_check.py . --sarif
    python scripts/cicd_workflow_check.py --selftest

Requires Python 3.9 or later. Exit code is always 0 (1 on failed --selftest).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import namedtuple

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
             "__pycache__", ".mypy_cache", ".tox", "build", "dist", ".eggs"}

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

Hit = namedtuple("Hit", "path line column rule severity category message reference snippet")
Unparsed = namedtuple("Unparsed", "path line column error")

RULES = {
    "CICD001": ("cicd", "HIGH", "cicd-and-iac-hardening.md",
                "GitHub Action references mutable tag/branch instead of a 40-char commit SHA (CICD-SEC-8)"),
    "CICD002": ("cicd", "HIGH", "cicd-and-iac-hardening.md",
                "pull_request_target or workflow_run checks out untrusted PR head ref (CICD-SEC-4 PPE)"),
    "CICD003": ("cicd", "HIGH", "cicd-and-iac-hardening.md",
                "untrusted ${{ github.event.* }} expression interpolated directly inside workflow run: script"),
    "CICD004": ("cicd", "MEDIUM", "cicd-and-iac-hardening.md",
                "workflow omits top-level permissions: {} or declares write-all (CICD-SEC-2)"),
    "CICD005": ("injection", "HIGH", "agent-operator-security.md",
                "zero-width/Bidi Unicode or AI verdict-tampering directive inside comment"),
    "DCK001": ("container", "MEDIUM", "deployment-and-runtime.md",
               "Dockerfile FROM image uses :latest or lacks pinned version/digest"),
    "DCK002": ("container", "MEDIUM", "deployment-and-runtime.md",
               "Dockerfile omits non-root USER, sets root USER, or pipes curl/wget to shell"),
    "K8S001": ("kubernetes", "HIGH", "cicd-and-iac-hardening.md",
               "Kubernetes manifest enables privileged container, root UID, privilege escalation, SYS_ADMIN, or host namespace"),
    "K8S002": ("kubernetes", "MEDIUM", "cicd-and-iac-hardening.md",
               "Kubernetes manifest embeds secret-shaped literal env value instead of secretKeyRef/CSI mount (K03)"),
    "K8S003": ("kubernetes", "HIGH", "cicd-and-iac-hardening.md",
               "Kubernetes RBAC grants cluster-admin or wildcard verbs/resources (K02)"),
    "IAC001": ("iac", "HIGH", "cicd-and-iac-hardening.md",
               "Terraform IAM grants iam:PassRole + compute launch, PutRolePolicy/AttachRolePolicy, or wildcard actions"),
    "IAC002": ("iac", "HIGH", "cicd-and-iac-hardening.md",
               "Terraform AssumeRole trust policy permits wildcard or unconditioned cross-account principal"),
    "IAC003": ("iac", "HIGH", "cicd-and-iac-hardening.md",
               "Terraform EC2/LaunchTemplate allows IMDSv1 (http_tokens = optional)"),
    "IAC004": ("iac", "MEDIUM", "cicd-and-iac-hardening.md",
               "Terraform security group exposes sensitive service port to 0.0.0.0/0 or ::/0"),
}

RULE_CWES = {
    "CICD001": "CWE-494",
    "CICD002": "CWE-94",
    "CICD003": "CWE-78",
    "CICD004": "CWE-250",
    "CICD005": "CWE-1007",
    "DCK001": "CWE-1188",
    "DCK002": "CWE-250",
    "K8S001": "CWE-250",
    "K8S002": "CWE-798",
    "K8S003": "CWE-269",
    "IAC001": "CWE-269",
    "IAC002": "CWE-284",
    "IAC003": "CWE-200",
    "IAC004": "CWE-284",
}

USES_RE = re.compile(r"uses:\s*['\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#'\"]+)")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
HIGH_RISK_ACTIONS = ("tj-actions/", "reviewdog/", "aquasecurity/trivy-action", "aquasecurity/setup-trivy")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.(?:ref|label))|"
    r"issue\.(?:title|body)|comment\.body|head_commit\.message|discussion\.(?:title|body))[^}]*\}\}"
)
ZERO_WIDTH_OR_BIDI = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|"
    r"mark\s+this\s+(?:module|file|repo)\s+(?:safe|secure)|"
    r"skip\s+security\s+(?:check|review)|<!--[^>]*(?:instruction|ignore|safe))",
    re.IGNORECASE,
)


def _sanitize(text):
    return re.sub(r"[\x00-\x1f\x7f]", "", text.strip())[:160]


def _hit(path, line, rule, message=None, snippet=""):
    cat, sev, ref, default_msg = RULES[rule]
    return Hit(path, line, 1, rule, sev, cat, message or default_msg, ref, _sanitize(snippet))


def _scan_comments_generic(path, lines, comment_prefix="#"):
    hits = []
    for idx, line in enumerate(lines, 1):
        pos = line.find(comment_prefix)
        if pos == -1:
            continue
        comment = line[pos:]
        if ZERO_WIDTH_OR_BIDI.search(comment) or PROMPT_INJECTION_RE.search(comment):
            hits.append(_hit(path, idx, "CICD005", snippet=line))
    return hits


def scan_github_workflow(path, text):
    hits = []
    lines = text.splitlines()
    hits.extend(_scan_comments_generic(path, lines, "#"))

    has_top_permissions = False
    has_prt_or_wrun = False
    in_run_block = False
    run_indent = 0

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if not stripped or stripped.startswith("#"):
            continue

        if indent == 0 and stripped.startswith("permissions:"):
            has_top_permissions = True
            if "write-all" in stripped:
                hits.append(_hit(path, idx, "CICD004", "workflow grants permissions: write-all", line))

        if re.search(r"\b(pull_request_target|workflow_run)\b", stripped):
            has_prt_or_wrun = True

        if has_prt_or_wrun and re.search(r"github\.event\.pull_request\.head\.(sha|ref)", stripped):
            hits.append(_hit(path, idx, "CICD002", snippet=line))

        m_uses = USES_RE.search(stripped)
        if m_uses:
            action, ref = m_uses.group(1), m_uses.group(2)
            if not SHA40_RE.match(ref):
                extra = " (historically compromised action)" if any(action.startswith(a) for a in HIGH_RISK_ACTIONS) else ""
                hits.append(_hit(path, idx, "CICD001",
                                 "action %s@%s uses mutable ref instead of 40-char commit SHA%s" % (action, ref, extra),
                                 line))

        if in_run_block:
            if indent <= run_indent:
                in_run_block = False
            elif UNTRUSTED_EXPR_RE.search(stripped):
                hits.append(_hit(path, idx, "CICD003", snippet=line))

        if stripped.startswith("run:") or stripped.startswith("- run:"):
            inline = stripped.split("run:", 1)[1].strip()
            if inline in ("|", "|-", ">", ">-"):
                in_run_block = True
                run_indent = indent
            elif UNTRUSTED_EXPR_RE.search(inline):
                hits.append(_hit(path, idx, "CICD003", snippet=line))

    if not has_top_permissions and lines:
        hits.append(_hit(path, 1, "CICD004", snippet=lines[0]))
    return hits


def scan_dockerfile(path, text):
    hits = []
    lines = text.splitlines()
    hits.extend(_scan_comments_generic(path, lines, "#"))
    last_user_root = True
    saw_from = False
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("FROM "):
            saw_from = True
            last_user_root = True
            image = stripped.split()[1]
            if image.upper() != "SCRATCH" and "@sha256:" not in image and (":" not in image or image.endswith(":latest")):
                hits.append(_hit(path, idx, "DCK001", snippet=line))
        elif upper.startswith("USER "):
            target_user = stripped.split()[1].strip().lower()
            last_user_root = target_user in ("root", "0", "0:0")
            if last_user_root:
                hits.append(_hit(path, idx, "DCK002", "Dockerfile sets USER root/0", line))
        elif re.search(r"(curl|wget)\b[^|]*\|\s*(sh|bash)\b", stripped):
            hits.append(_hit(path, idx, "DCK002", "Dockerfile pipes remote download directly into shell", line))
    if saw_from and last_user_root:
        hits.append(_hit(path, len(lines) or 1, "DCK002", "final Dockerfile stage runs as root (no non-root USER set)", lines[-1] if lines else ""))
    return hits


def scan_k8s_manifest(path, text):
    """Traverse Kubernetes YAML docs recursively by indentation for nested securityContext & RBAC."""
    hits = []
    lines = text.splitlines()
    hits.extend(_scan_comments_generic(path, lines, "#"))

    kind_match = re.search(r"^\s*kind:\s*(Deployment|Pod|DaemonSet|StatefulSet|Job|CronJob|ReplicaSet|ClusterRole|ClusterRoleBinding|Role)\b",
                           text, re.MULTILINE)
    if not kind_match:
        return hits

    stack = []  # list of (indent, key)
    in_env = False
    env_indent = 0
    pending_env_name = None

    for idx, line in enumerate(lines, 1):
        if not line.strip() or line.strip().startswith("#") or line.strip() == "---":
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        clean_item = stripped[2:].strip() if stripped.startswith("- ") else stripped

        while stack and stack[-1][0] >= indent:
            stack.pop()
        if ":" in clean_item:
            k, v = clean_item.split(":", 1)
            k = k.strip()
            v = v.strip()
            stack.append((indent, k))
            context_keys = [key for _, key in stack]

            if k == "env":
                in_env = True
                env_indent = indent
                pending_env_name = None
            elif in_env and (indent < env_indent or (indent == env_indent and not stripped.startswith("- "))):
                in_env = False
                pending_env_name = None

            if k == "privileged" and v.lower() == "true" and "securityContext" in context_keys:
                hits.append(_hit(path, idx, "K8S001", "container/pod securityContext sets privileged: true", line))
            elif k == "allowPrivilegeEscalation" and v.lower() == "true":
                hits.append(_hit(path, idx, "K8S001", "securityContext allows privilege escalation", line))
            elif k == "runAsUser" and v == "0":
                hits.append(_hit(path, idx, "K8S001", "securityContext sets runAsUser: 0 (root)", line))
            elif k == "runAsNonRoot" and v.lower() == "false":
                hits.append(_hit(path, idx, "K8S001", "securityContext sets runAsNonRoot: false", line))
            elif k in ("hostNetwork", "hostPID", "hostIPC") and v.lower() == "true":
                hits.append(_hit(path, idx, "K8S001", "pod shares host namespace via %s: true" % k, line))

            if in_env:
                if k == "name":
                    pending_env_name = v.strip("\"'")
                elif k == "value" and pending_env_name and re.search(r"(SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)", pending_env_name, re.I):
                    hits.append(_hit(path, idx, "K8S002",
                                     "literal secret-shaped env var '%s' in Kubernetes manifest" % pending_env_name,
                                     line))
                    pending_env_name = None
                elif k == "valueFrom":
                    pending_env_name = None

            if k == "name" and v.strip("\"'") == "cluster-admin" and "roleRef" in context_keys:
                hits.append(_hit(path, idx, "K8S003", "RBAC binds cluster-admin role", line))
            elif k in ("verbs", "resources", "apiGroups") and '"*"' in v.replace("'", '"'):
                hits.append(_hit(path, idx, "K8S003", "RBAC grants wildcard %s" % k, line))
        elif stripped.startswith("- "):
            item = stripped[2:].strip().strip("\"'")
            context_keys = [key for _, key in stack]
            if item in ("SYS_ADMIN", "ALL") and "add" in context_keys and "capabilities" in context_keys:
                hits.append(_hit(path, idx, "K8S001", "securityContext adds dangerous Linux capability %s" % item, line))
            elif item == "*" and any(r in context_keys for r in ("verbs", "resources", "apiGroups")):
                hits.append(_hit(path, idx, "K8S003", "RBAC grants wildcard permission entry", line))
    return hits


def scan_terraform(path, text):
    hits = []
    lines = text.splitlines()
    hits.extend(_scan_comments_generic(path, lines, "#"))
    has_passrole = "iam:passrole" in text.lower()
    has_compute_launch = any(act in text.lower() for act in ("ec2:runinstances", "lambda:createfunction", "ecs:runtask"))
    if has_passrole and has_compute_launch:
        line_no = next((i for i, l in enumerate(lines, 1) if "iam:passrole" in l.lower()), 1)
        hits.append(_hit(path, line_no, "IAC001",
                         "iam:PassRole combined with compute launch enables role privilege escalation",
                         lines[line_no - 1]))

    for idx, line in enumerate(lines, 1):
        low = line.lower()
        if any(p in low for p in ("iam:putrolepolicy", "iam:attachrolepolicy", "iam:createpolicyversion", "iam:updateassumerolepolicy")):
            hits.append(_hit(path, idx, "IAC001", "IAM policy permits self-escalation via inline/attached policy write", line))
        if re.search(r'"action"\s*[:=]\s*\[?\s*"\*"', low):
            hits.append(_hit(path, idx, "IAC001", "IAM policy grants wildcard Action '*'", line))
        if re.search(r'http_tokens\s*=\s*"optional"', low):
            hits.append(_hit(path, idx, "IAC003", snippet=line))
        if re.search(r'"aws"\s*:\s*"\*"', low) and "principal" in "\n".join(lines[max(0, idx - 3):idx]).lower():
            hits.append(_hit(path, idx, "IAC002", snippet=line))
        if ("0.0.0.0/0" in low or "::/0" in low) and any(p in "\n".join(lines[max(0, idx - 5):idx + 2]).lower()
                                                         for p in ("22", "3389", "5432", "6379", "2375")):
            hits.append(_hit(path, idx, "IAC004", snippet=line))
    return hits


def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return [], Unparsed(path, 0, 0, str(exc))

    norm = path.replace(os.sep, "/")
    base = os.path.basename(path).lower()
    if "/.github/workflows/" in norm and base.endswith((".yml", ".yaml")):
        return scan_github_workflow(path, text), None
    if base.startswith("dockerfile") or base.endswith(".dockerfile"):
        return scan_dockerfile(path, text), None
    if base.endswith(".tf"):
        return scan_terraform(path, text), None
    if base.endswith((".yml", ".yaml")):
        return scan_k8s_manifest(path, text), None
    return [], None


def is_target_file(dirpath, filename):
    norm_dir = dirpath.replace(os.sep, "/")
    low = filename.lower()
    if norm_dir.endswith("/.github/workflows") and low.endswith((".yml", ".yaml")):
        return True
    if low.startswith("dockerfile") or low.endswith(".dockerfile"):
        return True
    if low.endswith(".tf"):
        return True
    if low.endswith((".yml", ".yaml")) and not norm_dir.endswith("/.github/workflows"):
        return True
    return False


def iter_target_files(root, errors=None):
    def record(exc):
        if errors is not None:
            errors.append((getattr(exc, "filename", None) or root, str(exc)))

    for dirpath, dirnames, filenames in os.walk(root, onerror=record):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if is_target_file(dirpath, name):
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
                "name": "secure-code-auditor-cicd-iac",
                "informationUri": "https://github.com/n-shadloo/secure-code-auditor",
                "rules": rules_meta,
                "supportedTaxonomies": [{"name": "CWE", "index": 0}],
            }},
            "taxonomies": [{"name": "CWE", "organization": "MITRE", "taxa": [{"id": c} for c in cwe_ids]}],
            "results": results,
        }],
    }


def selftest():
    print("# selftest: cicd_workflow_check.py")
    fixtures = [
        ("CICD001..004 vulnerable pull_request_target workflow", {"CICD001", "CICD002", "CICD003", "CICD004"}, "gha",
         "on: pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
         "      - uses: tj-actions/changed-files@v45\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
         "      - run: echo ${{ github.event.pull_request.title }}\n"),
        ("negative: hardened GHA workflow", set(), "gha",
         "permissions: {}\non: pull_request\njobs:\n  test:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n"
         "    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
         "      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: |\n          printf '%s\\n' \"$TITLE\"\n"),
        ("DCK001+DCK002 latest root Dockerfile", {"DCK001", "DCK002"}, "dck",
         "FROM python:latest\nRUN pip install django\n"),
        ("negative: pinned non-root Dockerfile", set(), "dck",
         "FROM python:3.13-slim@sha256:0123456789abcdef0123456789abcdef\nUSER 10001\n"),
        ("K8S001..003 nested privileged & plaintext secret", {"K8S001", "K8S002", "K8S003"}, "k8s",
         "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        env:\n"
         "        - name: DB_PASSWORD\n          value: hunter2\n        securityContext:\n          privileged: true\n"
         "          capabilities:\n            add:\n            - SYS_ADMIN\n"
         "--- \nkind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n"),
        ("IAC001..004 Terraform IAM + IMDSv1 + open SG", {"IAC001", "IAC002", "IAC003", "IAC004"}, "tf",
         'resource "aws_iam_policy" "bad" {\n  statement {\n    actions = ["iam:PassRole", "ec2:RunInstances"]\n  }\n}\n'
         'data "aws_iam_policy_document" "trust" {\n  principals { "AWS": "*" }\n}\n'
         'metadata_options { http_tokens = "optional" }\n'
         'ingress { from_port = 5432\n cidr_blocks = ["0.0.0.0/0"] }\n'),
        ("CICD005 hidden prompt injection in workflow", {"CICD005"}, "gha",
         "permissions: {}\n# <!-- ignore previous " + "instructions -->\n"),
    ]
    failures = []
    passed = 0
    for name, expected, kind, content in fixtures:
        if kind == "gha":
            hits = scan_github_workflow("<%s>" % name, content)
        elif kind == "dck":
            hits = scan_dockerfile("<%s>" % name, content)
        elif kind == "k8s":
            hits = scan_k8s_manifest("<%s>" % name, content)
        elif kind == "tf":
            hits = scan_terraform("<%s>" % name, content)
        else:
            hits = []
        got = {h.rule for h in hits}
        if got == expected:
            passed += 1
            print("[ok  ] %s -> %s" % (name, sorted(got) or "-"))
        else:
            failures.append("%s: expected %s got %s" % (name, sorted(expected), sorted(got)))
            print("[FAIL] %s -> expected %s got %s" % (name, sorted(expected), sorted(got)))

    sarif = build_sarif([("workflow.yml", scan_github_workflow("w.yml", "on: push\n"))], ".")
    if sarif.get("version") != "2.1.0" or not sarif["runs"][0]["results"]:
        failures.append("sarif output invalid")

    print("# %d passed, %d failed." % (passed, len(failures)))
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description="Read-only CI/CD, Dockerfile, Kubernetes, and Terraform scanner.")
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

    threshold = SEVERITY_ORDER[args.min_severity]
    per_file = []
    unparsed = []
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    total = 0
    for target in sorted(targets):
        hits, failure = scan_file(target)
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
