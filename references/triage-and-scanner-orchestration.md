# Triage, Risk Prioritization, and SARIF Scanner Orchestration

Covers evidence-backed severity calibration, CWE root-cause selection, exploitability signals, regulatory reporting hooks, and SARIF 2.1.0 scanner orchestration.

This file owns **vulnerability triage methodology additions and external scanner invocation rules**. It does not own audit sweep phase ordering (`01-audit-workflow.md`), base finding format (`00-methodology-and-severity.md`), or internal Python AST rules (`scripts/README.md`).

Maps primarily to CWE-78, CWE-862, CWE-639, CWE-22, CWE-502, CWE-94, CWE-288, CWE-79, and CWE-770.

## Contents
- [Principle](#principle)
- [2025 CWE Top 25 and CWE Top 10 KEV prioritization](#2025-cwe-top-25-and-cwe-top-10-kev-prioritization)
- [MITRE CWE root-cause mapping discipline](#mitre-cwe-root-cause-mapping-discipline)
- [FIRST CVSS v4.0 and EPSS triage](#first-cvss-v40-and-epss-triage)
- [2026 Regulatory and SDLC crosswalk](#2026-regulatory-and-sdlc-crosswalk)
- [SARIF 2.1.0 CLI scanner orchestration](#sarif-210-cli-scanner-orchestration)
- [Out of backend scope](#out-of-backend-scope)
- [Review checklist](#review-checklist)

## Principle

A flat finding list hides actively exploited weaknesses inside low-impact style nits. Rank findings by confirmed reachability, active exploitation signals, and root-cause specificity. Never trust a clean scanner exit code when a flag suppresses non-zero exits or omits dataflow context.

## 2025 CWE Top 25 and CWE Top 10 KEV prioritization

Calibrate triage priority against empirical exploitation data.
Use **MITRE's 2025 CWE Top 25** (39,080 CVEs) and the **2025 CWE Top 10 KEV Weaknesses** (27 Jan 2026):

| Weakness | 2025 KEV / Top 25 rank | Signal and backend relevance |
|---|---|---|
| `CWE-78` OS Command Injection | #1 KEV (score `80.43`, 20 KEV CVEs) | Leads active exploitation by nearly 29 points over #2; audit subprocesses and wrappers first. |
| `CWE-416`, `CWE-787`, `CWE-122` | #2 (`51.89`), #3 (`50.39`), #9 (`20.25`) KEV | Drive mandatory native FFI and parser dependency checks (`native-ffi-and-mobile-contracts.md`). |
| `CWE-306`, `CWE-502`, `CWE-22`, `CWE-94`, `CWE-288`, `CWE-79` | Top 10 KEV | Six web and API flaws directly exploited across backend routes and parsers. |
| `CWE-862` Missing Authorization | #4 Top 25 (+5 spots, `13.28`) | Treat missing route, viewset, or tool checks as first-priority hypotheses. |
| `CWE-639` User-Controlled Key (IDOR/BOLA) | #24 Top 25 (+6 spots) | Audit object lookup queries beside `CWE-862` on every detail and action endpoint. |
| `CWE-770` Unbounded Resource Allocation | #25 Top 25 (`2.54`, +1 spot) | Pair unbounded batch, pagination, upload, and LLM token paths with resource caps. |

Elevate priority when a finding sits on an internet-facing endpoint or matches an actively exploited KEV weakness.

## MITRE CWE root-cause mapping discipline

MITRE's 2025 Top 25 data shows `71.82%` Base mappings and `7.14%` Variant mappings as vague parent classes fall out of use.

- Map every finding to a **Base** or **Variant** CWE that names the fixable mechanism (`CWE-862`, `CWE-863`, `CWE-639`, `CWE-180`, `CWE-78`, `CWE-89`).
- Reject **Discouraged**, **Pillar**, or broad **Class** parents (`CWE-287`, `CWE-269`, `CWE-20`, `CWE-119`, `CWE-400`, `CWE-16`) whenever a specific Base or Variant child fits the evidence.
- When runtime facts are unconfirmed, name the closest Base CWE and record the missing link in confidence notes rather than substituting a parent bucket.

**Write-time.** Name the exact Base or Variant CWE in any remediation comment or security test docstring rather than generic labels like "input validation".

## FIRST CVSS v4.0 and EPSS triage

Whenever an engagement reports numeric severity scores or triages package CVEs:

- Use **FIRST CVSS v4.0 nomenclature** strictly:
  - `CVSS-B` — intrinsic Base metrics only (vendor initial advisory score).
  - `CVSS-BT` — Base + Threat (exploit maturity and active attacks).
  - `CVSS-BE` — Base + Environmental (local topology, network exposure, compensating controls).
  - `CVSS-BTE` — Base + Threat + Environmental (operational risk priority).
- Never label an unadjusted `CVSS-B` advisory number as the application's live risk without checking exposure and compensating controls.
- Pair CVE dependency findings with **CISA KEV** status (immediate remediation gate) and **FIRST EPSS** 30-day exploitation probability to break ties between unpatched transitive advisories.

## 2026 Regulatory and SDLC crosswalk

Record regulatory hooks in audit limitations or executive context when the target product serves regulated markets (checked 29 Nov 2026):

| Standard / Regulation | Active milestone | Backend audit artifact |
|---|---|---|
| EU Cyber Resilience Act (`CRA`) | Mandatory exploit/incident reporting from **11 Sep 2026**; full product obligations **11 Dec 2027** | SBOM (`CycloneDX v1.7`), `security.txt`, coordinated disclosure (`security@...`), advisory scan gates. |
| EU AI Act (`Regulation (EU) 2024/1689`) | Article 50 transparency rules applied **2 Aug 2026**; Digital Omnibus (`Regulation (EU) 2026/1744`) deferred Annex III high-risk to **2 Dec 2027** and Annex I to **2 Aug 2028** | Audit trails, synthetic-output labeling hooks, human oversight confirmation (`AISVS v1.0`). |
| `NIST SP 800-53` Release 5.2.0 | Issued **27 Aug 2025** | `SA-15(13)` logging syntax, `SA-24` cyber resiliency, `SI-02(07)` patch root-cause analysis. |
| `NIST SP 800-218 Rev. 1` (`SSDF v1.2`) | Initial Public Draft (17 Dec 2025); paired with `SP 800-218A` (GenAI profile) | Reproducible lockfiles, provenance attestations, build isolation, GenAI SDLC gates. |

## SARIF 2.1.0 CLI scanner orchestration

Run deterministic scanners cleanly and handle every format-specific CI trap.
For zero-dependency fallback when external binaries are absent, run bundled `scripts/dangerous_patterns.py --sarif`, `scripts/baseline_and_lockfile_check.py --sarif`, and `scripts/cicd_workflow_check.py --sarif`.

| Security domain | Recommended 2026 tool | Canonical SARIF 2.1.0 command | Pipeline-gate caveat |
|---|---|---|---|
| GitHub Actions CI/CD | `zizmor` + `poutine` | `zizmor --format=sarif --strict-collection .` | `--format=sarif` forces exit code `0` even with findings; inspect SARIF results or also run `--format=json-v1` for CI failure. |
| Python SAST & Lint | `ruff` (`S` rules) + `semgrep` | `ruff check --select S --output-format sarif` / `semgrep scan --config=auto --sarif --output semgrep.sarif` | Semgrep SARIF drops `metavars` and `dataflow_trace`; keep native `--json` for manual or LLM verification. |
| Dependencies & Lockfiles | `osv-scanner` + `uv audit` / `pip-audit` | `osv-scanner scan source -L uv.lock --format sarif --output osv.sarif` | Avoid deprecated `osv-scanner scan --sbom` form; use `uv audit` natively (`uv-secure` is deprecated). |
| Secrets Detection | `gitleaks` + `trufflehog` | `gitleaks detect --report-format sarif --report-path gitleaks.sarif` | Pair with `trufflehog` native JSON when authorized live-credential state checks are permitted. |
| IaC & Containers | `trivy config` + `checkov` + `hadolint` | `trivy config --format sarif --output trivy.sarif .` / `checkov -d . --output sarif --output-file-path out/` | `tfsec` is deprecated and merged into `trivy config`; Checkov `--output-file-path` takes a directory and writes `results_sarif.sarif`. |

**Write-time.** Add an explicit gate step whenever you configure SARIF upload in CI. Read finding severity counts instead of relying on tool exit codes.

## Out of backend scope

- Authoring legal compliance opinions under the EU CRA or EU AI Act beyond engineering controls observable in code, lockfiles, and manifests.
- Tuning commercial SIEM or CSPM ingestion rules downstream of emitted SARIF files.

## Review checklist

- [ ] Every finding cites a specific MITRE **Base** or **Variant** CWE, avoiding Discouraged, Class, or Pillar parents when a child exists.
- [ ] Priority elevates `CWE-78`, auth bypass, `CWE-862`, `CWE-639`, and `CWE-770` findings, plus any confirmed KEV or high-EPSS dependency.
- [ ] Numeric scores use exact CVSS v4.0 tags (`CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`).
- [ ] CI scanner steps do not treat `zizmor --format=sarif` or `continue-on-error: true` exit codes as clean security gates.
- [ ] Semgrep native JSON or source confirmation backs SARIF alerts before triage disposal, preventing dataflow-trace blind spots.
- [ ] Deprecated `tfsec`, `uv-secure`, and old `osv-scanner scan --sbom` invocations are replaced with `trivy config`, `uv audit`, and `osv-scanner scan source`.
