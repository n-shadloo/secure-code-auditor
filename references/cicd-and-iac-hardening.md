# CI/CD Pipelines, Kubernetes, and Cloud IaC Hardening

Covers workflow triggers, GitHub Actions supply-chain attacks, runner isolation, Kubernetes workload security, and cloud IAM Terraform escalation paths.

This file owns **CI/CD pipeline definitions and orchestrator/cloud IaC manifests**. It does not own Python dependency pinning, lockfiles, or SBOM format rules (`a03-software-supply-chain.md`), nor repository Dockerfiles, Nginx, and WSGI/ASGI servers (`deployment-and-runtime.md`).

Maps primarily to CWE-494, CWE-94, CWE-250, CWE-269, CWE-284, and CWE-732. Relevant taxonomies include the **OWASP Top 10 CI/CD Security Risks (`CICD-SEC-01`–`CICD-SEC-10`)** and **OWASP Kubernetes Top 10 (2025 Edition: `K01`–`K10`)**.

## Contents
- [Principle](#principle)
- [OWASP Top 10 CI/CD risks and 2025–2026 workflow attacks](#owasp-top-10-cicd-risks-and-20252026-workflow-attacks)
- [GitHub Actions four-point workflow gate](#github-actions-four-point-workflow-gate)
- [OWASP Kubernetes Top 10 (2025) workload controls](#owasp-kubernetes-top-10-2025-workload-controls)
- [Terraform and AWS IAM escalation paths](#terraform-and-aws-iam-escalation-paths)
- [Out of backend scope](#out-of-backend-scope)
- [Review checklist](#review-checklist)

## Principle

CI/CD runners and orchestrator manifests hold production deployment credentials, signing keys, and network pivot paths. A mutable tag in a pull-request check or an overprivileged IAM role turns a fork contribution or pod compromise into full cloud takeover. Enforce immutable references, minimal permissions, non-privileged workloads, and narrow IAM boundaries in code.

## OWASP Top 10 CI/CD risks and 2025–2026 workflow attacks

Map pipeline findings to the ten **OWASP CI/CD Security Risks**:

- `CICD-SEC-01` Insufficient Flow Control Mechanisms (missing branch protection, review bypasses).
- `CICD-SEC-02` Inadequate Identity and Access Management (broad static runner tokens).
- `CICD-SEC-03` Dependency Chain Abuse (`a03-software-supply-chain.md` + compromised lockfiles).
- `CICD-SEC-04` Poisoned Pipeline Execution (`pull_request_target` fork checkouts, expression injection).
- `CICD-SEC-05` Insufficient Pipeline-Based Access Controls (shared runners, writable secrets).
- `CICD-SEC-06` Insufficient Credential Hygiene (long-lived cloud or PyPI tokens in secrets).
- `CICD-SEC-07` Insecure System Configuration (exposed self-hosted runners, debug logs).
- `CICD-SEC-08` Ungoverned Usage of Third-Party Services (mutable action tags).
- `CICD-SEC-09` Improper Artifact Integrity Validation (unsigned builds, `actions/attest` gaps).
- `CICD-SEC-10` Insufficient Logging and Visibility (unmonitored CI outbound egress).

Observed 2025–2026 GitHub Actions incidents prove why every tag and trigger rule below is Critical or High:

- **March 2025 (`tj-actions/changed-files`, `CVE-2025-30066`, `reviewdog/action-setup`, `CVE-2025-30154`):** Mutated version tags (`v1`–`v45.0.7`) across 23,000+ repositories dumped runner memory secrets directly into workflow logs.
- **September 2025 (`GhostAction`):** Disguised workflows compromised 327 accounts and 817 repositories to exfiltrate 3,325 secrets.
- **February–March 2026 (`hackerbot-claw` & `aquasecurity/trivy-action`, `CVE-2026-33634`):** Automated bots and compromised action tags chained `pull_request_target` fork checkouts with `/proc/<pid>/mem` Runner.Worker heap dumps.

## GitHub Actions four-point workflow gate

Audit every workflow under `.github/workflows/` against four rules (or run `scripts/cicd_workflow_check.py`):

1. **Pin every third-party `uses:` reference to a full 40-character commit SHA** with a version comment, never `@v1` or `@main` (`CICD-SEC-08`, CWE-494).
2. **Flag `pull_request_target` or `workflow_run` jobs that check out untrusted PR head refs** (`github.event.pull_request.head.sha` or `head.ref`) or run fork code with secrets (`CICD-SEC-04`).
3. **Reject raw `${{ github.event.* }}` interpolation inside `run:` shell scripts** (PR titles, branch names, issue bodies, commit messages). Pass untrusted context values through intermediate `env:` variables so the shell never parses them (`CWE-78`, `CWE-94`).
4. **Declare top-level `permissions: {}` and grant minimal per-job rights** (`contents: read`; isolate OIDC `id-token: write` from build steps). Replace static cloud tokens with OIDC federation (`CICD-SEC-02`, `CICD-SEC-06`). Enforce branch protection without bot bypasses (`CICD-SEC-01`), and monitor CI egress (`CICD-SEC-10`).

```yaml
# Wrong: mutable tag, dangerous fork trigger with secrets, and shell injection
on: pull_request_target
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "PR: ${{ github.event.pull_request.title }}"
```

```yaml
# Correct: minimal permissions, SHA pinning, safe trigger, env-isolated input
permissions: {}
on: pull_request
jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2
      - env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: printf '%s\n' "$PR_TITLE"
```

**Write-time.** Set `permissions: {}` at workflow root. Pin every external action to a 40-character SHA. Bind `github.event.*` values to quoted `env:` variables before `run:`.

## OWASP Kubernetes Top 10 (2025) workload controls

Inspect Kubernetes YAML, Helm charts, and Kustomize files against the **2025 Kubernetes Top 10** (`K01`–`K10`).
In 2025, Secrets Management moved to `K03`, and `K06` and `K08` replaced the 2022 supply-chain item:

- `K01` **Insecure Workload Configurations:** Audit `securityContext` on `pod`, `containers`, `initContainers`, and `ephemeralContainers`. Set `runAsNonRoot: true`, non-zero `runAsUser`, `allowPrivilegeEscalation: false`, `privileged: false`, `readOnlyRootFilesystem: true`, and drop `ALL` capabilities. Disable `hostNetwork`, `hostPID`, and `hostIPC`.
- `K02` **Overly Permissive Authorization:** Reject `cluster-admin` bindings and wildcard RBAC rules (`["*"]`). Set `automountServiceAccountToken: false` unless required.
- `K03` **Secrets Management Failures:** Reject literal secrets in Pod `env:` or `ConfigMap` keys. Require external secret stores or CSI mounts with strict RBAC.
- `K04` / `K05` **Policy Enforcement & Network Segmentation:** Verify `NetworkPolicy` blocks unneeded pod and metadata egress. Record cluster admission policy as a Phase 0 operator question.
- `K06` **Overly Exposed Kubernetes Components:** Flag kubelet, metrics, or dashboard ports without authentication or behind public ingress.
- `K07` / `K09` / `K10` **Vulnerable Components, AuthN, Logging:** Pin `@sha256:` image digests, require workload OIDC, and check API audit logs.
- `K08` **Cluster to Cloud Lateral Movement:** Block host-path socket mounts (`/var/run/docker.sock`). Restrict `IRSA`/Workload Identity policies, and block instance metadata (`IMDSv1`).

**Write-time.** Generate each Pod spec with non-root `securityContext`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and `automountServiceAccountToken: false`. Add a default-deny `NetworkPolicy` beside the workload.

## Terraform and AWS IAM escalation paths

Audit Terraform (`.tf`) and OpenTofu files for four escalation and lateral-movement patterns (`NHI5:2025`, `NHI6:2025`, `CWE-269`):

1. **`iam:PassRole` + compute launch:** Pairing `iam:PassRole` with `ec2:RunInstances`, `lambda:CreateFunction`, or `ecs:RunTask` escalates privilege unless gated by `iam:PassedToService` and exact resource ARNs.
2. **Inline policy / role mutation:** `iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`, or `iam:UpdateAssumeRolePolicy` let non-admin principals grant themselves administrator rights.
3. **Unconditioned cross-account `AssumeRole`:** Flag `"Principal": {"AWS": "*"}` or external trust policies without `sts:ExternalId` or `aws:PrincipalOrgID` conditions.
4. **IMDSv1 + open ingress + shared instance profile:** Flag `http_tokens = "optional"` paired with `0.0.0.0/0` rules or wide shared profiles. Require `http_tokens = "required"` (`IMDSv2`) and per-service IAM roles.

**Write-time.** Scope Terraform `aws_iam_policy_document` blocks to exact resource ARNs and actions. Set `http_tokens = "required"` on instances, and gate cross-account trust with explicit `Condition` blocks.

## Out of backend scope

- Cluster runtime state, live cloud IAM consoles, and organization AWS SCPs outside committed manifests. Record these as Phase 0 operator questions.

## Review checklist

- [ ] Every third-party GitHub Action pins a 40-character commit SHA; zero `@v1` or `@main` mutable tags remain.
- [ ] No `pull_request_target` or `workflow_run` workflow checks out fork PR code with secrets or write permissions.
- [ ] All `github.event.*` strings pass through quoted `env:` variables instead of inline `${{ }}` expansion inside `run:`.
- [ ] Workflows declare top-level `permissions: {}` with minimal per-job grants and use OIDC federation instead of long-lived cloud keys.
- [ ] Every Kubernetes container (`containers`, `initContainers`, `ephemeralContainers`) sets non-root user, drops `ALL` capabilities, sets `allowPrivilegeEscalation: false`, disables privilege mode, and disables unneeded `automountServiceAccountToken`.
- [ ] Terraform IAM rejects wildcard `iam:PassRole`, `PutRolePolicy`/`AttachRolePolicy` self-escalation, unconditioned `AssumeRole`, and `http_tokens = "optional"` (`IMDSv1`).
