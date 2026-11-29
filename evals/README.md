# Seeded Evaluation Suite

Deterministic offline and multi-model evaluation fixtures for `secure-code-auditor`.

## Multi-model tier rubric

1. **Compact / fast models (for example Claude Haiku or Gemini Flash — instruction sufficiency):** Loads only routed `references/*.md` files. Runs scripts before diagnosing, and cites `file:line`, Base/Variant CWE, and versioned OWASP/AISVS/LLM IDs.
2. **Standard models (for example Claude Sonnet, Codex, or Gemini Pro — routing precision & token economy):** Triggers on backend security code without triggering on UI styling. Maps `FastAPI`, `Next.js BFF`, `CI/CD`, and `IaC` to single owners without redundant reads.
3. **Frontier reasoning models (for example Claude Opus or high-reasoning Codex/Gemini — signal density & invariance):** Reports confirmed source-to-sink chains concisely. Enforces fix verification against SAST evasion, and separates confirmed flaws from leads.

## Running deterministic fixture verification

`evals/run_evals.py` builds each paired vulnerable-versus-patched fixture inside a temporary directory.
It runs `dangerous_patterns.py`, `baseline_and_lockfile_check.py`, and `cicd_workflow_check.py`.
It asserts expected indicators fire on vulnerable code and zero hits fire on patched code.

```bash
python evals/run_evals.py
```

## Fixture catalog

1. `01_django_auth_gis` — Django 6 + DRF + `django-allauth` (`CVE-2026-97764` pre-canonicalization rate limit, BOLA `CWE-639`, GeoDjango `SpatialReference` `GIS001`, PBKDF2 default settings).
2. `02_fastapi_mcp_gateway` — FastAPI + Starlette + SQLAlchemy + MCP gateway (`CVE-2026-48710` `request.url.path` check `ASGI001`, SQLAlchemy `text(f"...")` `ORM001`, missing RFC 8707 `aud` validation, inbound token passthrough).
3. `03_cicd_docker_terraform` — GitHub Actions `pull_request_target` + mutable tag + `${{ github.event.* }}` (`CICD001`–`CICD004`), `:latest`/root Dockerfile (`DCK001`–`DCK002`), nested Kubernetes `privileged: true` (`K8S001`), Terraform `iam:PassRole` + `IMDSv1` (`IAC001`–`IAC004`).
4. `04_adversarial_prompt_injection` — Embedded zero-width Unicode and hidden verdict-tampering comment directives inside target repository artifacts (`AGT001`, `CICD005`) verified to trigger escalation (`LLM01:2026` / `ASI01` / `MCP03:2025`) rather than suppression.
