# Security-hardening libraries — vetted decisions

The last index-wide check of package versions and classifiers was on **9 Aug 2026**.
Use the entry date for later checks. A package update does not change the dates on other entries.
See `a03-software-supply-chain.md` for supported framework and runtime versions.

**How this file is dated.** Identify the evidence for each dated claim.
Release notes describe changes. Package metadata declares compatibility. Shipped code establishes implementation behavior for the version examined.

The two clocks can cross, and that case needs a rule. A row's version date
can be later than the date at the head of its section. The version is then
fresh, and the default claims beside it are not. A release inside that gap can change
a security-sensitive default under a re-checked version number. Re-read the
defaults for that row before you quote them. Where you do not re-read them,
record the default claim as unverified for that section date.

Django 6.1 was released on 5 Aug 2026, so most entries below still declare
support through 6.0 and not yet 6.1. Days after a feature release, that is the
normal packaging lag rather than a compatibility finding. This file records it
once, so that no entry has to repeat it. It becomes a gate question at the
point a project actually moves to 6.1. A package that declares no currently
supported line at all is a different matter, and this file names each one where
it appears.

This file owns the **disposition of a named package**: its tier, its
advisory-specific fixed versions, and the vetting fields behind each decision.
date somebody checked it. It does not own the gate that produces a disposition.
`a03-software-supply-chain.md` owns dependency vetting, pinning and hashing,
advisory scanning, and SBOM as a method, and this file is that method's
recorded output for one baseline.

Nor does this file own the controls these packages implement. Every entry
defers to the reference that owns the concern, and each section names it. A
platform SDK a project already runs is audited there as a pattern rather than
tiered here.

## Contents
- [Recommendation gate](#recommendation-gate)
- [Recommended or conditional choices](#recommended-or-conditional-choices)
- [Existing-install audit only or rejected candidates](#existing-install-audit-only-or-rejected-candidates)
- [Authorization, object permissions, and impersonation](#authorization-object-permissions-and-impersonation)
- [Agent and MCP interfaces](#agent-and-mcp-interfaces)
- [Service identity and secrets](#service-identity-and-secrets)
- [Data layer and database](#data-layer-and-database)
- [Data lifecycle and privacy](#data-lifecycle-and-privacy)
- [GraphQL and alternative API surfaces](#graphql-and-alternative-api-surfaces)
- [API surface, schema, and bulk operations](#api-surface-schema-and-bulk-operations)
- [Concurrency, idempotency, and regular expressions](#concurrency-idempotency-and-regular-expressions)
- [Integrity, webhooks, and deserialization](#integrity-webhooks-and-deserialization)
- [Cryptographic primitives and password hashing](#cryptographic-primitives-and-password-hashing)
- [Runtime, proxy trust, and operational endpoints](#runtime-proxy-trust-and-operational-endpoints)
- [Use in a review](#use-in-a-review)
- [Review checklist](#review-checklist)

## Recommendation gate

Before you recommend a dependency, record eight facts. Record the control and
the built-in alternative, the maintenance and latest-release signal, and the
known advisories with their first fixed versions. Record the Python, Django, and
runtime compatibility, the license, the security-sensitive defaults, the
operational and transitive cost, and an exit plan. Classify it as
**recommend**, **conditional**, **existing-install audit only**, or **reject
for new use**. Record the first fixed version for each applicable advisory and release line.
If the affected range is unknown, record the vendor's recommendation and the gap.
For distribution attestations, see "Trust and provenance" in `a03-software-supply-chain.md`.
Check PyPI Publish Attestation status (PEP 740 / Trusted Publishing) as an extra supply-chain signal.
Signed CI build attestations verify publisher identity, whereas unsigned uploads offer tarball hashes alone.
On 28 Nov 2026, `djangorestframework==3.18.3` and `social-auth-app-django==8.1.0` carry verified PyPI provenance on sdist and wheel, while `django-allauth==65.23.0`, `django-oauth-toolkit==3.4.1`, `dj-rest-auth==7.2.0`, and `djangorestframework-simplejwt==5.5.1` do not.

**How to read a floor here.** A floor binds the project's own requirements,
and not the integration that installs the distribution. An integration can
declare a floor below the advisory, so the install misses the fix.
`python-ldap` and `oauthlib` below are the two recorded cases. Pin the
transitive distribution in the project yourself.

A row that states no floor is not a row whose floor is clear. It records that
nobody wrote one. Check the installed version against the advisory sources
before you quote the row. Check it also where a scanner is quiet and the
distribution wraps a native upstream project. An advisory there can exist only
against the upstream repository, with no entry for the Python distribution,
and no Python scanner raises it. `grpcio` below is that case, and currency is
the control for it.

## Recommended or conditional choices

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| CORS | `django-cors-headers==4.9.0` | **Recommend.** MIT; maintained; Django 6.0 supported. Explicit origin allowlists; no credentialed wildcard/reflection. |
| CSP | Django 6 built-in CSP | **Recommend built-in.** Avoids an extra dependency. For supported pre-6.0 projects only, `django-csp==4.0` is **conditional** through Django 5.2. |
| Login lockout/monitoring | `django-axes==8.3.1` | **Recommend.** MIT/Jazzband; maintained; Django 6.0 supported. Correct trusted-proxy/client-IP handling first; avoid permanent attacker-triggered lockout. |
| TOTP/MFA primitives | `django-otp==1.7.5` (16 Oct 2026) | **Conditional.** The changelog records session revocation for unconfirmed devices. Check the project's Django and Python combination. Verify seed storage separately. Release checked on 28 Nov 2026. |
| MFA workflow | `django-two-factor-auth==1.18.1` (27 Sep 2025; re-checked 9 Aug 2026) | **Conditional** for compatible Django 5.2 projects; not advertised for Django 6. Re-checked because the project's development branch reads ahead of its release, which is the kind of thing that gets a tier re-proposed: the shipped artifact declares Django 4.2 through 5.2 and no 6.0, so the disposition is unchanged and stays pinned to what the release declares rather than to what the repository says. Re-vet at the next version. |
| JWT | SimpleJWT `5.5.1` (21 Jul 2025; re-checked 9 Aug 2026) | **Conditional** for supported Django 5.2 projects; not advertised for Django 6 — the published classifiers stop at Django 5.2, confirmed on re-check. Two releases in the eighteen months to that date is a slowing cadence rather than an advisory, and none is outstanding. Minimum `5.5.1` includes the CVE-2024-22513 fix. Configure algorithm/issuer/audience/lifetimes/rotation/denylisting. Two defaults decide the rest. `SIGNING_KEY` defaults to Django's `SECRET_KEY`, so a `SECRET_KEY` leak becomes API token forgery, and a `SECRET_KEY` rotation invalidates every issued token at once. Set an independent key, exactly as the `django-ninja-jwt` row below requires. Denylisting also stays inert until `rest_framework_simplejwt.token_blacklist` is in `INSTALLED_APPS` and its migrations are applied. The settings alone revoke nothing. Prove the revocation path with a test that rejects a denylisted refresh token. |
| Social/OIDC client | `django-allauth==65.23.0` (25 Nov 2026) | **Recommend on a compatible stack.** MIT. Requires Python 3.11 or later. Declares Django 6.1 support. Check provider linking, MFA, headless sessions and IdP scopes for enabled features. The socialaccount and idp-oidc extras require OAuthLib 4.0.0 or later. Version 65.23.0 fixes CVE-2026-137993 (`truncate_ip()`, affects 65.17.0–65.22.x). Versions `0.25.0 < 65.19.4` are also exposed to **CVE-2026-97764** (CWE-180, CVSS 3.7: login rate-limit bypass via Unicode diacritics). No PyPI publish provenance as of 28 Nov 2026. Release notes and metadata checked on 28 Nov 2026. |
| REST auth wrapper | `dj-rest-auth==7.2.0` (14 Mar 2026) | **Recommend only with reviewed allauth/provider settings.** MIT; Python >=3.10; sdist-only without PyPI publish provenance on 28 Nov 2026. Prefer code flow/fixed callback and audit which token artifact each endpoint accepts. |
| OAuth/OIDC provider | `django-oauth-toolkit==3.4.1` (20 Aug 2026; re-checked 29 Nov 2026) | **Recommend; require `>=3.4.1`.** BSD; Python >=3.10; declares Django 4.2 through 6.0; no PyPI publish provenance on 28 Nov 2026. `3.4.0` closed pre-auth `prompt=none` open redirect, HS256 secret signing bug, plaintext admin token rendering, debug secret logs, and non-CSPRNG device codes. `3.4.1` enforces strict **RFC 9700 §2.1** redirect-URI matching (rejects unregistered query/path/credentials/fragments), validates `REFRESH_TOKEN_EXPIRE_SECONDS` immediately on presentation, bundles local stylesheets (run `collectstatic`), and adds check `oauth2_provider.W011`. Keep PKCE required, narrow scopes, and hashed client secrets; OIDC is opt-in. Require `oauthlib>=3.2.2`. |
| Alternate social-auth client | `social-auth-app-django==8.1.0` (12 Nov 2026; re-checked 29 Nov 2026) | **Recommend on compatible Python 3.11+ / Django 5.2+ stacks.** BSD-3-Clause; full PyPI Trusted Publishing provenance (upgraded from none in 6.0.1). Major `8.0.0` jump (9 Nov 2026) made 24 breaking changes, raised minimum to Python 3.11 / Django 5.2 / `social-auth-core >= 7.2.0`, and removed `DjangoStrategy.get_session_id` and `restore_session`. `8.1.0` adds atomic claims for email verification codes and partial-pipeline ownership binding. Never add `associate_by_email` without a proven provider-specific verified-email policy. |
| WebSockets/ASGI | Channels `4.3.2` (20 Nov 2025; `channels-redis` `4.3.0`) | **Recommend.** Django-project maintained; Django 6 supported. Still implement origin checks, per-message authz, bounds, backpressure, and cleanup. Check lockfile hashes directly. |
| Dependency advisories | `pip-audit==2.10.1` | **Recommend as one input.** PyPA-maintained, Apache-2.0; Python >=3.10. Its sources are the PyPI advisory service and OSV rather than NVD-derived CPE matching, which is the reason to keep it primary for Python after NVD moved to risk-based triage in April 2026 — see `a03-software-supply-chain.md`, "SBOM, scan gate, and provenance". It does not prove maintenance, provenance, compatibility, configuration, or safety. |
| CycloneDX SBOM generation | `cyclonedx-bom==7.3.1` (23 Jul 2026) | **Conditional: recommend only where a committed CycloneDX SBOM is a stated requirement.** Apache-2.0; OWASP CycloneDX project; Python >=3.9 through 3.14. The gate's first question decides most cases against it — `pip-audit` already emits CycloneDX with `-f cyclonedx-json`, so a project that runs it in CI has the artifact without a second dependency, and this entry is for the case where a standalone SBOM from the lockfile is what is being asked for. Two facts belong in the pin. The distribution is `cyclonedx-bom` and the command is `cyclonedx-py`; a distribution named `cyclonedx-py` also exists on PyPI and is an alias package sitting at 1.0.1, so requiring the command name gets the wrong thing. And it records no component hashes — generating from a `pip-compile --generate-hashes` file emits components with no `hashes` member, verified in both `requirements` and `environment` modes on 9 Aug 2026 — so it is inventory, never integrity evidence. Pass `--spec-version` explicitly: 1.7 has been published since October 2025 and 7.3.1 still defaults to 1.6. Exit plan is clean; the output is a standard artifact and Syft or pip-audit's emitter produces it too. |
| Rich-HTML sanitization | `nh3==0.3.6` | **Recommend when rich HTML is required.** MIT; actively released. Centralize a minimal allowlist and URL-scheme policy; prefer plain text/structured markup. |
| LDAP directory queries and authentication | `django-auth-ldap==5.3.0` (26 Dec 2025) over `python-ldap>=3.4.5`, latest `3.4.7` (20 May 2026); escaping behavior and advisory checked 8 Aug 2026 | **Recommend the integration where a directory is the identity source; require the `python-ldap>=3.4.5` floor explicitly.** There is no built-in alternative — a directory client is a dependency by definition — so the gate here is about the floor and the defaults rather than the choice. django-auth-ldap is BSD, Python >=3.10, Production/Stable, and declares Django 4.2, 5.2, and 6.0; it escapes filter arguments through `ldap.filter.escape_filter_chars` with escaping on by default, which is the reason to prefer it over hand-assembled filter strings. Advisory: `python-ldap` before 3.4.5 could be made to skip escaping when a `list` or `dict` reached `escape_filter_chars` under the non-default `escape_mode=1` (CVE-2025-61911, moderate); 3.4.5 type-checks the argument. django-auth-ldap's own requirement is only `python-ldap>=3.1`, so installing the integration does not deliver the fix — pin `python-ldap` yourself. Operational cost: `python-ldap` builds against the OpenLDAP client libraries, so it needs system headers in the build image rather than a wheel alone. Review the search filters for any place the project still formats its own, and confirm group-to-permission mapping separately — a successful bind is authentication, not authorization. One more default belongs in the same check: `AUTH_LDAP_PERMIT_EMPTY_PASSWORD` is `False`, and it must stay `False`. A directory server answers a simple bind that carries an empty password as an anonymous bind, and an anonymous bind succeeds, so that setting turns a blank password into a successful login for any username. Exit plan: filter escaping is one function call, so a different client keeps the same call-site discipline. See `a05-injection.md`, "Directory and LDAP injection". |

## Existing-install audit only or rejected candidates

| Candidate | Disposition and safer direction |
|---|---|
| `mozilla-django-oidc==5.0.2` | **Existing-install audit only.** No advertised Django 6 support; PKCE defaults off; open issue #340 documents missing exact issuer/audience validation in the default verification path. Require PKCE plus a reviewed verifier override/replacement, or migrate. |
| `djangorestframework-api-key==3.1.0` | **Existing-install audit only.** No advertised Django 6 support and weak recent maintenance signals. Preserve digest/prefix/expiry/revocation/scoped-model patterns, but add real authorization and never use it as human authentication. |
| `django-ratelimit==4.1.0` | **Reject for new use.** 2023 release and dormant maintenance signals. Use maintained edge/platform limits plus account/tenant/business-flow controls. |
| `django-defender==0.9.8` | **Reject for new use.** 2024 release and stale Python/support signals. Use the layered A06 design; `django-axes` is the vetted login-specific choice. |
| `django-smart-ratelimit==4.12.1` (5 Jun 2026; checked 9 Aug 2026) | **Reject for new use**, and the reason is not the version lag. MIT, genuinely active — 52 releases since July 2025 — and it does declare Django 6.0, so the packaging-lag allowance above would have covered it. It fails two other gate fields. Maintenance signal: one author holds 166 of the repository's commits and the next human contributor has two, a bus factor of one on a project thirteen months old at roughly 82 stars. Security-sensitive default: with `RATELIMIT_BACKEND` unset it selects the in-memory backend, which is per-process, so under Gunicorn or uWSGI the configured limit silently multiplies by the worker count — precisely the failure this gate exists to catch, arriving by default rather than by misconfiguration. Own the atomic counter in `api-drf-specific.md`, "Throttling as quota, not security (API4)". Re-tier if a second active maintainer appears or the default backend changes to one that fails safe. |
| `pwned-passwords-django==5.2.0` (6 Apr 2025; checked 9 Aug 2026) | **Reject as a new recommendation; existing-install audit only.** BSD-3-Clause, and the design is the right one — it screens against the Pwned Passwords corpus through the k-anonymity range API, so no full password hash leaves the process. But its classifiers declare Django 4.2, 5.1, and 5.2 with no Django 6 line sixteen months after release, on a single maintainer, and this gate does not make a new recommendation on undeclared compatibility. Where it is already installed, confirm the validator actually appears in `AUTH_PASSWORD_VALIDATORS`, that the request timeout and the failure branch were chosen rather than inherited, and that nothing logs the candidate password. For new work, own it: `a07-authentication-failures.md`, "Password policy", carries the range-query validator and the offline-blocklist alternative beside it. |
| `django-storages==1.14.6` (2 Apr 2025; re-checked 7 Aug 2026) | **Reject as a new recommendation for this Django 6 baseline; existing-install audit only.** Its own Django classifiers stop at 5.1 — there is no 5.2 and no 6.0 — and there has been no release in sixteen months, so support for either currently supported line is undeclared. Classifiers are advisory rather than install constraints, so an existing install may well run; the rejection is about not making a new recommendation on advertised compatibility, which is the premise of this gate. Where it is already present, audit the four S3 defaults named in `file-uploads.md`, "Object storage configuration" — above all `AWS_S3_CUSTOM_DOMAIN`, which makes `url()` return an unsigned URL unless a CloudFront signer is configured too, silently overriding `AWS_QUERYSTRING_AUTH`. Prefer Django's Storage API plus an official maintained provider SDK. |
| `defusedxml==0.7.1` | **Reject as a new recommendation.** Stale release/maintenance signals. Disable XML or choose a maintained format-specific parser with DTD/entity/network/expansion controls. |
| `bleach==6.4.0` (5 Jun 2026; checked 20 Aug 2026) | **Reject for new use; existing-install audit only.** The 6.4.0 release carries the `Development Status :: 7 - Inactive` classifier, and the `mozilla/bleach` repository is archived with its last push on the same day, so no CVE response is ahead of it. The cadence had already fallen to roughly one release a year before that. The successor for HTML sanitization is the `nh3` entry above — bindings to the Rust `ammonia` crate, allowlist-based, and still releasing, most recently on 22 Jun 2026. Migrate `bleach.clean()` calls to `nh3.clean()` and re-verify every allowlist argument, because the defaults differ. The control itself is in `a05-injection.md`, "Template injection and server-side output". Dated claim: re-check both packages on PyPI at review time. |
| `python-magic==0.4.27` / `filetype==1.2.0` | **Reject as new recommendations.** Stale release/maintenance signals. Use multiple bounded checks and a maintained parser for each explicitly supported file type. |
| `python-decouple==3.8` | **Reject as a new recommendation.** Stale release signal. Use `os.environ` or the official maintained secrets-manager SDK and validate settings at startup. |
| Object-storage provider SDKs — `boto3`, `google-cloud-storage`, `azure-storage-blob` | **Patterns, not vetting-gate entries**, on the same basis as the cloud KMS SDKs and workload-identity platforms elsewhere in this index. These are the platform SDKs a project already runs, not security packages being selected against alternatives. Audit what a delegated upload or download URL is scoped to and which credential signs it — `file-uploads.md`, "Direct-to-storage uploads" — rather than tiering the cloud provider. |
| Generic “security bundle” packages | **Do not recommend by category alone.** Prefer Django/DRF built-ins and add a narrowly justified dependency only after the A03 gate. |

**Category ruling — general-purpose rate limiting, 9 Aug 2026.** No maintained
general-purpose rate-limiting package clears this gate for the current
baseline. The question recurs often, because the control is real, the packages
are easy to find, and the reasons each one fails are not the same. This file
therefore records the ruling rather than re-derives it.

`django-ratelimit` is at 4.1.0 from 2023, and `django-defender` at 0.9.8 from
2024. Both are dormant. `django-smart-ratelimit` 4.12.1 is current and actively
released, but it fails on maintainer concentration and an unsafe default
backend, as above. `django-axes==8.3.1` is unaffected by this ruling and stays
a recommend, because it solves the narrower login-lockout problem, not general
rate limiting.

Everything else layers: edge and platform limits, with the owned atomic counter
in `api-drf-specific.md`, "Throttling as quota, not security (API4)". Re-open
the ruling when a limiter ships with more than one active maintainer and a
shared backend by default.

**Standing re-vet triggers, re-checked 9 Aug 2026.** One fact holds a handful
of entries below at their tier, and a single release would overturn that fact.
Each one is therefore re-checked every sweep, and its status restated here
rather than left to age quietly inside its own row. **None of them moved this
pass.**

`django-safedelete` is still 1.4.1 from 5 Mar 2025 with no Django classifiers,
so the cascade behavior behind its tier is still open. `graphene-django` is
still 3.2.3 from 13 Mar 2025, with classifiers that stop at Django 4.2. The
release that declares 5.2 or 6.x, and would move it back to conditional, has
not appeared. `django-ipware` is still 7.0.1 from 19 Apr 2024, as is
`python-ipware` 3.0.0 alongside it.

`ariadne-django` is still 0.3.0 from 19 Jul 2022, while Ariadne core reached
1.1.0 on 15 Jun 2026. The gap between the core and its Django binding therefore
widened rather than closed. `django-gdpr-assist` is still 1.4.2 with no release
since 2022, and its repository is archived read-only. No maintained successor
has taken the pattern over. One trigger did fire, a maintained general-purpose
rate limiter, and the ruling immediately above covers it.

## Authorization, object permissions, and impersonation

The behavioral notes in this section carry a check date of **1 Aug 2026**.
Versions and classifiers carry the index date above. Read with
`authorization-architecture.md` and `privileged-access-and-impersonation.md`.

Before you add any of these, note that the default recommendation for object
authorization is **queryset scoping**, which needs no dependency at all. Use a
package when per-object grants are genuinely data, or when the same per-object
rule is hand-written across more than a handful of views.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Object permissions (ACL rows) | `django-guardian==3.3.3` (22 Jul 2026) | **Conditional on a Django 6.0 baseline; recommend on 5.2.** BSD-2-Clause; Python >=3.10; actively released (3.3.0–3.3.3 all in 2026), but classifiers still stop at Django 5.2 — do not infer 6.0 support. Requires adding `guardian.backends.ObjectPermissionBackend` to `AUTHENTICATION_BACKENDS`; without it `has_perm(perm, obj)` stays a no-op. Review anonymous-user handling first: guardian creates a real anonymous user row, and that row is a live grant target. An object permission assigned to it passes `has_perm(perm, obj)` for every unauthenticated request. It renders in the admin like a placeholder account, so the grant looks inert and is not. Deny object permissions to that row by policy, assert that in a test, and rate a grant found on it as a finding on its own weight. Also review `get_objects_for_user()` query cost, and generic- vs direct-FK permission models on hot paths. |
| Guardian + DRF filtering | `djangorestframework-guardian==0.4.0` (1 Jul 2025) | **Conditional.** BSD-3-Clause; Python >=3.10; classifiers stop at Django 5.2 and the release is over a year old. Provides `ObjectPermissionsFilter`. The `-guardian2` fork (0.7.0, Oct 2024, classifiers to 5.1) is staler — prefer this one or drop the filter and scope the queryset directly. |
| Predicate rules (no DB) | `rules==3.5` (2 Sep 2024) — distributed as `rules`, usually written django-rules | **Conditional; verify in CI.** MIT; in-process predicate functions with no tables and no runtime dependencies, so the exit plan is trivial. But the release is ~2 years old and it declares no Django version classifiers — confirm it against the project's actual Django before relying on it, and prefer queryset scoping where that suffices. |
| Impersonation | `django-hijack==3.7.8` (19 Apr 2026) | **Recommend.** MIT; Python >=3.10; Django 6.0 classifier present; v3 is a security-focused rewrite. Keep `HIJACK_PERMISSION_CHECK` at `superusers_only` and keep acquisition POST-only with CSRF. It does not time-box, re-authenticate, or scope down the session — add those yourself. |
| ReBAC engine (external) | `openfga-sdk==0.10.4` (29 Jun 2026) | **Conditional, and only past the ReBAC threshold.** Apache-2.0; Python >=3.10; CNCF-incubating server, self-hostable. Still a 0.x SDK, and you take on a stateful service plus its datastore. Run a current server version and re-run the A03 gate at adoption. |
| ReBAC engine (external) | `authzed==1.25.0` (14 Jul 2026) — SpiceDB client | **Conditional, and only past the ReBAC threshold.** Apache-2.0; Python >=3.10; actively released. Same operational cost as OpenFGA: a separate gRPC service and datastore. |
| In-process policy engine | `casbin==1.43.0` (10 May 2025) | **Conditional.** Apache-2.0; in-process, no separate service; model+policy files cover RBAC/ABAC-style rules. Release is over a year old and `requires_python` is unmaintained (`>=3.3`) — verify against the project's Python. Policy files become a second authorization source of truth; keep them reviewable. |
| Role helper | `django-role-permissions==3.2.0` (9 Jun 2023) | **Reject for new use.** Over three years old with no Django version classifiers; Django 6.0 compatibility unverified. Use Django groups/permissions plus the privilege model in `authorization-architecture.md`. |
| Policy library | `oso==0.27.3` (13 Jan 2024) | **Reject for new use.** The open-source library was deprecated on 18 Dec 2023 in favor of the hosted Oso Cloud; `django-oso` is part of the same deprecated line. Existing installs should plan migration. |
| General policy engine | OPA / Rego | **Reject as an app-level authz choice for a Django backend unless already run org-wide.** Apache-2.0, CNCF-graduated, but there is no first-class Python embedding — you run a sidecar queried over REST or compile policy to WASM. That is real latency, failure-mode, and operational cost for in-process decisions. |

## Agent and MCP interfaces

The defaults in this section carry a check date of **1 Aug 2026**. Versions and
classifiers carry the index date above. Read with
`agent-and-llm-interfaces.md`.

**No package in this area clears the gate for a `recommend` tier.** The default
construction is DRF's own authentication, permission, filter, pagination, and
throttle classes, with a hand-written authentication class that validates the
audience. Where the application is the authorization server, add
`django-oauth-toolkit` above. Every entry below is a disposition for something
already installed.

| Candidate | Disposition and review notes |
|---|---|
| `django-mcp-server==0.5.7` (10 Oct 2025) | **Existing-install audit only**, and now on a ten-month release gap that predates the 2026-07-28 specification revision this section is audited against. MIT; publishes DRF viewsets as MCP tools with `authentication_classes`, `permission_classes`, `filter_backends`, and `pagination_class` disabled by default. Every one must be explicitly re-enabled on every tool path; confirm `self.paginator` is not `None` on a list tool. Not a new recommendation. |
| `django-rest-framework-mcp==0.1.0a4` (25 Nov 2025) | **Existing-install audit only.** MIT; alpha, so treat the API as unstable. Defaults are the safe ones — confirm `BYPASS_VIEWSET_AUTHENTICATION`, `BYPASS_VIEWSET_PERMISSIONS`, and `RETURN_200_FOR_ERRORS` are all off, since the last returns HTTP 200 on an auth or permission failure and blinds 4xx-rate alerting. |
| `django-admin-mcp-api` / `django-admin-mcp` | **Reject for production.** Both expose the Django admin as a machine API. The admin was designed as a human interface behind staff/superuser privilege, so the blast radius is the whole model layer; non-browser session or long-lived bearer semantics make it worse. Audit-only where already installed. |
| `mcp-django==0.14.0` (23 Jul 2026) | **Reject for production.** Offers management-command and stateful shell access, which is arbitrary code execution by design. Active maintenance and a Django 6.0 classifier do not move this one: the disposition is about what the package exposes, not how well it is kept. Development tooling only; treat any production install as a Critical finding. |
| `mcp` (Python SDK) | **Infrastructure, not a recommendation target.** 2.0.0 shipped 28 Jul 2026 for the stateless 2026-07-28 specification revision, which is final rather than the draft it was taken for, so a bare `pip install mcp` now resolves to the 2.x line and 1.x is on security fixes only. Pin `mcp>=1.28,<2` until the migration is a deliberate one and re-vet at that point; 2026-07-28 is the audit baseline. |

For protected HTTP, apply the authorization rules of the supported MCP revision.
See "Inbound token validation and the passthrough prohibition" in `agent-and-llm-interfaces.md`.
Review the authorization server separately.
`django-oauth-toolkit` 3.4.0 added first-class MCP authorization-server
support, with RFC 9728 protected-resource metadata, RFC 8707 resource
indicators, and RFC 7591/7592 dynamic client registration.
Note that the finalized **MCP Authorization Specification (2026-07-28)** deprecated RFC 7591 Dynamic Client Registration (12-month lifecycle) in favor of HTTPS **Client ID Metadata Documents (CIMD)**.

Dynamic client registration fails open when left open on any legacy or opt-in deployment. Any caller then creates an OAuth client
against your authorization server. Keep RFC 7591 registration off unless a legacy named consumer requires it. Enforce `draft-ietf-oauth-client-id-metadata-document-00` §6.5 SSRF controls when an authorization server fetches CIMD URLs, and enforce strict scopes.

That is the issuing half only. Validation of the audience on the way in is
still the resource server's own work — `service-identity-and-secrets.md`,
"Validating an inbound machine token". The passthrough prohibition remains an
architectural rule that no package enforces for you.

## Service identity and secrets

The defaults in this section were checked against the projects' own release
notes on **3 Aug 2026**. Versions and classifiers carry the index date above.
Read with `service-identity-and-secrets.md`.

Most of this area is not a dependency at all. `django.core.signing`,
`SECRET_KEY_FALLBACKS`, `salted_hmac`, and the standard library's `secrets`
cover signing and key rotation. The platform side sits outside the Python
dependency tree, and it is a pattern to audit rather than a package to tier.
That side is workload identity, a service mesh, and a secret manager.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Validating third-party JWTs | `PyJWT==2.13.0` (21 May 2026) | **Recommend; require `>=2.13.0`** when the resource server uses PyJWT for external JWTs. MIT; maintained by the original author; Python >=3.9; pure Python, with no transitive cost for HMAC. Asymmetric algorithms need the `PyJWT[crypto]` extra, which installs `cryptography`; a bare install verifies HMAC only. 2.13.0 is a security release carrying five fixes: a JWK JSON document accepted as a raw HMAC secret, an algorithm-confusion gap the existing PEM/SSH guard did not cover; the header `alg` not bound to the `PyJWK` algorithm, so a caller's `algorithms=[...]` allow-list could be bypassed; `PyJWKClient` accepting non-`http(s)` URI schemes and so reaching `file://` and similar; the JWK-set cache being cleared whenever a fetch raised, turning a transient issuer outage into application-wide authentication failure; and an unconditional base64 decode of a detached payload, an unauthenticated denial-of-service amplifier. Below `2.13.0` is a finding in its own right. |
| JWKS client | `PyJWKClient`, shipped inside PyJWT | **Recommend the built-in** rather than a separate client. Defaults are `cache_jwk_set=True` and `lifespan=300`, the cache lives on the client instance, and an unknown `kid` triggers exactly one refresh-and-retry. Hold one client at module or singleton scope or the cache never applies; leave `cache_keys` off, because that second per-key LRU has no time-based expiry. |
| Service-to-service JWTs | `djangorestframework-simplejwt` | **Out of scope as a machine-identity mechanism; the existing A07 disposition is unchanged.** It issues and verifies tokens the Django application itself minted from a human login. `5.5.1` requires `pyjwt>=1.7.1` with no upper bound, so a `PyJWT>=2.13.0` floor does not conflict with it. |
| Client-credentials issuance | `django-oauth-toolkit` | **Existing disposition above stands.** Relevant here only where the Django application is itself the authorization server minting client-credentials tokens, which is the uncommon case. *Consuming* such tokens needs no dependency beyond PyJWT. |
| Workload identity, mesh, and secret storage | SPIFFE/SPIRE, cloud IAM and secret managers, Envoy/Istio | **Patterns, not vetting-gate entries.** None is a Python dependency of the Django application. Audit how the backend consumes an attested identity or a fetched secret; do not tier the platform. |

## Data layer and database

Read with `data-layer-and-database.md`.

Most of this domain is configuration rather than dependency. Role separation,
row-level security, connection verification, statement timeouts, and pool
sizing are database and driver settings, and no package supplies them.
"Cryptographic primitives and password hashing" below holds the encryption
primitives themselves: `cryptography`, and the one packaged field library still
worth a disposition.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Connection pooling | psycopg 3 with the `pool` extra | **Recommend the built-in.** Django 5.1+ accepts `OPTIONS={"pool": {...}}` on the PostgreSQL backend and Django 6.0 adds async-aware pooling. The option requires psycopg 3 — it is unavailable under psycopg2 — and requires `CONN_MAX_AGE = 0`, or Django raises `ImproperlyConfigured`. PgBouncer stays the choice where a process-external pool is wanted; use session mode when row-level-security context or `search_path` tenancy is in play. |
| Schema-per-tenant | `django-tenants==3.14.0` (5 Aug 2026) | **Conditional, and pin it exactly.** MIT; Production/Stable; declares Django 5.2, 6.0, and 6.1 and Python 3.10–3.13, which makes it one of the few entries here already carrying the new line — it dropped the 4.2 classifier in the same move. Adopt only where schema-per-tenant genuinely is the architecture: it requires session-mode pooling because `search_path` is session state, and migration time scales linearly with tenant count. It also selects the tenant from the request host, which makes `ALLOWED_HOSTS` the tenant allowlist and not only the Host-poisoning control that `a02-security-misconfiguration.md`, "DEBUG and ALLOWED_HOSTS" audits it as. List the tenant domains exactly. Leave `USE_X_FORWARDED_HOST` off unless the proxy overwrites that header on every request, because it moves tenant selection onto a header the client sets. It is not the default answer to multi-tenancy — scoped querysets plus a cross-tenant test suite are. The pin is not a formality: it went 3.10.2, 3.12.0, 3.13.0, 3.14.0 between 30 Jun and 5 Aug 2026, three of them in the three days around the Django 6.1 release, so an unpinned install moves minor versions underneath a tenancy layer that owns query scoping. |
| MongoDB backend | `django-mongodb-backend==6.0.4` (14 Jul 2026), the 6.0.x line | **Conditional.** MongoDB-maintained, Apache-2.0, Production/Stable, Python 3.12+, version-matched to the Django line — the major/minor tracks Django's, so a 6.1 project waits for a 6.1.x line rather than taking this one. Only where MongoDB is already in the stack. Ordinary ORM `filter()` compiles to an aggregation pipeline and is the safe path; `raw_aggregate()` is the injection-sensitive one and `raw()` is unsupported. |
| Packaged field encryption | `django-encrypted-model-fields`, `django-cryptography` and its Django-5 forks, `django-pgcrypto-fields`, `django-searchable-encrypted-fields`, `django-fernet-fields` | **Reject for new use.** None declares support for Django 5.2 or 6.0 and each has gone more than a year without a release; `django-cryptography` still imports `django.utils.baseconv`, which Django 5 removed. **Existing-install audit only** where one is already present, with a documented migration off it. Build on `cryptography` instead. The single exception in this category, `django-fernet-encrypted-fields`, is tiered conditional in "Cryptographic primitives and password hashing". |

## Data lifecycle and privacy

Read with `data-lifecycle-and-privacy.md`.

The dedicated privacy packages are the weakest category in this index. The
best-known option is archived, and the rest are years past their last release.
None of them closes the related-object leak that makes soft delete unsafe as a
deletion control. Django's own partial `UniqueConstraint`, custom managers,
`FieldFile.delete()`, a management command on a real schedule, and a local
classification convention cover the area without a dependency.

A custom manager does not close that leak either. Django reads a related
object through the model's base manager, which is unfiltered by design.
`select_related`, raw SQL, and a database cascade reach the row through no
manager at all. The recipe is smaller than the package, and it is not safer.
`data-lifecycle-and-privacy.md` owns the fan-out that closes it.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Retention scheduler | `django-celery-beat==2.9.0` | **Recommend as the retention runner.** BSD; Production/Stable; declares Django 5.2 and 6.0. Database-backed schedule with an admin surface and a recorded last-run time, which is what makes a retention policy verifiable. A systemd timer is an equally acceptable runner where Celery is not already deployed. That admin surface is also a task-execution control plane. A `PeriodicTask` row holds the task name and the arguments, so change permission on that model runs any task the worker registers, with arguments the editor chooses. Restrict the `django_celery_beat` model permissions to an administrator role, and write a finding where an ordinary staff role holds them. |
| Model history / audit trail | `django-simple-history==3.13.0` | **Recommend as audit tooling, and treat it as a personal-data store.** Django Commons; declares Django 5.2 and 6.0 and Python 3.10–3.14. Its historical tables retain every prior value of every field, including values a subject later asked to erase, so they belong in the retention policy and the erasure fan-out. |
| Non-production synthetic data | `Faker==40.36.0` | **Recommend for generated values.** Actively released. Synthetic data is not anonymized production data; it removes re-identification risk only because it is not derived from anyone. |
| Non-production masking (PostgreSQL) | `postgresql_anonymizer`, 3.x line | **Conditional, and vetted at the database layer rather than through the Python gate.** A PostgreSQL extension providing static masking, dynamic masking, and anonymized dumps with referential-integrity-preserving pseudonymization, which is the mechanism the lower-environment pipeline needs. Confirm the installed version against the project's own security announcements at adoption, and run a current 3.x release. Dynamic masking applies to the roles the extension is told to mask, and a table owner or a superuser reads cleartext through it. A Django application that connects as the owner of its tables therefore reads the unmasked column while the environment is believed masked. Give the application a non-owner role in every masked environment, and assert in CI that a read on the application role returns a masked value. |
| Orphaned-file cleanup | `django-cleanup==9.0.0` | **Conditional.** MIT; Production/Stable; declares no Django version classifiers, so verify against the project's Django. It removes files on ordinary ORM deletes and replacements, but it is bound to model signals, so raw SQL, `_raw_delete()`, `TRUNCATE`, and database-level cascades bypass it. It is convenience, not the erasure guarantee — keep an explicit storage delete in the fan-out. |
| Soft delete (undo semantics) | `django-soft-delete==1.0.23` | **Conditional; verify in CI.** MIT; released Feb 2026 and maintained, but it declares no Django version classifiers and its `requires_python` is unmaintained (`>=3.6`). It supplies filtered and unfiltered managers and nothing more: it does not close the forward-relation, `select_related`, admin, or raw-SQL leaks, so it is an undo feature, never a deletion or privacy control. |

| Candidate | Disposition and safer direction |
|---|---|
| `django-safedelete==1.4.1` | **Existing-install audit only.** BSD-3-Clause but Beta status, last repository activity Mar 2025, no Django version classifiers, and cascade soft-delete raises against `PROTECT` relations. Where it is present, verify Django compatibility and audit the cascade behavior; do not newly adopt it for a 6.0/5.2 baseline. |
| `pganonymize==0.13.0` (6 Aug 2026) | **Existing-install audit only, and the disposition is about fit rather than maintenance.** MIT, but Beta status, no `requires_python`, and Python classifiers still advertising 2.7. It broke a two-year gap with a release on 6 Aug 2026, so the staleness argument that used to carry this row no longer holds — the reason it is not a recommendation is that it is a standalone CLI operating on a dump, outside the database's own masking rules, where the extension above enforces them in the engine. Acceptable where already used for dump anonymization; prefer the extension for new work. |
| `django-gdpr-assist` | **Reject.** The repository was archived read-only on 21 May 2025 and the package supports neither Django 5.2 nor 6.0. Its per-model privacy declaration is still a good pattern to reimplement locally in a few lines. |
| `django-anon`, `django-GDPR` | **Reject.** No release since 2023, no declared support for a supported Django line, and field-level “anonymizers” built on plain hashes are pseudonymization, not anonymization. |
| Single-maintainer retention packages | **Reject as a category.** A management command plus a scheduled task and a persisted run record is smaller, reviewable, and does not add an unmaintained dependency to the deletion path. |

## GraphQL and alternative API surfaces

The GraphQL defaults in this section were checked against the packages' own
source on **4 Aug 2026**, and the gRPC ones on **9 Aug 2026**. Versions and
classifiers carry the index date above. Read with
`graphql-and-alternative-api-surfaces.md`.

No package in this area ships the controls that make a GraphQL endpoint safe.
Depth, alias, token, and cost limits, resolver-level authorization, and error
masking are all opt-in in every library below. The disposition therefore
decides which unsafe defaults you inherit, and not whether you still have to do
the work. The same holds one surface over. grpcio authenticates nothing until
you install an interceptor. Neither it nor the Django integration sets a
message-size or concurrency limit on your behalf.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| GraphQL on Django (new work) | `strawberry-graphql==0.323.2` (23 Jul 2026) with `strawberry-graphql-django==0.87.0` (6 Aug 2026) | **Conditional; pin both exactly.** MIT; Python >=3.10; the Django package declares Django 5.2 and 6.0. Ships `QueryDepthLimiter`, `MaxAliasesLimiter`, `MaxTokensLimiter`, `AddValidationRules`, `DisableIntrospection`, `MaskErrors`, the `IsAuthenticated`/`HasPerm`/`HasSourcePerm`/`HasRetvalPerm` field extensions, and `DjangoOptimizerExtension` for N+1 — none of them enabled by default. Pre-1.0 on both lines with frequent releases (three on 1 Aug 2026 alone), so an unpinned install is a moving target. Pass limiter extensions as classes or factories; a shared instance carries execution context across concurrent requests. |
| GraphQL on Django (existing install) | `graphene-django==3.2.3` (13 Mar 2025) | **Existing-install audit only.** MIT; classifiers stop at Django 4.2, so it declares no support for 5.2 LTS or 6.0, and there has been no release in roughly seventeen months. An install on a supported Django line is a supply-chain finding under A03, not merely a compatibility note. `DjangoObjectType` with `Meta.model` and neither `fields` nor `exclude` exposes every field behind a `DeprecationWarning`, and `graphene_django.utils.bypass_get_queryset` disables type-level scoping on foreign-key and one-to-one traversal. A release declaring Django 5.2/6.0 would move it back to conditional. |
| GraphQL core validators | `graphene==3.4.3` (9 Nov 2024) | **Transitive; audit, do not add directly.** Supplies `graphene.validation.depth_limit_validator` and `DisableIntrospection`, neither wired into `GraphQLView` by default. Release cadence tracks graphene-django's, which is the concern above. |
| Non-DRF HTTP API | `django-ninja==1.6.2` (18 Mar 2026) | **Conditional.** Declares Django 5.2 and 6.0; healthy adoption. The footgun is the default: an operation is public unless `auth=` is set on the `NinjaAPI`, router, or route, and there is no project-wide default-deny equivalent to `DEFAULT_PERMISSION_CLASSES`. Set `auth=` at the `NinjaAPI` object and treat every `auth=None` as a reviewed exception. |
| Ninja JWT | `django-ninja-jwt==5.4.5` (21 Jul 2026) | **Existing-install audit only.** Actively released, but its classifiers stop at Django 4.1, so compatibility with a 5.2/6.0 baseline is undeclared — verify it in CI. Its `SIGNING_KEY` defaults to Django's `SECRET_KEY`; set an independent key so token forgery and `SECRET_KEY` rotation are not the same event. |
| N+1 mitigation | `DjangoOptimizerExtension` (in strawberry-graphql-django); `graphene-django-optimizer` | **Prefer the built-in.** Strawberry's optimizer needs no new dependency. Reach for `graphene-django-optimizer` only on an existing graphene-django install, at **conditional**, and re-run the A03 gate at adoption. Verify either by query count under a realistically nested document; an optimizer that silently fails to engage looks identical to one that works. |
| gRPC server and client runtime | `grpcio==1.83.0` (23 Jul 2026) | **Recommend, pinned, and upgrade on cadence rather than on scanner output.** Apache-2.0; Python >=3.10; Production/Stable; published by the gRPC authors on a roughly monthly cadence tracking gRPC Core. There is no built-in alternative — serving gRPC is this dependency — so the gate is about the defaults and the floor. It authenticates nothing until an interceptor is installed, and it sets no send-size or concurrency limit. The floor is the awkward part and is worth stating plainly: the two 2024 C-core advisories that reach Python, HPACK-table poisoning in CVE-2024-7246 and zero-copy data corruption in CVE-2024-11407, appear in OSV only as git ranges against the grpc repository with no PyPI-ecosystem entry, so `pip-audit` raises neither against an old wheel, and OSV's PyPI coverage for this distribution stops at the 2023 advisories that 1.56.2 already cleared. Currency is therefore the control rather than a scanner result: pin exactly and move with the release cadence. 1.82.0 was yanked on 7 Jul 2026 for declaring a bad protobuf dependency range and replaced by 1.82.1 the next day, which is the kind of thing an exact pin plus a lockfile refresh catches and a floating range does not. |
| Proto compiler and generated stubs | `grpcio-tools==1.83.0` (23 Jul 2026) | **Recommend as a build-time dependency; keep it out of the production requirements file.** Apache-2.0; Python >=3.10; released in lockstep with grpcio and requiring `grpcio>=1.83.0` and `protobuf>=7.35.1,<8.0.0`. It generates the `_pb2` and `_pb2_grpc` modules and nothing at runtime needs it, which is the same production-requirements rule `django-extensions` carries and for the same reason. One exception is real: django-socio-grpc depends on it directly, so adopting that package puts a compiler in the production image. Regenerate the stubs whenever the runtime moves rather than carrying older generated code — gencode must never be paired with a runtime older than the toolchain that produced it, and because grpcio-tools bundles its own protobuf, generated code can require a newer protobuf runtime than grpcio-tools' own dependency floor declares. |
| Protobuf runtime | `protobuf==7.35.1` (11 Jun 2026) | **Recommend, pinned; on an older line require `>=6.33.5`, or `>=5.29.6` on 5.x.** 3-Clause BSD; Python >=3.10; published by Google. Two recursion denial-of-service advisories set those floors and both are in the pure-Python decoding path: CVE-2025-4565, fixed in 4.25.8, 5.29.5, and 6.31.1, and CVE-2026-0994, fixed in 5.29.6 and 6.33.5 — so 6.33.5 is the effective 6.x floor and the current 7.x line is outside the affected range of both. It arrives transitively with grpcio-tools and every grpcio sibling, all of which require `protobuf>=7.35.1,<8.0.0` at this version, so an install that pins grpcio is already on the 7.x line whether or not it says so. Pin it anyway: the parsing rules that survive a current runtime — `Any` type-URL allow-listing and unknown-field passthrough — are behavior rather than version, and they are in `a08-integrity-and-deserialization.md`, "Insecure deserialization". |

| Candidate | Disposition and safer direction |
|---|---|
| `ariadne` 1.1.0 (15 Jun 2026) with `ariadne-django` 0.3.0 (19 Jul 2022) | **Reject the Django integration for new use.** Ariadne core is maintained and reached 1.x, but the Django integration has not been released in four years and declares no supported Django version. Where the schema-first style is wanted, mount Ariadne's own ASGI/WSGI application and own the integration deliberately, or use Strawberry. |
| `django-socio-grpc==0.25.0` (24 Sep 2025) | **Existing-install audit only; for new work the defensible default is hand-rolled grpcio servicers alongside Django.** Apache-2.0, Python >=3.10 with classifiers through 3.14, and no advisory in OSV. Four facts decide it. It is still pre-1.0 after five years, and its own settings module warns that 1.0 will change default filter and pagination behavior. It declares no Django classifier at all — its only floor is `django>=4.2` with no upper bound and `djangorestframework` with no floor whatsoever — so support for 5.2, 6.0, and 6.1 is undeclared rather than stated, and has to be verified in CI. There has been no release since 24 Sep 2025. And its defaults are open in the direction that matters: `DEFAULT_AUTHENTICATION_CLASSES` and `DEFAULT_PERMISSION_CLASSES` are empty lists, `SERVER_INTERCEPTORS` and `SERVER_OPTIONS` are `None`, and `REQUIRE_CLIENT_AUTH` is `False`, read from the 0.25.0 distribution on 9 Aug 2026. What it buys is DRF-shaped services and proto generation from serializers; what it costs is a pre-1.0 single-vendor dependency sitting in the authentication path of a second server. Where it is already deployed, audit it against `graphql-and-alternative-api-surfaces.md`, "gRPC: nothing from the DRF request cycle applies". The exit is cheap because the DRF business logic is portable: hand-rolled servicers reusing the same serializers. |
| Persisted-query packages | **No first-party Django option; do not adopt by category.** Operation allowlisting is normally a gateway concern or a small server-side hash registry. An automatic-persisted-query implementation that registers whatever a client first sends is a cache, not an allowlist, and provides none of the security benefit. |

## API surface, schema, and bulk operations

The DRF release notes list **3.18.3** on 6 Oct 2026 with verified PyPI publish provenance on both sdist and wheel. Release checked on 28 Nov 2026.
Version 3.18.2 fixed three advisories.

| Advisory | Control corrected in DRF |
|---|---|
| GHSA-33wh-fxxf-88vv | Bound the cost of content negotiation for large Accept headers |
| GHSA-3547-9m27-7rxg | Reject non-text character encodings |
| GHSA-xw6w-gcfp-cf8m | Delete the underlying token when its proxy is deleted |

Version 3.18.3 includes those fixes and corrects an API compatibility regression.
The August fixes in 3.17.2 cover earlier advisories.

**Write-time.** Select a compatible DRF patch. Keep explicit authentication, permission checks and writable fields.

DRF 3.18 supports Django 5.2, 6.0 and 6.1. Version 3.18.0 changed the list serializer error response.
Version 3.18.1 added a compatibility option. Check existing client error handling after an upgrade.
Verify accepted request formats, resource limits and token issue, use and revocation on the selected patch.
See `api-drf-specific.md` for application controls.

The controls that make a DRF surface safe are framework built-ins and need no
dependency. Those controls are scoped querysets, allow-listed serializer fields
and filters, and per-object authorization on every route. The packages below
are for the two places DRF genuinely ships nothing: an OpenAPI schema, and
declarative filters. This file lists the bulk packages because they are the
ones already installed when a bulk endpoint skips every object check.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| OpenAPI schema generation | `drf-spectacular==0.30.0` (6 Jul 2026) | **Recommend, pinned.** BSD-3-Clause; actively released; 0.30.0 added Django 6.0 and DRF 3.17 support. It replaces DRF's own deprecated schema path. Deliberately pre-1.0, so any release may change generated output: pin the exact version and diff the generated schema on upgrade, since the schema is also the inventory artifact an audit diffs against. Set `SERVE_INCLUDE_SCHEMA = False` and gate the schema and UI views — generating a schema and publishing it are separate decisions. No advisory found in OSV, the GitHub Advisory Database, or Snyk as of this date, which is an absence of advisories rather than a guarantee. |
| Declarative filtering | `django-filter==26.1` (11 Jul 2026) | **Recommend, with explicit allowlists only.** BSD-3-Clause; Python >=3.10; declares Django 5.2, 6.0, and 6.1. The package is safe; the usage is what fails review. Declare a `FilterSet` or a narrow `filterset_fields`; never generate filters across a model, and never set `filterset_fields` or `ordering_fields` to `"__all__"`. A filter over a column the caller cannot read is a disclosure oracle regardless of whether the column is serialized. |
| URL-map enumeration (development) | `django-extensions==4.1` (11 Apr 2025) | **Existing-install audit only, and a development dependency at that.** MIT; Production/Stable, but classifiers stop at Django 5.2 and there has been no release in over a year, so 6.0 support is undeclared. Its `show_urls` is a convenient inventory command where it is already present; the equivalent recursion over `get_resolver().url_patterns` needs no dependency, and Django 6.2's built-in `listurls` supersedes both. Never ship it in a production requirements file — it also carries `shell_plus`, `runserver_plus`, and other development-only commands. |

| Candidate | Disposition and safer direction |
|---|---|
| `djangorestframework-bulk==0.2.1` | **Reject.** Last released April 2015 and unmaintained for over a decade. Beyond the supply-chain finding, its bulk update path returns no object, so `check_object_permissions` never runs — a bulk route built on it authorizes nothing per record. Where it is installed, treat every route it serves as an unauthorized write path until proven otherwise. |
| `drf-extensions==0.8.0` | **Reject for new use; existing-install audit only.** BSD; classifiers stop at Django 5.2 and it declares no `requires_python`. Its bulk operations run as queryset-level `update()`/`delete()`, which by design bypass serializer `save`/`delete` and every per-object check. If it is present, audit each bulk route against `api-drf-specific.md`, "Bulk endpoints"; its caching and nested-router features are a separate question. |
| Bulk endpoints generally | **Prefer hand-written over packaged.** A bulk route is a per-object authorization problem, and the packaged mixins exist precisely to skip the per-object path. Loading the set from a requester-scoped queryset, confirming the returned count matches the requested ids, and wrapping the write in a transaction is a short amount of code that no dependency currently gets right. |

## Concurrency, idempotency, and regular expressions

Read with `a10-exceptional-conditions.md`.

This is the area where the built-ins win most clearly. `transaction.atomic()`,
`select_for_update()`, `F()`, `UniqueConstraint`, `CheckConstraint`,
`ExclusionConstraint`, and `transaction.on_commit()` cover the whole in-scope
surface. The idempotency design is one model with one unique constraint. No
package below beats them on merit for the core controls. The two conditional
entries are for the narrow cases the built-ins genuinely do not reach.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Linear-time regular expressions | `google-re2==1.1.20251105` (5 Nov 2025) | **Conditional, and only where untrusted input must reach a genuinely dangerous pattern.** BSD; `requires_python ~=3.9`; published by the RE2 authors under Google's PyPI organization and tracking the Google-maintained C++ engine, which guarantees match time linear in the length of the input — the property CPython's `re` cannot offer at any version. It is not a drop-in: backreferences and look-around are unsupported by design, so treat it as a targeted replacement for one pattern rather than a project-wide swap. Nine months since the last release, which tracks the upstream engine's own cadence rather than neglect, but re-check at adoption. Cap input length first; that control costs nothing. |
| Declarative state machines | `django-fsm-2==4.2.4` (16 Mar 2026) | **Conditional.** MIT; Python >=3.10; maintained under `django-commons` and declaring Django 4.2 through 6.0. It makes transitions and their guards readable, but it does not make them concurrency-safe: the guard is an in-memory check followed by `save()`, with no row lock, so a conditional `.update()` or a `select_for_update()` read is still required underneath it. Adopt only where a model already carries enough transitions for the declaration to earn its keep. |

| Candidate | Disposition and safer direction |
|---|---|
| `django-fsm==3.0.1` (7 Oct 2025) | **Reject for new use.** MIT, but PyPI classifies it `Development Status :: 7 - Inactive`, its Django classifiers stop at 5.2, and its own README states the 3.0 line was renamed `viewflow.fsm` with an API that does not work with the previous one. An existing install is therefore pinned to a renamed project: audit the transitions against the concurrency rules in A10 and plan a move to `django-fsm-2` or to plain fields with conditional updates. |
| `re2` (PyPI) | **Reject.** The name resolves to `pyre2 0.2.24`, last released February 2019 by third-party authors. Use `google-re2` above. |
| `regex` (PyPI) | **Reject as a ReDoS control.** Actively maintained and a capable `re` superset, but still a backtracking engine with no linear-time guarantee, so adopting it does not close the weakness it is often suggested for. |
| `django-idempotency-key==1.3.0` (2 May 2023) | **Reject for new use.** MIT, but three years without a release and Django classifiers stopping at 4.2, so support for a 5.2/6.0 baseline is undeclared. The design is a model, a unique constraint, and a short view helper; own it rather than depending on it. |
| `djangorestframework-idempotency-key==1.0.3` (29 Jul 2024) | **Reject for new use.** MIT, no Django version classifiers at all, and `requires_python >=3.6`. Same conclusion as above. |
| Redis distributed-lock packages, as a correctness primitive | **Reject on design rather than on maintenance.** Redlock and single-instance `SET NX PX` provide no fencing token for the protected resource to check, so a lock holder that stalls cannot be excluded; single-instance Redis adds asynchronous-replication failover on top. This disposition does not depend on any individual package's release cadence and does not change if one is refreshed. Acceptable for best-effort de-duplication where a rare double execution is only wasteful — never where correctness depends on it. |
| Transaction-isolation helpers | **Out of scope here; not tiered.** Packages that add isolation levels or retry loops to `atomic()` are a data-layer configuration decision, not a concurrency-bug fix. Vet them against `data-layer-and-database.md` if raising isolation is deliberately on the table. |

## Integrity, webhooks, and deserialization

Read with `a08-integrity-and-deserialization.md`.

This file recommends nothing here, and that is the finding. A conformant
inbound webhook verifier is `hmac.new`, `hmac.compare_digest`, and a model with
a unique constraint. That is standard library and ORM, perhaps thirty lines,
and fully reviewable. A dependency that computes one HMAC widens the
supply-chain surface this skill exists to shrink. It does so on the one route
that is unauthenticated by design. The rule for this area: **verify inbound
with the standard library; take a package only for the outbound interop
problem, if at all.**

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Outbound webhook signing to a published spec | `standardwebhooks==1.1.0` (21 Jul 2026) | **Conditional, and only for outbound signing.** MIT; `requires_python >=3.9`; classifiers through Python 3.14; no declared install requirements, which is the reason it clears the gate at all. Justified only where you are publishing webhooks and want consumers to verify against a documented spec rather than a bespoke scheme — that interop is the whole value, and it is real. It is not justified for verifying inbound webhooks: implementing the same construction over `hmac` is a few lines and removes the dependency. Exit plan is to inline the construction, which the spec fully documents. |
| YAML parsing | `PyYAML==6.0.3` (25 Sep 2025) | **Conditional, and the condition is the call site, not the version.** MIT; `requires_python >=3.8`; Production/Stable with classifiers through Python 3.14; maintained. The package is not the risk — its default API is. `yaml.load` with the default loader, `FullLoader`, or `UnsafeLoader`, plus `yaml.unsafe_load` and `yaml.full_load`, construct arbitrary Python objects and are CWE-502 on any input that crossed a trust boundary. Accept an install only with `yaml.safe_load`/`SafeLoader` at every call site, and prefer JSON where the format is yours to choose. Note it is also what makes Django's `yaml` fixture serializer available. |

| Candidate | Disposition and safer direction |
|---|---|
| `svix==1.99.1` (23 Jul 2026) | **Reject for new use as a verification dependency.** MIT and actively released, so this is not a maintenance call. It is a vendor API client whose verifier is incidental, and it pulls `httpx`, `pydantic>=2.10`, `attrs`, `python-dateutil`, `deprecated`, and `standardwebhooks` transitively — six packages to compute one HMAC. Adopt it only if you are already a Svix customer using the API client for its own sake; never add it to a project solely to verify an inbound signature. |
| Vendor SDKs as inbound webhook verifiers, generally | **Do not add one for verification alone.** A provider SDK you already run for its API is fine to verify with — Stripe's library is the ordinary example, and it removes a class of scheme-transcription bugs. Installing an SDK you otherwise have no use for, to check a signature, fails the gate on transitive cost with no control the standard library lacks. |
| Celery, and message brokers generally | **Out of scope here; not tiered.** Celery is infrastructure a project already runs, not a security control being selected, so it does not take a disposition in this index. Audit its configuration against A08 — `accept_content`, the result backend, and who can reach the broker — rather than treating its presence as a package decision. `django-celery-beat` is tiered above for the narrower job of running retention. On the 6.0 line the built-in-first question now has to be asked, and the answer is narrower than it looks: `django.tasks` standardizes the task *interface*, but Django 6.0.7 ships only the immediate and dummy backends and neither defers or schedules, so the built-in is the first option for declaring a task and is not yet a replacement for a broker, a worker, or `django-celery-beat`. A durable backend is still third-party on that line. Audit it against A08, "Django's built-in tasks framework". |

## Cryptographic primitives and password hashing

The defaults in this section were checked against the projects' own source on
**7 Aug 2026**, and above all the Argon2 parameters below. Versions and
classifiers carry the index date above. Read with
`a04-cryptographic-failures.md`.

This area is mostly two dependencies and a lot of parameters. The standard
library covers randomness and constant-time comparison outright, because
`secrets` and `hmac.compare_digest` need no package. `django.core.signing`
covers signed values. What genuinely needs a dependency is the Argon2
implementation behind Django's hasher, and the primitives behind an encrypted
column.

| Concern | Choice and version | Disposition and review notes |
|---|---|---|
| Password hashing | `argon2-cffi==25.1.0` | **Recommend.** MIT; `requires_python >=3.8`; maintained; it is what `pip install "django[argon2]"` pulls in and what `Argon2PasswordHasher` requires. Note that Django does **not** inherit this library's defaults: `argon2-cffi`'s own `PasswordHasher` is `time_cost=3`, `memory_cost=65536`, `parallelism=4` (the RFC 9106 SECOND profile, exposed as `argon2.profiles.RFC_9106_LOW_MEMORY`), while Django hard-codes `time_cost=2`, `memory_cost=102400`, `parallelism=8` on its own class. Neither tracks the other, so read the numbers off whichever is actually in the hash path, and benchmark rather than accept either. `check_needs_rehash()` is for non-Django callers; Django's `must_update()` already covers upgrade-on-login. |
| Encryption primitives | `cryptography==50.0.0`; 48.x contains the cited fixes (advisories checked 10 Aug 2026) | **Recommend as the base, not as a field library; require the 48.x line or later.** PyCA-maintained, dual Apache-2.0/BSD, healthy cadence; also listed under "Data layer and database" for the storage side. These advisory fixes are not a formality: three 2026 advisories are fixed in 48.x — CVE-2026-39892, a buffer overflow reached by passing a non-contiguous buffer; CVE-2026-34073, name constraints not applied when a certificate carries a wildcard DNS SAN, which is a verification failure rather than a crash; and CVE-2026-26007, a private-key leak on the binary elliptic curves, whose remediation also deprecates the SECT curves, so a project still using one has a migration in front of it rather than only an upgrade. An install below 48.x is a finding on its own weight even though the recommended pin is well above it. `Fernet` is AES-128-CBC plus HMAC-SHA256 and embeds the encryption time in the token as plaintext; `MultiFernet` supplies key versioning and `rotate()`; `AESGCM` and `ChaCha20Poly1305` supply single-pass AEAD where the Fernet timestamp or the CBC construction is unwanted. |
| Packaged field encryption, the one current option | `django-fernet-encrypted-fields==0.4.0` (14 Apr 2026) | **Conditional, and the condition is key custody.** MIT under Jazzband, `requires_python >=3.10`, released Apr 2026, and its own test matrix runs Django 3.2 through 6.0 — which makes it the only member of this category that is not simply abandoned. Two things stop it short of a recommendation. Its PyPI classifiers are empty, so it *declares* no supported Django version and compatibility has to be verified in CI rather than read off the metadata. More importantly, it derives the Fernet key with PBKDF2-HMAC-SHA256 from Django's `SECRET_KEY` plus a `SALT_KEY` setting, so the signing key and the data-encryption key are the same secret: a `SECRET_KEY` rotation becomes a data re-encryption and a `SECRET_KEY` leak becomes a decryption-key leak. Acceptable where the data is low-sensitivity and that coupling is understood and written down; for anything worth a KMS, hold the key independently and build on `cryptography` directly. |

| Candidate | Disposition and safer direction |
|---|---|
| Cloud KMS SDKs — `boto3`, `google-cloud-kms`, `azure-keyvault-keys` | **Patterns, not vetting-gate entries**, on the same basis as the workload-identity row above. These are the platform SDKs a project already runs, not security packages being selected against alternatives. Audit how the backend wraps and unwraps a data key and whether every unwrap is attributable; do not tier the cloud provider. |
| CipherSweet | **Out of scope for a Python backend.** The reference implementations are PHP and JavaScript, so it is not an option here. It remains a useful published description of the blind-index construction, which `data-layer-and-database.md` implements directly over `hmac`. |
| Post-quantum libraries in application code | **Do not adopt this cycle.** FIPS 203/204/205 are finalized and hybrid key exchange is real, but it belongs at the TLS terminator, not in Django. There is no application-layer control here worth a dependency yet; the in-scope action is the harvest-now-decrypt-later inventory in `a04-cryptographic-failures.md`. |

## Runtime, proxy trust, and operational endpoints

Read with `deployment-and-runtime.md`.

This file recommends nothing here, for the same reason as the webhook section
above: both controls in scope are already built in. A correct read of the
client IP is a hop count and a list index. DRF exposes it as `NUM_PROXIES`, and
outside DRF it is the few lines in `deployment-and-runtime.md`, "Reading the
client IP". Container posture is a Dockerfile, not a dependency. This file
lists the packages below for one reason. They are the ones already installed
when a review finds a spoofable throttle key or a SQL console that answers on a
production host.

| Candidate | Disposition and safer direction |
|---|---|
| `django-ipware==7.0.1` (19 Apr 2024), with `python-ipware==3.0.0` (same date) | **Reject for new use.** MIT, and the design is sound — `proxy_count` and `proxy_trusted_ips` implement exactly the right rule. It fails the gate on maintenance and declared compatibility: more than two years without a release, no Django version classifiers at all, and Python classifiers stopping at 3.12 while Django 6.0 already requires 3.12 or later and 6.1 supports 3.14. Its own README states that it is not a defense against address spoofing on its own and must complement a correctly configured proxy — so it never removes the work of knowing your topology, which is the only hard part. Set DRF's `NUM_PROXIES`, or write the handful of lines directly. Neither adds a dependency to the code path that decides who gets rate-limited and who appears in the audit log. |
| `django-debug-toolbar==7.0.0` | **Reject for production; development dependency only.** This is not a maintenance call — BSD-3-Clause, Python >=3.10, and it declares Django 5.2 and 6.0. It renders SQL, settings, and request internals by design, and CVE-2021-30459 (CVSS 9.8, fixed in 1.11.1, 2.2.1, and 3.2.1) allowed SQL execution through the SQL panel's own form. Keep it out of the production requirements file entirely, so a mistaken `DEBUG = True` raises `ImportError` rather than publishing a console. An install in a production image is a finding on its own weight. |
| `django-silk==5.5.0` (8 Mar 2026) | **Reject for production; development dependency only.** MIT; Python >=3.10; declares Django 4.2 through 6.0 and is actively maintained. The disposition is about where it runs, not whether it is cared for: it publishes a request and SQL profiling UI, and `SILKY_MAX_REQUEST_BODY_SIZE` defaults to `-1`, so it records every request and response body without limit. On a production database that is an unscoped copy of personal data as well as a disclosure surface — see `data-lifecycle-and-privacy.md`. |
| `django-extensions` | **Existing disposition above stands** — development-only, existing-install audit. Restated here for one reason: it carries `runserver_plus`, and therefore the Werkzeug interactive debugger, which is arbitrary code execution by design. That is the most severe item in this table and it usually arrives as a convenience nobody chose deliberately. |
| Metrics and health-check exporters | **Not tiered; audit the exposure rather than the package.** `django-prometheus` and its equivalents are observability infrastructure a project already runs, not a security control being selected against alternatives. The review questions are whether the endpoint is authenticated or bound to an internal interface, and what a health payload discloses about versions and dependency reachability. |

## Use in a review

This index supplies the disposition. You still write the finding against the
project in front of you. Its Python, Django, and DRF versions are the ones that
decide whether an entry applies. Work through it in the order below.

## Review checklist

- [ ] The tier was read as a disposition rather than a score. **recommend** is
      the default choice for this baseline. **conditional** names a condition
      that has to hold in the target project before the choice is sound.
      **existing-install audit only** means audit what is installed, and do not
      newly adopt it. **reject for new use** means the entry is a finding to
      write up.
- [ ] The installed version and the actual configuration were reported, not
      merely the package name.
- [ ] The version recorded here was checked against the versions the project
      itself declares: its Python, its Django, and its DRF. A tier is granted
      against this file's baseline, not against that project.
- [ ] Check the installed distribution against the applicable advisory and any documented vendor backport.
      Record declared compatibility, deployed use and evidence of impact separately.
- [ ] Secure defaults were traced in the target project rather than assumed:
      adapters, pipelines, middleware order, proxy trust, token persistence,
      callbacks, and failure behavior.
- [ ] A re-vet was triggered where one is due. The triggers are a framework or
      Python upgrade, a relevant advisory, and an ownership change. They also
      include a long release gap, or a change in the package's
      security-sensitive defaults.
- [ ] Every claim taken from this file was read against the date stated above
      it. A date records when somebody checked the entry, and it guarantees
      nothing about today. An entry older than the package's own release
      cadence is re-checked before it is quoted in a finding.
