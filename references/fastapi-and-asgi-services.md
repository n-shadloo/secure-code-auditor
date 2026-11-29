# FastAPI, Starlette, Pydantic v2, and SQLAlchemy 2.0 Services

Covers FastAPI and Starlette ASGI services deployed beside Django or standalone.
Covers Starlette CVEs, Pydantic v2 schemas, SQLAlchemy 2.0 queries, and event-loop safety.

This file owns **FastAPI, Starlette, Pydantic v2, and SQLAlchemy 2.0 application patterns**. It does not own Django/DRF serializers or viewsets (`api-drf-specific.md`), GraphQL/gRPC (`graphql-and-alternative-api-surfaces.md`), or WSGI/ASGI server process tuning (`deployment-and-runtime.md`).

Maps primarily to CWE-306, CWE-862, CWE-288, CWE-89, CWE-209, CWE-915, and CWE-400. Relevant categories include A01:2025, A05:2025, A06:2025, and API1–API5:2023.

## Contents
- [Principle](#principle)
- [2026 Starlette advisories (`CVE-2026-48710` and `CVE-2026-48817`)](#2026-starlette-advisories-cve-2026-48710-and-cve-2026-48817)
- [Router authentication and object ownership](#router-authentication-and-object-ownership)
- [Pydantic v2 mass assignment and validation leaks](#pydantic-v2-mass-assignment-and-validation-leaks)
- [SQLAlchemy 2.0 query safety](#sqlalchemy-20-query-safety)
- [ASGI event-loop freezes, BackgroundTasks, and OpenAPI exposure](#asgi-event-loop-freezes-backgroundtasks-and-openapi-exposure)
- [Route enumeration for audit suites](#route-enumeration-for-audit-suites)
- [Review checklist](#review-checklist)

## Principle

A FastAPI service mounted beside Django inherits none of Django's authentication, CSRF, permission, or input-limit middleware. Every route is public by default until a router or handler dependency enforces identity and object scope.

## 2026 Starlette advisories (`CVE-2026-48710` and `CVE-2026-48817`)

Verify locked Starlette versions even when Starlette enters solely as a transitive FastAPI dependency:

- **`CVE-2026-48710` (`Starlette < 1.0.1`, May 2026):** Crafting `/` `?`, or `#` inside the `Host` header corrupted `request.url.path` seen by middleware while the router dispatched the protected endpoint. Upgrade to Starlette `>= 1.0.1`. Validate `Host` headers at the proxy, and inspect raw `request.scope["path"]` in authorization middleware.
- **`CVE-2026-48817` (`Starlette <= 1.0.1`):** `HTTPEndpoint` lowercased incoming HTTP methods and dispatched via `getattr()` without verb allowlists. Upgrade to Starlette `1.1.0` or later. Pin `methods=` on every route, and inspect `HTTPEndpoint` subclasses for callable helper attributes.

```python
# Wrong: middleware inspects request.url.path (vulnerable to Host injection on < 1.0.1)
@app.middleware("http")
async def guard(request: Request, call_next):
    if request.url.path.startswith("/admin"):
        require_admin(request)
    return await call_next(request)
```

```python
# Correct: inspect normalized ASGI scope path plus router/route Security dependencies
@app.middleware("http")
async def guard(request: Request, call_next):
    raw_path = request.scope.get("path", "")
    if raw_path.startswith("/admin"):
        require_admin(request)
    return await call_next(request)
```

## Router authentication and object ownership

`OAuth2PasswordBearer` extracts a bearer header string; it validates no JWT signature, expiry, issuer, audience, or tenant permission.

```python
# Wrong: OAuth2PasswordBearer alone trusts any syntactically present token string
oauth2 = OAuth2PasswordBearer(tokenUrl="token")

@app.get("/invoices/{invoice_id}")
def read_invoice(invoice_id: int, token: str = Depends(oauth2), db=Depends(get_db)):
    return db.get(Invoice, invoice_id)  # unverified token + unscoped IDOR
```

```python
# Correct: router-wide deny-by-default dependency, explicit Security scopes, and tenant predicate
router = APIRouter(dependencies=[Depends(require_verified_user)])

@router.get("/invoices/{invoice_id}", response_model=InvoiceOut)
def read_invoice(
    invoice_id: int,
    user: User = Security(require_verified_user, scopes=["invoices:read"]),
    db: Session = Depends(get_db),
):
    stmt = select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id)
    invoice = db.scalar(stmt)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Not found")
    return invoice
```

Apply five rules on every router:

1. Attach `dependencies=[Depends(require_verified_user)]` at `APIRouter(...)` or `include_router(...)` level so no new route starts public.
2. Put public endpoints on a separate router with an explicit public marker so audits distinguish intent from omission.
3. Verify `Request` dependencies order rate limits *after* authentication so limits key on the principal, not only IP.
4. Use `Security(..., scopes=[...])` for operation-level scopes and enforce `WHERE owner_id = :user_id` or `tenant_id = :tenant_id` in queries or dependencies.
5. Add explicit CSRF protection on any FastAPI route reading session or JWT cookies, because FastAPI has no built-in CSRF middleware (`strict_content_type` is not CSRF protection).

**Write-time.** Attach `Depends` or `Security` authentication on every new `APIRouter`. Validate token `aud`, `iss`, and `exp` inside the dependency (`service-identity-and-secrets.md`). Scope every SQLAlchemy `select`, `update`, and `delete` to the verified principal.

## Pydantic v2 mass assignment and validation leaks

Pydantic v2 silently drops unknown fields (`extra="ignore"` default) and coerces scalar types (`"123"` -> `123`, `"true"` -> `True`) unless configured strictly:

- Set `model_config = ConfigDict(extra="forbid")` on sensitive write schemas so unexpected client keys (`role`, `tenant_id`, `is_admin`) fail loudly rather than slipping through downstream dict merges (`CWE-915`).
- Use `StrictInt`, `StrictBool`, or `StrictStr` on security-sensitive decisions and authorization flags where implicit coercion changes comparisons.
- Always declare `response_model=` (an explicit allow-list output schema) on every route so internal ORM or dictionary columns never leak (`CWE-213`).
- Replace FastAPI's default `RequestValidationError` handler in production: by default it echoes every submitted `input` value inside HTTP `422` bodies, leaking secrets or tokens (`CWE-209`).

```python
from pydantic import BaseModel, ConfigDict, StrictBool

class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mfa_required: StrictBool
    session_ttl_minutes: int
```

## SQLAlchemy 2.0 query safety

Flag any query construction that interpolates client input outside bind parameters (`CWE-89`):

- Prohibit `sqlalchemy.text(f"...")`, `%` formatting, `.format()`, or `+` concatenation; pass `:param` placeholders with `.params(...)` or `session.execute(stmt, {"val": v})`.
- Allow-list dynamic `ORDER BY`, filter column names, and direction tokens against an explicit Python dict mapping safe keys to ORM column objects (`SORT_MAP[sort_key].asc()`). Never pass user strings to `text()` for sorting.
- Pair dynamic bulk updates (`update(Model).where(...)`) with mandatory tenant/owner predicates so batch endpoints enforce object ownership.

## ASGI event-loop freezes, BackgroundTasks, and OpenAPI exposure

- **Never block the event loop in `async def` handlers (`CWE-400`):** Blocking DB drivers, sync HTTP calls, heavy CPU work, or disk I/O freeze all requests. Define blocking endpoints with `def` (runs in threads) or use async drivers with bounded pools.
- **Keep durable or heavy jobs off `BackgroundTasks`:** `BackgroundTasks` runs in-process without retries, durable storage, or resource isolation. Use Celery, Dramatiq, or `django.tasks` for side effects and heavy jobs (`a08-integrity-and-deserialization.md`).
- **Disable public API docs on private APIs:** Set `openapi_url=None`, `docs_url=None`, and `redoc_url=None` on `FastAPI(...)` unless documentation is intentionally public.
- **Sanitize rich HTML with `nh3`:** Use Rust-backed `nh3.clean()` instead of deprecated `bleach`.

## Route enumeration for audit suites

A DRF URLconf audit misses FastAPI routes. Enumerate `app.routes` in an automated test. Assert that each endpoint carries an auth dependency or an explicit public marker.

## Review checklist

- [ ] `Starlette` lockfile version closes `CVE-2026-48710` (`>= 1.0.1`) and `CVE-2026-48817` (`1.1.0+` or patched release); middleware reads ASGI `scope["path"]` rather than `request.url.path`.
- [ ] Every router or route declares a real authenticating `Depends`/`Security` dependency that validates signature, issuer, audience, and expiry (never raw `OAuth2PasswordBearer` alone).
- [ ] Every detail read/write query scopes SQLAlchemy `WHERE` clauses to the verified owner or tenant.
- [ ] Sensitive Pydantic v2 write models configure `ConfigDict(extra="forbid")` and `Strict*` types; routes declare `response_model=`; custom `RequestValidationError` handler omits echoed `input` values.
- [ ] Zero `sqlalchemy.text()` f-strings or unmapped dynamic `ORDER BY` strings exist.
- [ ] No synchronous blocking I/O or CPU work runs inside `async def` routes; `docs_url`/`openapi_url`/`redoc_url` are `None` on private production services.
- [ ] Cookie-authenticated FastAPI endpoints enforce explicit CSRF checks.
