# Next.js and React Server Components BFF Boundary

Covers Backend-for-Frontend (BFF) security when Next.js App Router or React Server Components sit in front of a Django, DRF, or FastAPI backend.

This file owns **the Next.js/RSC BFF trust boundary and unsigned BFF-to-backend identity risks**. It does not own browser DOM/XSS mechanics (`ASVS v5.0.0-3` permanent non-goal) or internal Django viewsets (`api-drf-specific.md`).

Maps primarily to CWE-863, CWE-502, CWE-287, CWE-290, and CWE-918. Relevant categories include A01:2025, A03:2025, A07:2025, and A08:2025.

## Contents
- [Principle](#principle)
- [CVE-2025-29927 middleware authorization bypass](#cve-2025-29927-middleware-authorization-bypass)
- [CVE-2025-55182 (React2Shell) RSC Flight deserialization RCE](#cve-2025-55182-react2shell-rsc-flight-deserialization-rce)
- [BFF-to-backend identity and egress boundaries](#bff-to-backend-identity-and-egress-boundaries)
- [Out of backend scope](#out-of-backend-scope)
- [Review checklist](#review-checklist)

## Principle

A Next.js BFF sits between the browser and Django. Never rely on edge `middleware.ts` as the sole auth gate. Sign user identity from BFF to Django, keep RSC deserializers patched, and bound egress.

## `CVE-2025-29927` middleware authorization bypass

In March 2025, **`CVE-2025-29927`** (`CVSS 3.1` `9.1`) hit self-hosted Next.js `11.1.4` below patched `12.3.5`, `13.5.9`, `14.2.25`, and `15.2.3`.
External callers skipped `middleware.ts` with a crafted `x-middleware-subrequest` header, bypassing auth and poisoning caches.

Apply three mandatory defenses regardless of Next.js patch level:

1. **Enforce independent auth in Server Actions, Route Handlers, and Django.** Treat Next.js middleware as UX routing only, never a security gate (`CWE-863`).
2. **Strip `x-middleware-subrequest` at the ingress proxy, CDN, or WAF** before requests reach Next.js.
3. **Verify lockfile floors** in `package-lock.json` (`next >= 12.3.5`, `13.5.9`, `14.2.25`, or `15.2.3`+ on active branches).

```typescript
// Wrong: relying solely on middleware.ts while Server Action trusts the call
'use server';
export async function deleteProject(projectId: string) {
  await fetch(`${DJANGO_URL}/projects/${projectId}/`, { method: 'DELETE' });
}
```

```typescript
// Correct: verify session and ownership inside the Server Action and forward user-bound token to Django
'use server';
export async function deleteProject(projectId: string) {
  const session = await requireVerifiedSession();
  return callBackendAsUser(session, `/projects/${encodeURIComponent(projectId)}/`, 'DELETE');
}
```

**Write-time.** Require session validation and authorization inside every Server Action and Route Handler alongside independent authorization in the upstream Django/FastAPI service.

## `CVE-2025-55182` (React2Shell) RSC Flight deserialization RCE

Disclosed 3 Dec 2025 (`CVSS 10.0`, CISA KEV; rejected Next.js duplicate `CVE-2025-66478`), **`CVE-2025-55182`** allowed pre-auth RCE across RSC `19.0.0`, `19.1.0`, `19.1.1`, and `19.2.0`.
It affected `react-server-dom-*`, Next.js `15.x`/`16.x` (`14.3.0-canary.77+`), and Vite/Waku/Parcel RSC plugins.
Active attacks exploited unsafe Flight deserialization (`__proto__`, `constructor` via `Next-Action` headers) before Server Action authorization ran (`CWE-502`).

Audit every RSC-enabled project for three requirements:

1. **Pin patched React and Next.js versions:** Confirm React `>= 19.0.1`, `>= 19.1.2`, or `>= 19.2.1` and patched Next.js release lines in lockfiles.
2. **Enforce strict outbound egress allowlists on BFF containers:** Exploits used tunnels to steal cloud metadata, `.aws/credentials`, and `.kube/config`. Allowlist only the API and IdP hosts.
3. **Mount no static cloud secrets or cluster configs inside BFF runtime containers.**

## BFF-to-backend identity and egress boundaries

When Next.js proxies requests or holds BFF cookies and forwards user context to Django or FastAPI (`CWE-290`, `CWE-345`):

- **Never accept unsigned identity headers (`X-User-Id`, `X-Tenant-Id`, `X-User-Role`)** on Django unless verified via signed assertions, mTLS client certificates (`service-identity-and-secrets.md`), or short-lived exchanged JWTs (`RFC 8693`).
- Validate every forwarded path parameter (`encodeURIComponent`, strict UUID/integer typing) to stop SSRF path traversal into unintended internal Django routes (`/admin/`, internal webhooks).
- Block direct internet traffic to Django and FastAPI when origin rules or cookie controls depend on the BFF proxy.

**Write-time.** Authenticate the BFF-to-Django call with a signed service token or audience-bound user token. Strip inbound identity headers at Django ingress.

## Out of backend scope

- Client-side React state, CSS, and browser XSS sanitization rules (`ASVS v5.0.0-3`).

## Review checklist

- [ ] `package-lock.json` or lockfiles clear `CVE-2025-29927` and `CVE-2025-55182` (React `19.0.1+`/`19.1.2+`/`19.2.1+` and patched Next.js).
- [ ] Ingress proxies strip `x-middleware-subrequest`; Next.js `middleware.ts` is never the sole authorization gate for Server Actions or API routes.
- [ ] Upstream Django/FastAPI endpoints reject requests lacking independent authentication and object-ownership checks.
- [ ] BFF-to-backend calls use signed tokens or mTLS rather than raw unsigned `X-User-Id`/`X-Tenant-Id` headers; BFF path assembly encodes dynamic segments.
- [ ] BFF containers enforce strict outbound egress restrictions and contain no cloud metadata access or `.aws`/`.kube` secrets.
