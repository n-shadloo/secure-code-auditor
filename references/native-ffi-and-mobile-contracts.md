# Rust/PyO3 FFI Boundaries and Mobile-to-Backend API Contracts

Covers native extension memory safety (`unsafe` Rust and `pyo3::ffi`). Covers backend contracts exposed to mobile clients under OWASP Mobile Top 10 (2024) and MASVS 2.1.0.

This file owns **native FFI memory interfaces invoked from Python backends and backend API contracts relied on by iOS/Android clients**. It does not own pure-Python business logic (`a06-insecure-design.md`) or mobile device binary hardening (`MASVS-RESILIENCE`).

Maps primarily to CWE-416, CWE-787, CWE-122, CWE-252, CWE-798, and CWE-601. Relevant frameworks include the **2025 CWE Top 10 KEV Weaknesses**, **OWASP Mobile Top 10 (2024 Final Release: `M1`–`M10`)**, and **OWASP MASVS 2.1.0**.

## Contents
- [Principle](#principle)
- [Rust and PyO3 FFI memory-safety audit](#rust-and-pyo3-ffi-memory-safety-audit)
- [Mobile-to-backend API trust contracts](#mobile-to-backend-api-trust-contracts)
- [Out of backend scope](#out-of-backend-scope)
- [Review checklist](#review-checklist)

## Principle

Memory bugs (`CWE-416`, `CWE-787`, `CWE-122`) rank #2, #3, and #9 in the 2025 KEV Top 10. They enter Python backends via native Rust/C extensions and `pyo3::ffi`.
Mobile apps also run on untrusted devices. Treat every secret, check, or URL inside an APK or IPA as public and bypassable.

## Rust and PyO3 FFI memory-safety audit

Inspect every `unsafe { ... }` block and `pyo3::ffi` call in native Python extension crates:

1. **Encapsulate `unsafe` behind safe wrappers with `// SAFETY:` notes:** Document pointer validity, alignment, aliasing, and GIL bounds (`Python<'py>`). Reject public `unsafe` APIs lacking preconditions.
2. **Audit manual CPython reference counts (`pyo3::ffi`):** Mispaired `Py_INCREF`/`Py_DECREF` or borrowed-vs-stolen references on error paths cause use-after-free (`CWE-416`). Prefer PyO3 `Bound<'py, T>` and `Py<T>` over raw `*mut PyObject`.
3. **Check buffer bounds, null pointers, and error returns (`CWE-787`, `CWE-122`, `CWE-252`):** Check non-null pointers, slice bounds, and size math before `slice::from_raw_parts`. Propagate Python exceptions when C-API calls return `NULL` or `-1`.
4. **Enforce panic unwind boundaries across `extern "C"`:** Catch panics before crossing `extern "C"` (`std::panic::catch_unwind` or PyO3 `#[pyfunction]`). Unwinding across FFI invokes undefined behavior and crashes Python.
5. **Run C/Rust ABI layout tests:** Verify `std::mem::size_of`, `align_of`, and `#[repr(C)]` in CI tests whenever Rust mirrors C or CPython structs.

```rust
// Wrong: raw slice length unchecked and C pointer unverified; panic or OOB read crashes Python
#[no_mangle]
pub unsafe extern "C" fn parse_header(ptr: *const u8, len: usize) -> usize {
    let data = std::slice::from_raw_parts(ptr, len); // undefined if ptr is null or len > alloc
    do_parse(data) // panicking across extern "C" triggers UB
}
```

```rust
// Correct: explicit null check, bounded length, and panic boundary or safe PyO3 #[pyfunction]
#[pyfunction]
fn parse_header(data: &[u8]) -> PyResult<usize> {
    Ok(do_parse(data)?)
}
```

**Write-time.** Prefer PyO3 safe wrappers (`#[pyfunction]`, `Bound<'py, T>`) over `pyo3::ffi`, document every unavoidable `unsafe` invariant with `// SAFETY:`, and keep C-struct size/alignment assertions in CI tests.

## Mobile-to-backend API trust contracts

Apply **OWASP Mobile Top 10 (2024 Final Release)** and **MASVS 2.1.0** (`MASVS-AUTH`, `MASVS-NETWORK`, `MASVS-STORAGE`, `MASVS-CODE`) at the backend boundary:

| Mobile risk | Backend invariant to audit |
|---|---|
| `M1:2024` Improper Credential Usage | Assume any API key, HMAC signing secret, or OAuth `client_secret` shipped in mobile builds is public. Never treat client HMAC signatures, static app keys, or client-asserted device flags as authentication (`CWE-798`). |
| `M2:2024` Inadequate Supply Chain | Pin backend-validated app update/attestation endpoints separately and monitor abused third-party mobile SDK webhooks. |
| `M3:2024` Insecure AuthN/AuthZ | Require OAuth 2.0 Authorization Code + `PKCE` (`S256`) for native clients (`RFC 8252`); lock redirect URIs to exact verified Universal Links / App Links instead of wildcards or custom URL schemes hijacked across apps (`CWE-601`). Enforce all RBAC/ownership checks server-side. |
| `M4:2024` Insufficient Input/Output Validation | Enforce strict backend schema validation, depth caps, and escaping on all mobile payloads regardless of client-side form checks. |
| `M5:2024` Insecure Communication | Reject HTTP cleartext traffic via HTTPS-only listeners, redirects, and HSTS (`deployment-and-runtime.md`); never rely on TLS alone when client-side pinning can be bypassed via instrumentation. |
| `M6:2024`–`M10:2024` Privacy, Config, Storage, Crypto | Never embed PII in mobile push notification payloads delivered through untrusted push relays (`a09-logging-and-alerting.md`), never accept client-minted session tokens or cryptographic flags, and enforce per-account quotas on SMS OTP, payments, and LLM calls (`a06-insecure-design.md`). |

**Write-time.** Use Authorization Code + PKCE with verified Universal or App Links for mobile logins. Bind SMS, OTP, and AI endpoints to server-side quotas. Issue zero static secrets into mobile apps.

## Out of backend scope

- Auditing iOS/Android binary obfuscation, Keychain/Keystore APIs, or rooted/jailbroken device detection logic inside mobile client codebases (`MASVS-RESILIENCE`).

## Review checklist

- [ ] Every Rust `unsafe {}` block documents its memory/GIL preconditions with `// SAFETY:` and enforces non-null, bounds, and integer-overflow checks.
- [ ] Raw `pyo3::ffi` calls handle stolen/borrowed references safely, propagate Python errors, and forbid unwinding panics across `extern "C"`.
- [ ] Native struct layouts shared with C include automated `size_of`/`align_of` regression checks.
- [ ] Backend accepts zero static API secrets embedded in mobile binaries as authentication proof (`M1:2024`).
- [ ] Mobile OAuth/OIDC uses PKCE (`S256`) and exact verified HTTPS Universal/App Link redirects (`M3:2024`); push notifications omit secrets and sensitive PII.
- [ ] Cleartext HTTP is rejected (`M5:2024`) and SMS/OTP/monetized endpoints enforce atomic per-account quotas server-side.
