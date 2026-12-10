# Security Configuration Guide — SDK

## Trusted vs Untrusted

| Trusted (operator)                                                                                                                                                                              | Untrusted (caller)                                               |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `authorize` callback, `signer` (`key.signer()`), `KeyHistory`/`EvidenceAuthority` DB paths, `publisher.compareAndSwap`, `documentLoader` (pinned), `schema`, `statusListCredential`, checkpoint | `IssuanceRequest` fields, credential JSON, status document, URLs |

SDK enforces `createIssuer` requires `keyHistory.withActiveAsync` (lifecycle-aware); raw `DatabaseSync` (`#db`) is private.

## Fail-closed

- Unknown status ≠ active (`verifyCredentialWrapper` returns `status: "unknown"` on `STATUS_STALE`, `LIST_UNAVAILABLE`, `STATUS_ROLLBACK`, `INDEX_OR_SIZE_INVALID`, etc.).
- Historical mode without `evidence` → `issuerAuthorization: "unknown"` (SDK wrapper adds `STATUS_UNKNOWN` issue).
- No `verified: boolean`; must check `proof`, `issuerAuthorization`, `status` separately.

## Resolver

- Offline default: `createOfflineResolver` only serves `pinnedDocuments` (Map), rejects all else `RESOLUTION_DENIED`, bounds `maxBytes`/`maxDocuments`.
- HTTPS: `createHttpsResolver({ enabled: true, allowedUrls: Set, allowedOrigins: Set, documents: Map })` — exact URLs, rejects IP literals, non-default ports, user/pass, hash, private/mapped/link-local, validates every DNS answer as public (`isPublicAddress`), pins validated address into TLS, checks cert/hostname, rejects redirects/gzip, bounds `maxBytes`/`maxConcurrent`/`cacheTtlMs`.
- Test-only `rejectUnauthorized: false`/`lookup` overrides are internal to `https-transport.mjs`, not exposed.

## Key History

- `SqliteKeyHistory` hash-chained (`prev`/`digest`), detects `IMMUTABLE_HISTORY`/`HISTORY_ROLLBACK`; `checkpointValue()` for external backup.
- `LocalEvidenceAuthority` synthetic JWS EdDSA binds exact `JSON.stringify` digest, `tenant`/`issuer`/`method`/`keyDigest`/`purpose`/`authorizedFrom`/`observedAt`/`expiresAt`; `privateKey` must differ from issuer keys (`isIndependentEvidenceAnchor` raw 32-byte compare).
- Limitations: first-observation blind spot, backup+checkpoint restore both undetectable, exact-byte digest fragile, evidence expiry no renewal.

## Storage

- `SqliteIssuanceStore` transactional `BEGIN IMMEDIATE`, checks `OVERLAP` (same issuer/subject overlapping interval), `IDEMPOTENCY_CONFLICT`, `CORRECTION_CONFLICT`; `storeSignedDraft` `IMMUTABLE`.
- `SqliteStatusPublisher` `compareAndSwap` atomic; `SqliteStatusStore` bounded LRU, `observe` rejects `validFrom` rollback/equivocation.

See `INTERNAL_SECURITY_ASSESSMENT.md` (17 classes) and `SECURITY_REVIEW_CHECKLIST.md`.
