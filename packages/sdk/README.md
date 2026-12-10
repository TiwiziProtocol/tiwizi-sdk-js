# @volunteer-protocol/sdk — Experimental Synthetic SDK (Private, Node 24+)

> **Status:** Private, experimental, synthetic-only. No production issuance, no public trust, no W3C compliance claim. See `RELEASE_GATES.md` (Gates F/G/H/I BLOCKED).

Reuses the verified v0.1 Core Foundation (`@volunteer-protocol/core`, `issuer`, `verifier`) without duplicating cryptography. Offline resolver is default; HTTPS is explicitly enabled; no universal `verified` boolean.

## Installation

```bash
npm ci --ignore-scripts   # from repository root
npm run build             # tsc -b (package-local dist)
```

For isolated consumer (pack validation):

```bash
npm pack --workspace=@volunteer-protocol/sdk --pack-destination=/tmp
mkdir /tmp/consumer && cd /tmp/consumer
npm init -y
npm install /tmp/volunteer-protocol-sdk-0.1.0.tgz \
            /tmp/volunteer-protocol-core-0.1.0.tgz \
            /tmp/volunteer-protocol-issuer-0.1.0.tgz \
            /tmp/volunteer-protocol-verifier-0.1.0.tgz
```

Requires Node `>=24 <25` (see `.nvmrc`, `engines`). Uses `node:sqlite` (`DatabaseSync`), so Node 24 is mandatory.

## Local Testing

```bash
npm run build && npm test                 # 77 conformance tests
npm run demo:lifecycle                     # 16-stage integrated demo
npm run test:consumer                      # 17 SDK consumer tests via packed tarballs
npm run lint && npm run typecheck && npm run format:check
npm run license:check && npm run pack:check
npm audit --audit-level=high               # 0 high/critical
```

Consumer tests are committed in `consumer/consumer.test.mjs` (17 tests) and `consumer/consumer.test.ts` (compile-time); `scripts/consumer-test.sh` packs and installs them in a temporary directory.

## Public API Reference

### Errors

```ts
class SdkError extends Error {
  code: string;
  message: string;
}
```

All failures are `SdkError` with typed `code` (e.g. `ISSUER_CONFIGURATION_REQUIRED`, `KEY_HISTORY_REQUIRED`, `HTTPS_RESOLUTION_DISABLED`). Fail-closed: missing evidence never validates.

### Issuer

```ts
import {
  createIssuer,
  issueCredential,
  exportCredential,
  requestCorrection,
  publishRevocation,
} from "@volunteer-protocol/sdk";
import {
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
} from "@volunteer-protocol/sdk";

const history = createKeyHistory({ path, tenantId, issuer, authorize });
const store = createSqliteIssuanceStore(path, authorize, {
  schema,
  statusListCredential,
  keyHistory: history,
  tenantId,
  documentLoader,
  maxAgeMs,
});
const publisher = createSqlitePublicationStore(path);
const issuer = createIssuer({
  store,
  signer,
  schema,
  statusListCredential,
  keyHistory: history,
  tenantId,
  publisher,
  documentLoader,
  maxAgeMs,
});
const { credentialId } = await issueCredential(issuer, request, statusDocument);
const exported = await exportCredential(
  store,
  request,
  credentialId,
  statusDocument,
);
const { credentialId: newId } = await requestCorrection(
  issuer,
  newRequest,
  oldId,
);
await publishRevocation(issuer, newRequest, oldId);
```

- `createIssuer` requires `store`, `signer`, `schema`, `statusListCredential`, `keyHistory` (must have `withActiveAsync`), `publisher`, `documentLoader`, `maxAgeMs` — lifecycle-aware.
- `authorize` callback is trusted operator config; untrusted callers cannot select it (store is opaque `IssuanceStore`, not raw `DatabaseSync`).
- Raw `db` handles are private (`#db`) and not exposed via SDK types.

### Verifier

```ts
import {
  verifyCredentialWrapper,
  createOfflineResolver,
  createHttpsResolver,
} from "@volunteer-protocol/sdk";
const result: VerificationResult = await verifyCredentialWrapper({
  credential,
  statusDocument,
  documentLoader,
  schema,
  statusPolicy: { maxAgeMs: 3600000 },
  authorizationPolicy: {
    mode: "historical",
    history,
    tenantId,
    evidence,
    trustAnchor,
    maxAgeMs: 3600000,
  },
});
// result: { proof, issuerAuthorization, status, issuerTrust, presenterIdentity, claimAccuracy, issues }
// No `verified` boolean; check each outcome separately. `status` is "active" | "revoked" | "unknown" (unknown !== active).
```

- Missing `evidence` in historical mode fails closed (`issuerAuthorization: "unknown"`).
- No holder binding, selective disclosure, or accuracy inference.

### Resolvers

```ts
import {
  createOfflineResolver,
  createHttpsResolver,
} from "@volunteer-protocol/sdk";
// Offline is default — only pinned documents
const offline = createOfflineResolver({
  pinnedDocuments: new Map([
    [issuer, controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]),
});
await offline("https://evil.example"); // throws RESOLUTION_DENIED

// HTTPS is explicitly enabled — exact allowlists, Sets, pinned via `documents`
const httpsResolver = await createHttpsResolver({
  enabled: true,
  allowedUrls: ["https://issuer.example.org/org"],
  allowedOrigins: ["https://issuer.example.org"],
  pinnedDocuments: new Map([[issuer, controller]]),
});
```

- Offline default prevents SSRF/rebinding; HTTPS requires `enabled: true` and exact `allowedUrls`/`allowedOrigins` as `Set`s internally.
- Pinned contexts (`urn:volunteer-protocol:v0.1:context`) and controller documents must be supplied; unknown contexts throw `CONTEXT_NOT_PINNED`.
- Test-only CA/loopback overrides are internal (`https-transport.mjs`) and not exposed via `createHttpsResolver`.

### Key History & Evidence

```ts
import {
  createKeyHistory,
  createEvidenceAuthority,
} from "@volunteer-protocol/sdk";
import { generateKeyPairSync } from "node:crypto";
const history = createKeyHistory({
  path,
  tenantId,
  issuer,
  authorize: (a) => a === "admin",
});
await history.register("admin", "op1", pub);
history.activate("admin", "op2", pub.id);
history.rotate("admin", "opRot", oldId, newId);
history.compromise("admin", "opComp", id, new Date().toISOString());

const { privateKey } = generateKeyPairSync("ed25519");
const authority = createEvidenceAuthority({
  path,
  authorityId: "urn:synthetic:evidence-authority",
  privateKey,
  history,
  documentLoader,
});
const evidence = await authority.attest(credential); // JWS EdDSA, binds exact JSON.stringify digest, tenant, issuer, keyDigest, observedAt, expiresAt
```

- `SqliteKeyHistory` is hash-chained, detects `IMMUTABLE_HISTORY`/`HISTORY_ROLLBACK`; `checkpointValue()` for external backup.
- `LocalEvidenceAuthority` is synthetic local, not a public timestamp service; `privateKey` must differ from issuer keys (`isIndependentEvidenceAnchor`).

## Storage Adapter Guide

| Interface           | Synthetic Reference (Node)                                                                                                  | Browser/Test                                               |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `IssuanceStore`     | `createSqliteIssuanceStore(path, authorize, security)` — transactional, `BEGIN IMMEDIATE`, `OVERLAP`/`IDEMPOTENCY_CONFLICT` | `InMemoryIssuanceStore` (core, process-local, not durable) |
| `PublicationStore`  | `createSqlitePublicationStore(path)` — `compareAndSwap` atomic                                                              | In-memory mock (test)                                      |
| `StatusStore`       | `createSqliteStatusStore(path)` — bounded LRU, `observe` rejects rollback/equivocation                                      | In-memory                                                  |
| `KeyHistory`        | `createKeyHistory` — `SqliteKeyHistory` with `#db` private                                                                  | In-memory (future)                                         |
| `EvidenceAuthority` | `createEvidenceAuthority` — `LocalEvidenceAuthority`                                                                        | —                                                          |

All adapters are replaceable; SQLite is not a protocol dependency (see `docs/architecture/adapter.md`, `packages/verifier/src/index.ts:KeyHistory` interface). Do not claim browser support before actual browser tests (none yet).

```ts
// Custom adapter example
class MyStore implements IssuanceStore {
  async reserve(
    req: IssuanceRequest,
  ): Promise<"reserved" | "duplicate" | "unauthorized"> {
    /* ... */
  }
}
```

## Security Configuration Guide

- **Trusted operator config:** `authorize` callback, `signer` (`key.signer()` from `@digitalbazaar/ed25519-multikey`), `KeyHistory`, `EvidenceAuthority` private key, `publisher.compareAndSwap`, `documentLoader`, `schema`, `statusListCredential`, checkpoint.
- **Untrusted input:** `IssuanceRequest` fields (`issuer`, `subject`, `sourceVersion`, `contribution`), credential JSON, status document, URLs.
- **Fail-closed:** Unknown status ≠ active; missing evidence in historical mode → `issuerAuthorization: "unknown"`; unauthorized issuance → `"unauthorized"`; `OVERLAP` → review.
- **No raw DB:** SDK returns `KeyHistory`/`IssuanceStore` interfaces, not `DatabaseSync`; `#db` is private.
- **No test overrides:** `createHttpsResolver` does not expose `rejectUnauthorized`/`lookup` overrides; those are internal to `https-transport.mjs`.

See `INTERNAL_SECURITY_ASSESSMENT.md` (17 threat classes) and `SECURITY_REVIEW_CHECKLIST.md`.

## Limitations

- Synthetic-only, in-memory keys (`generateKeyPairSync("ed25519")`), `LocalEvidenceAuthority` local clock, `JSON.stringify` exact-byte digests (reordering invalidates).
- First-observation rollback blind spot; backup/restore both DB + checkpoint undetectable.
- Evidence expires (`maxAgeMs`, no renewal after retirement); legacy verification without `authorizationPolicy` uses current controller only.
- Vacab URNs `urn:volunteer-protocol:v0.1:*` provisional; no production namespace.
- `dist` `allowJs` declarations for `.mjs` are `any`-typed `.d.mts` where JSDoc missing (incrementally converting to TS).
- No browser, holder binding, selective disclosure, or W3C full conformance (see `STANDARDS_CONFORMANCE_REPORT.md`).
