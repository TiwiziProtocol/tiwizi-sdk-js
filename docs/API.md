# SDK Public API Reference — @volunteer-protocol/sdk (experimental, synthetic data only)

All exports are ESM, Node 24+, `module: NodeNext`. No `any` in public signatures (see `packages/sdk/dist/index.d.ts`).

## Core re-exports

```ts
import type {
  Contribution,
  Credential,
  VerificationResult,
  ValidationIssue,
} from "@volunteer-protocol/sdk";
import {
  validateSemantics,
  createCoreValidator,
} from "@volunteer-protocol/sdk";
```

## Issuer

```ts
import { createIssuer, issueCredential, exportCredential, requestCorrection, publishRevocation } from "@volunteer-protocol/sdk";
import { createKeyHistory, createSqliteIssuanceStore, createSqlitePublicationStore } from "@volunteer-protocol/sdk";

createIssuer(config: IssuerConfig): CredentialIssuer
  config: { store: IssuanceStore, signer: Signer, schema: object, statusListCredential: string, keyHistory: KeyHistory, tenantId?: string, publisher: PublicationStore, documentLoader: DocumentResolver, maxAgeMs: number }
  throws SdkError("ISSUER_CONFIGURATION_REQUIRED" | "KEY_HISTORY_REQUIRED") if missing or not lifecycle-aware

issueCredential(issuer: CredentialIssuer, request: IssuanceRequest, statusDocument: unknown): Promise<{ credentialId: string; statusIndex: string|number }>
exportCredential(store: IssuanceStore, request: IssuanceRequest, credentialId: string, statusDocument: unknown): Promise<string> // JSON string
requestCorrection(issuer: CredentialIssuer, request: IssuanceRequest, oldCredentialId: string): Promise<{ credentialId: string; statusIndex: string|number }>
publishRevocation(issuer: CredentialIssuer, request: IssuanceRequest, oldCredentialId: string): Promise<void>
```

`IssuanceRequest` and `Signer` are strongly typed; `store` is opaque `IssuanceStore`, not `DatabaseSync`.

## Verifier

```ts
import { verifyCredentialWrapper } from "@volunteer-protocol/sdk";
verifyCredentialWrapper(options: VerifyOptions & VerifierConfig): Promise<VerificationResult>
// VerifyOptions: { credential, statusDocument, documentLoader, validateShape?, now?, authorizationPolicy? }
// VerifierConfig: { schema, statusPolicy: { maxAgeMs }, documentLoader, keyHistory?, tenantId? }
// Returns: { proof: Outcome, issuerAuthorization: Outcome, status: "active"|"revoked"|"unknown", issuerTrust: Outcome, presenterIdentity: Outcome, claimAccuracy: Outcome, issues: ValidationIssue[] }
// No `verified: boolean`; each outcome separate. Missing evidence in historical mode → issuerAuthorization: "unknown" (fail-closed).
```

## Resolvers

```ts
import { createOfflineResolver, createHttpsResolver } from "@volunteer-protocol/sdk";
createOfflineResolver(config: { pinnedDocuments: Map<string,unknown>, maxBytes?: number, maxDocuments?: number }): DocumentResolver
createHttpsResolver(config: { enabled: true, allowedUrls: string[], allowedOrigins: string[], pinnedDocuments: Map<string,unknown>, maxBytes?: number, maxCacheEntries?: number }): Promise<DocumentResolver>
// throws SdkError("HTTPS_RESOLUTION_DISABLED") if enabled !== true
// offline is default; HTTPS requires exact allowlists (Sets internally), pinned contexts, rejects unknown URLs with RESOLUTION_DENIED
```

## Key History & Evidence

```ts
import { createKeyHistory, createEvidenceAuthority } from "@volunteer-protocol/sdk";
createKeyHistory(config: { path: string, tenantId: string, issuer: string, authorize: (actor:unknown)=>boolean }): KeyHistory
  // Hash-chained, IMMUTABLE_HISTORY, HISTORY_ROLLBACK detection; checkpointValue() for backup
createEvidenceAuthority(config: { path: string, authorityId: string, privateKey: KeyObject, history: KeyHistory, documentLoader: DocumentResolver, maxAgeMs?: number }): EvidenceAuthority
  // Synthetic local JWS EdDSA; privateKey must differ from issuer keys (isIndependentEvidenceAnchor)
```

## Stores

```ts
import { createSqliteIssuanceStore, createSqlitePublicationStore, createSqliteStatusStore } from "@volunteer-protocol/sdk";
createSqliteIssuanceStore(path: string, authorize: (req:IssuanceRequest)=>boolean, security: IssuerConfig): IssuanceStore // BEGIN IMMEDIATE, OVERLAP/IDEMPOTENCY_CONFLICT
createSqlitePublicationStore(path: string): PublicationStore // compareAndSwap atomic
createSqliteStatusStore(path: string): StatusStore // bounded LRU, rollback/equivocation detection
```

All stores hide `#db` private field.

## Adapters

```ts
interface IssuanceStore {
  reserve(
    req: IssuanceRequest,
  ): Promise<"reserved" | "duplicate" | "unauthorized">;
}
interface PublicationStore {
  compareAndSwap(
    id: string,
    expected: unknown | null,
    next: unknown,
  ): Promise<void>;
  read(id: string): Promise<unknown | null>;
  close(): void;
}
interface StatusStore {
  close(): void;
}
interface EvidenceAuthority {
  attest(credential: Credential): Promise<unknown>;
  getEvidence(credential: Credential): unknown | undefined;
  close(): void;
}
interface Signer {
  id: string;
  sign(options: { data: Uint8Array }): Promise<Uint8Array>;
}
interface DocumentResolver {
  (url: string): Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }>;
}
```

SQLite is a replaceable Node.js reference adapter (see `docs/sdk/STORAGE_ADAPTER_GUIDE.md`). Browser support not claimed.

## Errors

```ts
class SdkError extends Error {
  code: string;
  name: "SdkError";
  message: string;
} // message is `${code}: ${details}`
```

Typed codes: `ISSUER_CONFIGURATION_REQUIRED`, `KEY_HISTORY_REQUIRED`, `HTTPS_RESOLUTION_DISABLED`, `STORE_INVALID`, etc. All throw, never return `verified:true` on missing evidence.

## Compile-time test

`consumer.test.ts` in `/tmp/volunteer-consumer-test` imports `createIssuer` and `IssuanceRequest` and type-checks with `tsc --noEmit` (`module NodeNext`).
