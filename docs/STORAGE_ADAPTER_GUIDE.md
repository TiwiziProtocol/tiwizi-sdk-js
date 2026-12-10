# Storage Adapter Guide — SDK

SQLite is a replaceable Node.js reference adapter, not a protocol dependency (see `docs/architecture/adapter.md`, `packages/core/src/index.ts:StatusResolver`, `packages/verifier/src/index.ts:KeyHistory`).

## Interfaces (documented in `packages/sdk/src/index.ts`)

```ts
interface IssuanceStore { reserve(req: IssuanceRequest): Promise<"reserved"|"duplicate"|"unauthorized"> }
interface PublicationStore { compareAndSwap(id:string, expected:unknown|null, next:unknown): Promise<void>; read(id:string): Promise<unknown|null>; close(): void }
interface StatusStore { close(): void }
interface EvidenceAuthority { attest(credential: Credential): Promise<unknown>; getEvidence(credential: Credential): unknown|undefined; close(): void }
interface KeyHistory { getKey(id:string): KeyAuthorizationRecord|undefined; listKeys(): PublicVerificationMethod[]; checkpointValue(): {seq:number,digest:string}; withActive<T>(...):T; withActiveAsync<T>(...):Promise<T>; register/activate/rotate/retire/revoke/compromise(...): void }
```

## Reference Adapters (Node 24, `node:sqlite`)

```ts
import {
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
  createSqliteStatusStore,
  createEvidenceAuthority,
} from "@volunteer-protocol/sdk";
const history = createKeyHistory({ path, tenantId, issuer, authorize });
const store = createSqliteIssuanceStore(path, authorize, security);
const publisher = createSqlitePublicationStore(path);
const statusStore = createSqliteStatusStore(path);
const authority = createEvidenceAuthority({
  path,
  authorityId,
  privateKey,
  history,
  documentLoader,
});
```

- `createKeyHistory` → `SqliteKeyHistory` (`#db` private, hash-chained, `withActive` queue serializes leases).
- `createSqliteIssuanceStore` → `SqliteIssuanceStore` (`#db` private, transactional).
- All close via `close()`; `db` not exposed.

## Custom Adapter

```ts
class MyIssuanceStore implements IssuanceStore {
  async reserve(
    req: IssuanceRequest,
  ): Promise<"reserved" | "duplicate" | "unauthorized"> {
    if (!req.approved) return "unauthorized";
    // check uniqueness, overlap, etc., transactionally
    return "reserved";
  }
}
const issuer = createIssuer({
  store: new MyIssuanceStore(),
  signer,
  schema,
  statusListCredential,
  keyHistory: history,
  tenantId,
  publisher,
  documentLoader,
  maxAgeMs,
});
```

No `DatabaseSync` required; SDK factory accepts `IssuanceStore` interface. For browser, implement `InMemoryIssuanceStore` (core, process-local, not durable) — see `packages/issuer/src/index.ts:InMemoryIssuanceStore`.

Do not claim browser support before actual `BroadcastChannel`/`IndexedDB` tests (none yet).
