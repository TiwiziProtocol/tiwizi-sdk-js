# Issuer Quickstart — @volunteer-protocol/sdk

```ts
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as keys from "@digitalbazaar/ed25519-multikey";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import * as vc from "@digitalbazaar/vc";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  createIssuer,
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
} from "@volunteer-protocol/sdk";

const issuer = "https://issuer.example.org/org";
const listId = "https://issuer.example.org/status";
const tenantId = "tenant-a";
const schema = JSON.parse(
  await readFile("spec/v0.1/schemas/credential.schema.json"),
);
const context = JSON.parse(
  await readFile("spec/v0.1/contexts/contribution.jsonld"),
);

const dir = await mkdtemp(join(tmpdir(), "issuer-"));
const key = await keys.generate({ controller: issuer });
const pub = await key.export({ publicKey: true, includeContext: true });
const controller = {
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1",
  ],
  id: issuer,
  assertionMethod: [pub],
};
const docs = new Map([
  [issuer, controller],
  [pub.id, pub],
  ["urn:volunteer-protocol:v0.1:context", context],
]);
const loader = async (u) =>
  docs.has(u)
    ? { document: docs.get(u), documentUrl: u, contextUrl: null }
    : vc.defaultDocumentLoader(u);

const history = createKeyHistory({
  path: join(dir, "history.sqlite"),
  tenantId,
  issuer,
  authorize: (a) => a === "admin",
});
await history.register("admin", "op1", pub);
history.activate("admin", "op2", pub.id);

const store = createSqliteIssuanceStore(
  join(dir, "issuance.sqlite"),
  (r) => r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
  {
    schema,
    statusListCredential: listId,
    keyHistory: history,
    tenantId,
    documentLoader: loader,
    maxAgeMs: 3600000,
  },
);
const publisher = createSqlitePublicationStore(join(dir, "publisher.sqlite"));

// Status list (synthetic)
const list = new BitstringStatusList({ length: 131072 });
const base = await createCredential({
  id: listId,
  list,
  statusPurpose: "revocation",
});
Object.assign(base, {
  issuer,
  validFrom: new Date().toISOString(),
  validUntil: new Date(Date.now() + 3600000).toISOString(),
});
const status = await vc.issue({
  credential: base,
  suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
  documentLoader: loader,
});
await publisher.compareAndSwap(listId, null, status);

const issuerApi = createIssuer({
  store,
  signer: key.signer(),
  schema,
  statusListCredential: listId,
  keyHistory: history,
  tenantId,
  publisher,
  documentLoader: loader,
  maxAgeMs: 3600000,
});

const request = {
  issuer,
  tenantId,
  subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
  sourceVersion: "v1",
  approved: true,
  contribution: {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: "2025-01-01T09:00:00Z",
    end: "2025-01-01T12:00:00Z",
    approvedMinutes: 120,
    role: "Volunteer",
    approvalMethod: "manual_review",
  },
};

const { credentialId } = await issuerApi.issue(request, status);
const exported = await store.exportCredential(request, credentialId, status); // JSON string, fresh status required
console.log("issued", credentialId, exported.slice(0, 60));
```

- `authorize` is trusted operator config; caller cannot override.
- `publisher.compareAndSwap` is atomic; failures remain `pending`.
- `history` lease is held across `issue` (via `withActiveAsync`).
- Raw `db` is `#db` private, not via `store.db`.
