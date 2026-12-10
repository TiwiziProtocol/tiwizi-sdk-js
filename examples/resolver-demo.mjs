import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import https from "node:https";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { createHttpsResolverInternal } from "../packages/verifier/dist/resolver-internal.mjs";
import { requestPinned } from "../packages/verifier/dist/https-transport.mjs";
import { createOfflineResolver } from "../packages/verifier/dist/resolver.mjs";
import { verifyCredential } from "../packages/verifier/dist/verify.mjs";
import { SqliteStatusStore } from "../packages/verifier/dist/status-store.mjs";
import { createShapeValidator } from "../packages/core/dist/schema.js";
import { validateSemantics } from "../packages/core/dist/index.js";

const issuer = "https://resolver.test/controller",
  listId = "https://resolver.test/status";
const dir = await mkdtemp(join(tmpdir(), "resolver-demo-"));
let server, rollbackStore;
try {
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      join(dir, "key.pem"),
      "-out",
      join(dir, "cert.pem"),
      "-days",
      "1",
      "-subj",
      "/CN=resolver.test",
      "-addext",
      "subjectAltName=DNS:resolver.test",
    ],
    { stdio: "ignore" },
  );
  const ca = await readFile(join(dir, "cert.pem"));
  const tlsKey = await readFile(join(dir, "key.pem"));
  const schema = JSON.parse(
    await readFile(
      new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
    ),
  );
  const context = JSON.parse(
    await readFile(
      new URL("../spec/v0.1/contexts/contribution.jsonld", import.meta.url),
    ),
  );
  const key = await keys.generate({
    controller: issuer,
    id: "https://resolver.test/key",
  });
  const publicKey = await key.export({ publicKey: true, includeContext: true });
  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: issuer,
    assertionMethod: [publicKey],
  };
  const initial = new Map([
    [issuer, controller],
    [publicKey.id, publicKey],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]);
  const signLoader = async (id) =>
    initial.has(id)
      ? { documentUrl: id, contextUrl: null, document: initial.get(id) }
      : vc.defaultDocumentLoader(id);
  const list = new BitstringStatusList({ length: 131072 });
  const unsignedStatus = await createCredential({
    id: listId,
    list,
    statusPurpose: "revocation",
  });
  const now = Date.now();
  Object.assign(unsignedStatus, {
    issuer,
    validFrom: new Date(now - 1000).toISOString(),
    validUntil: new Date(now + 3600000).toISOString(),
  });
  const sign = (credential) =>
    vc.issue({
      credential,
      suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
      documentLoader: signLoader,
    });
  let status = await sign(unsignedStatus);
  const credential = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:11111111-1111-4111-8111-111111111111",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer,
    validFrom: "2025-01-01T00:00:00Z",
    credentialSubject: {
      id: "urn:uuid:22222222-2222-4222-8222-222222222222",
      contribution: {
        activityId: "urn:uuid:33333333-3333-4333-8333-333333333333",
        start: "2025-01-01T09:00:00Z",
        end: "2025-01-01T12:00:00Z",
        approvedMinutes: 120,
        role: "Volunteer",
        approvalMethod: "manual_review",
      },
    },
    credentialStatus: {
      id: listId + "#0",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: listId,
    },
  };
  const signed = await sign(credential);
  server = https.createServer({ key: tlsKey, cert: ca }, (req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify(
        req.url === "/controller"
          ? controller
          : req.url === "/key"
            ? publicKey
            : status,
      ),
    );
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const documents = new Map([["urn:volunteer-protocol:v0.1:context", context]]);
  documents.set(
    "https://www.w3.org/ns/credentials/v2",
    (await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2"))
      .document,
  );
  // Pinned DID Core v1 context from did-context 3.1.1 (BSD-3-Clause).
  documents.set(
    "https://www.w3.org/ns/did/v1",
    JSON.parse(
      await readFile(new URL("./support/did-v1.jsonld", import.meta.url)),
    ),
  );
  const multikeyContext = await import("@digitalbazaar/multikey-context");
  documents.set(
    "https://w3id.org/security/multikey/v1",
    multikeyContext.default.CONTEXT,
  );
  const config = {
    enabled: true,
    documents,
    allowedUrls: new Set([issuer, listId, publicKey.id]),
    allowedOrigins: new Set(["https://resolver.test"]),
    maxCacheEntries: 0,
  };
  // Test-only transport maps a public synthetic DNS answer to the local test server.
  const transport = {
    lookup: async () => [{ address: "8.8.8.8", family: 4 }],
    request: (url, _address, opts) => {
      const local = new URL(url);
      local.port = String(port);
      return requestPinned(
        local,
        { address: "127.0.0.1", family: 4 },
        { ...opts, ca },
      );
    },
  };
  const loader = await createHttpsResolverInternal(config, transport);
  const cachedLoader = await createHttpsResolverInternal(
    { ...config, maxCacheEntries: 3 },
    transport,
  );
  rollbackStore = new SqliteStatusStore(join(dir, "observations.sqlite"));
  const args = {
    credential: signed,
    documentLoader: loader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    statusPolicy: { maxAgeMs: 3600000, rollbackStore },
    resolveStatus: true,
  };
  const valid = await verifyCredential(args);
  assert.equal(valid.proof, "valid");
  assert.equal(valid.issuerAuthorization, "valid");
  assert.equal(valid.status, "active");
  const withoutRollback = await verifyCredential({
    ...args,
    statusPolicy: { maxAgeMs: 3600000 },
  });
  assert.equal(withoutRollback.status, "unknown");
  assert.ok(withoutRollback.issues.includes("ROLLBACK_STORE_REQUIRED"));
  await assert.rejects(loader("https://other.example/"), /RESOLUTION_DENIED/);
  controller.assertionMethod = [];
  const unauthorizedKey = await verifyCredential(args);
  assert.equal(unauthorizedKey.proof, "valid");
  assert.equal(unauthorizedKey.issuerAuthorization, "invalid");
  controller.assertionMethod = [publicKey];
  const cacheArgs = { ...args, documentLoader: cachedLoader };
  assert.equal((await verifyCredential(cacheArgs)).status, "active");
  const cachedStale = await verifyCredential({
    ...cacheArgs,
    statusPolicy: { ...args.statusPolicy, maxAgeMs: 1 },
  });
  assert.equal(cachedStale.status, "unknown");
  assert.ok(cachedStale.issues.includes("STATUS_STALE"));
  const older = status;
  const newerUnsigned = structuredClone(unsignedStatus);
  delete newerUnsigned.proof;
  newerUnsigned.validFrom = new Date(now - 500).toISOString();
  status = await sign(newerUnsigned);
  const newerResult = await verifyCredential(args);
  assert.equal(newerResult.status, "active", JSON.stringify(newerResult));
  const cachedRollback = await verifyCredential(cacheArgs);
  assert.equal(cachedRollback.status, "unknown");
  assert.ok(cachedRollback.issues.includes("STATUS_ROLLBACK"));
  status = older;
  const rollback = await verifyCredential(args);
  assert.equal(rollback.status, "unknown");
  assert.ok(rollback.issues.includes("STATUS_ROLLBACK"));
  status = structuredClone(status);
  status.proof.proofValue = "z123";
  const invalid = await verifyCredential(args);
  assert.equal(invalid.status, "unknown");
  const staleUnsigned = structuredClone(unsignedStatus);
  delete staleUnsigned.proof;
  staleUnsigned.validFrom = "2020-01-01T00:00:00Z";
  staleUnsigned.validUntil = "2020-01-02T00:00:00Z";
  status = await sign(staleUnsigned);
  const stale = await verifyCredential(args);
  assert.equal(stale.status, "unknown");
  assert.ok(stale.issues.includes("STATUS_STALE"));
  await new Promise((resolve) => server.close(resolve));
  server = undefined;
  const unavailable = await verifyCredential(args);
  assert.equal(unavailable.status, "unknown");
  const offlineDocs = new Map(documents);
  offlineDocs.set(issuer, controller);
  offlineDocs.set(publicKey.id, publicKey);
  const offline = createOfflineResolver(offlineDocs);
  const offlineResult = await verifyCredential({
    ...args,
    documentLoader: offline,
    statusDocument: null,
    resolveStatus: false,
  });
  assert.equal(offlineResult.proof, "valid");
  assert.equal(offlineResult.status, "unknown");
  console.log(
    JSON.stringify({
      proof: valid.proof,
      issuerAuthorization: valid.issuerAuthorization,
      status: valid.status,
      trust: valid.issuerTrust,
      identity: valid.presenterIdentity,
      claimAccuracy: valid.claimAccuracy,
      missingRollbackStore: withoutRollback.status,
      unauthorizedDestination: "denied",
      unauthorizedKey: unauthorizedKey.issuerAuthorization,
      invalidStatus: invalid.status,
      staleStatus: stale.status,
      rollbackStatus: rollback.status,
      cachedStale: cachedStale.status,
      cachedRollback: cachedRollback.status,
      unavailable: unavailable.status,
      offlineProof: offlineResult.proof,
    }),
  );
} finally {
  rollbackStore?.close();
  if (server) await new Promise((resolve) => server.close(resolve));
  await rm(dir, { recursive: true, force: true });
}
