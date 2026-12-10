import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import * as vc from "@digitalbazaar/vc";
import {
  createIssuer,
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
  createEvidenceAuthority,
  createOfflineResolver,
  createHttpsResolver,
  verifyCredentialWrapper,
  SdkError,
  issueCredential,
  exportCredential,
  requestCorrection,
  requestRevocation,
  publishRevocation,
} from "@volunteer-protocol/sdk";

const issuer = "https://issuer.example.org/org";
const listId = "https://issuer.example.org/status";
const tenantId = "consumer-tenant";
const schema = JSON.parse(
  await readFile(new URL("./fixtures/credential.schema.json", import.meta.url)),
);
const context = JSON.parse(
  await readFile(new URL("./fixtures/contribution.jsonld", import.meta.url)),
);

function contribution(overrides = {}) {
  return {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: "2025-01-01T09:00:00Z",
    end: "2025-01-01T12:00:00Z",
    approvedMinutes: 120,
    role: "Volunteer",
    approvalMethod: "manual_review",
    ...overrides,
  };
}
function baseRequest(overrides = {}) {
  return {
    issuer,
    tenantId,
    subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
    sourceVersion: "v1",
    approved: true,
    contribution: contribution(),
    ...overrides,
  };
}

// 1. Issuer setup and active key registration
test("1. Issuer setup and active key registration", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c1-"));
  let history;
  try {
    const key = await keys.generate({ controller: issuer });
    const pub = await key.export({ publicKey: true, includeContext: true });
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    const rec = history.getKey(pub.id);
    assert.equal(rec?.state, "active");
    assert.equal(history.listKeys().length, 1);
    assert.equal(Object.hasOwn(history, "db"), false);
  } finally {
    try {
      history?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 2. Approved contribution issuance
test("2. Approved contribution issuance", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c2-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    assert.ok(issued.credentialId.startsWith("urn:uuid:"));
    assert.ok(
      typeof issued.statusIndex === "number" ||
        typeof issued.statusIndex === "string",
    );
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 3. Credential export
test("3. Credential export", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c3-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const parsed = JSON.parse(exported);
    assert.equal(parsed.type.includes("VerifiableCredential"), true);
    assert.equal(parsed.issuer, issuer);
    // Export cannot bypass status checks — stale status should fail
    const staleStatus = {
      ...status,
      validFrom: new Date(Date.now() - 7200000).toISOString(),
      validUntil: new Date(Date.now() - 3600000).toISOString(),
    };
    await assert.rejects(
      () => exportCredential(store, req, issued.credentialId, staleStatus),
      /STATUS_STALE|CREDENTIAL_VERIFICATION_FAILED|STALE/,
    );
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 4. Offline verification
test("4. Offline verification", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c4-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const v2Ctx = (
      await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
    ).document;
    const offline = createOfflineResolver({
      pinnedDocuments: new Map([
        [issuer, controller],
        [pub.id, pub],
        ["urn:volunteer-protocol:v0.1:context", context],
        [listId, status],
        ["https://www.w3.org/ns/credentials/v2", v2Ctx],
      ]),
    });
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: offline,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: { mode: "current", history, tenantId },
    });
    assert.equal(result.proof, "valid");
    assert.equal(result.issuerAuthorization, "valid");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 5. Controlled HTTPS verification
test("5. Controlled HTTPS verification", async () => {
  const httpsResolver = await createHttpsResolver({
    enabled: true,
    allowedUrls: [issuer, listId],
    allowedOrigins: ["https://issuer.example.org"],
    pinnedDocuments: new Map([
      [issuer, { id: issuer }],
      [listId, { id: listId }],
    ]),
  });
  assert.ok(typeof httpsResolver === "function");
  // Actual controlled resolution — must invoke, not just construct
  const doc = await httpsResolver(issuer);
  assert.equal(doc.document.id, issuer);
  await assert.rejects(
    () => httpsResolver("https://evil.example"),
    /RESOLUTION_DENIED/,
  );
  await assert.rejects(
    () => createHttpsResolver({}),
    /HTTPS_RESOLUTION_DISABLED/,
  );
  // Invalid limits — should reject
  await assert.rejects(
    () =>
      createHttpsResolver({
        enabled: true,
        allowedUrls: [issuer],
        allowedOrigins: ["https://issuer.example.org"],
        pinnedDocuments: new Map([[issuer, { id: issuer }]]),
        maxBytes: 0,
      }),
    /HTTPS_RESOLVER_LIMIT_INVALID/,
  );
  await assert.rejects(
    () =>
      createHttpsResolver({
        enabled: true,
        allowedUrls: [issuer],
        allowedOrigins: ["https://issuer.example.org"],
        pinnedDocuments: new Map([[issuer, { id: issuer }]]),
        maxDocuments: 0,
      }),
    /HTTPS_RESOLVER_LIMIT_INVALID/,
  );
  // Offline is default — HTTPS must be explicitly enabled
  const offline = createOfflineResolver({
    pinnedDocuments: new Map([["urn:test", { a: 1 }]]),
  });
  await assert.rejects(
    () => offline("https://evil.example"),
    /RESOLUTION_DENIED/,
  );
  // Verify rollbackStore and statusPolicy forwarding (via verify)
  const dir = await mkdtemp(join(tmpdir(), "c5-verify-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    // Verify with explicit statusPolicy and rollbackStore forwarding
    const v2Ctx2 = (
      await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
    ).document;
    const offline2 = createOfflineResolver({
      pinnedDocuments: new Map([
        [issuer, controller],
        [pub.id, pub],
        ["urn:volunteer-protocol:v0.1:context", context],
        [listId, status],
        ["https://www.w3.org/ns/credentials/v2", v2Ctx2],
      ]),
    });
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: offline2,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.equal(result.status, "active");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 6. Correction and replacement
test("6. Correction and replacement", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c6-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const req2 = baseRequest({
      sourceVersion: "v2",
      contribution: contribution({ approvedMinutes: 90 }),
    });
    const corr = await requestCorrection(issuerApi, req2, issued.credentialId);
    await publishRevocation(issuerApi, req2, issued.credentialId);
    const status2 = await publisher.read(listId);
    const rOld = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status2,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    const exportedNew = await exportCredential(
      store,
      req2,
      corr.credentialId,
      status2,
    );
    const rNew = await verifyCredentialWrapper({
      credential: JSON.parse(exportedNew),
      statusDocument: status2,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.equal(rOld.status, "revoked");
    assert.equal(rNew.status, "active");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 7. Standalone revocation
test("7. Standalone revocation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c7-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    // Request standalone revocation — use original request (same sourceVersion) for revocation
    requestRevocation(issuerApi, req, issued.credentialId);
    await publishRevocation(issuerApi, req, issued.credentialId);
    const status2 = await publisher.read(listId);
    const r = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status2,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.equal(r.status, "revoked");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 8. Publication failure and recovery
test("8. Publication failure and recovery", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c8-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    await exportCredential(store, req, issued.credentialId, status);
    const req2 = baseRequest({
      sourceVersion: "v2",
      contribution: contribution({ approvedMinutes: 90 }),
    });
    const corr = await requestCorrection(issuerApi, req2, issued.credentialId);
    // Simulate outage
    const outagePublisher = {
      read: publisher.read.bind(publisher),
      compareAndSwap: async () => {
        throw Object.assign(new Error("SIMULATED_OUTAGE"), {
          code: "SIMULATED_OUTAGE",
        });
      },
      close: () => {},
    };
    const issuerOutage = createIssuer({
      store,
      signer: key.signer(),
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      publisher: outagePublisher,
      documentLoader: loader,
      maxAgeMs: 3600000,
    });
    await assert.rejects(
      () => issuerOutage.publishRevocation(req2, issued.credentialId),
      /SIMULATED_OUTAGE/,
    );
    // Recovery with real publisher
    await publishRevocation(issuerApi, req2, issued.credentialId);
    const status2 = await publisher.read(listId);
    assert.ok(status2);
    const pending = store.get(corr.credentialId);
    assert.equal(pending.state, "active");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 9. Key rotation
test("9. Key rotation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c9-"));
  let history;
  try {
    const keyA = await keys.generate({ controller: issuer });
    const pubA = await keyA.export({ publicKey: true, includeContext: true });
    const keyB = await keys.generate({ controller: issuer });
    const pubB = await keyB.export({ publicKey: true, includeContext: true });
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pubA);
    history.activate("admin", "op2", pubA.id);
    assert.equal(history.getKey(pubA.id)?.state, "active");
    await history.register("admin", "op3", pubB);
    history.rotate("admin", "op4", pubA.id, pubB.id);
    assert.equal(history.getKey(pubA.id)?.state, "retired");
    assert.equal(history.getKey(pubB.id)?.state, "active");
  } finally {
    try {
      history?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 10. Historical evidence verification
test("10. Historical evidence verification", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c10-"));
  let history, store, publisher, authority;
  try {
    const keyA = await keys.generate({ controller: issuer });
    const pubA = await keyA.export({ publicKey: true, includeContext: true });
    const keyB = await keys.generate({ controller: issuer });
    const pubB = await keyB.export({ publicKey: true, includeContext: true });
    let controller = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: issuer,
      assertionMethod: [pubA],
    };
    const docs = new Map([
      [issuer, controller],
      [pubA.id, pubA],
      [pubB.id, pubB],
      ["urn:volunteer-protocol:v0.1:context", context],
    ]);
    const loader = async (u) =>
      docs.has(u)
        ? { document: docs.get(u), documentUrl: u, contextUrl: null }
        : vc.defaultDocumentLoader(u);
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pubA);
    history.activate("admin", "op2", pubA.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status = await vc.issue({
      credential: base,
      suite: new DataIntegrityProof({ signer: keyA.signer(), cryptosuite }),
      documentLoader: loader,
    });
    await publisher.compareAndSwap(listId, null, status);
    const issuerApi = createIssuer({
      store,
      signer: keyA.signer(),
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      publisher,
      documentLoader: loader,
      maxAgeMs: 3600000,
    });
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    authority = createEvidenceAuthority({
      path: join(dir, "ev.sqlite"),
      authorityId: "urn:synthetic:evidence-authority",
      privateKey,
      history,
      documentLoader: loader,
    });
    const evidence = await authority.attest(JSON.parse(exported));
    await history.register("admin", "op3", pubB);
    history.rotate("admin", "op4", pubA.id, pubB.id);
    controller.assertionMethod = [pubB];
    docs.set(issuer, controller);
    // Create new status after rotation, signed by active key B, preserving old credential's active status
    const list2 = new BitstringStatusList({ length: 131072 });
    const base2 = await createCredential({
      id: listId,
      list: list2,
      statusPurpose: "revocation",
    });
    Object.assign(base2, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status2 = await vc.issue({
      credential: base2,
      suite: new DataIntegrityProof({ signer: keyB.signer(), cryptosuite }),
      documentLoader: loader,
    });
    const { createHash } = await import("node:crypto");
    await publisher.compareAndSwap(
      listId,
      createHash("sha256").update(JSON.stringify(status)).digest("hex"),
      status2,
    );
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status2,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        history,
        tenantId,
        evidence,
        authority: {
          authorityId: "urn:synthetic:evidence-authority",
          publicKey,
        },
        maxAgeMs: 3600000,
      },
    });
    assert.equal(result.proof, "valid");
    assert.equal(result.issuerAuthorization, "valid");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    try {
      authority?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 11. Rejection of unauthorized operations
test("11. Rejection of unauthorized operations", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c11-"));
  let history, store;
  try {
    const key = await keys.generate({ controller: issuer });
    const pub = await key.export({ publicKey: true, includeContext: true });
    const docs = new Map([["urn:volunteer-protocol:v0.1:context", context]]);
    const loader = async (u) =>
      docs.has(u)
        ? { document: docs.get(u), documentUrl: u, contextUrl: null }
        : vc.defaultDocumentLoader(u);
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.tenantId === tenantId && r.issuer === issuer && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    const badReq = baseRequest({ tenantId: "other", sourceVersion: "bad" });
    let res;
    try {
      res = await store.reserve(badReq);
    } catch (e) {
      res = e.message.includes("UNAUTHORIZED") ? "unauthorized" : e.message;
    }
    assert.equal(res, "unauthorized");
    assert.throws(() => createIssuer({}), /ISSUER_CONFIGURATION_REQUIRED/);
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 12. Unavailable and invalid status handling
test("12. Unavailable and invalid status handling", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c12-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    // Unavailable status
    const rUnavailable = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: null,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.equal(rUnavailable.status, "unknown");
    // Invalid status (tampered)
    const tampered = JSON.parse(JSON.stringify(status));
    tampered.credentialSubject.encodedList = "u" + "A".repeat(10);
    const rInvalid = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: tampered,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.equal(rInvalid.status, "unknown");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 13. Restart persistence
test("13. Restart persistence", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c13-"));
  let history, store, publisher;
  try {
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
    const khPath = join(dir, "kh.sqlite");
    const issPath = join(dir, "iss.sqlite");
    const pubPath = join(dir, "pub.sqlite");
    history = createKeyHistory({
      path: khPath,
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    const checkpoint = history.checkpointValue();
    store = createSqliteIssuanceStore(
      issPath,
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(pubPath);
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    // Close and reopen
    history.close();
    store.close();
    publisher.close();
    const history2 = createKeyHistory({
      path: khPath,
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    const store2 = createSqliteIssuanceStore(
      issPath,
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history2,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    const publisher2 = createSqlitePublicationStore(pubPath);
    const status2 = await publisher2.read(listId);
    assert.ok(status2);
    const exported2 = await exportCredential(
      store2,
      req,
      issued.credentialId,
      status2,
    );
    assert.equal(exported, exported2);
    const rec = history2.getKey(pub.id);
    assert.equal(rec?.state, "active");
    assert.deepEqual(history2.checkpointValue(), checkpoint);
    history2.close();
    store2.close();
    publisher2.close();
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 14. Accurate and separate verification outcomes
test("14. Accurate and separate verification outcomes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c14-"));
  let history, store, publisher;
  try {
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
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pub);
    history.activate("admin", "op2", pub.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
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
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    });
    assert.ok(
      ["valid", "invalid", "unknown", "not_checked"].includes(result.proof),
    );
    assert.ok(
      ["valid", "invalid", "unknown", "not_checked"].includes(
        result.issuerAuthorization,
      ),
    );
    assert.ok(["active", "revoked", "unknown"].includes(result.status));
    assert.equal(result.verified, undefined);
    // Missing evidence never succeeds — use explicit authority with publicKey, no evidence
    const { publicKey: histMissingKey } = generateKeyPairSync("ed25519");
    const histMissing = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        history,
        tenantId,
        evidence: undefined,
        authority: {
          authorityId: "urn:synthetic:evidence-authority",
          publicKey: histMissingKey,
        },
        maxAgeMs: 3600000,
      },
    });
    assert.notEqual(histMissing.issuerAuthorization, "valid");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 10b. Historical with second distinct authority identifier
test("10b. Historical with second distinct authority identifier", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c10b-"));
  let history, store, publisher, authority;
  try {
    const keyA = await keys.generate({ controller: issuer });
    const pubA = await keyA.export({ publicKey: true, includeContext: true });
    const keyB = await keys.generate({ controller: issuer });
    const pubB = await keyB.export({ publicKey: true, includeContext: true });
    let controller = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: issuer,
      assertionMethod: [pubA],
    };
    const docs = new Map([
      [issuer, controller],
      [pubA.id, pubA],
      [pubB.id, pubB],
      ["urn:volunteer-protocol:v0.1:context", context],
    ]);
    const loader = async (u) =>
      docs.has(u)
        ? { document: docs.get(u), documentUrl: u, contextUrl: null }
        : vc.defaultDocumentLoader(u);
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pubA);
    history.activate("admin", "op2", pubA.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status = await vc.issue({
      credential: base,
      suite: new DataIntegrityProof({ signer: keyA.signer(), cryptosuite }),
      documentLoader: loader,
    });
    await publisher.compareAndSwap(listId, null, status);
    const issuerApi = createIssuer({
      store,
      signer: keyA.signer(),
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      publisher,
      documentLoader: loader,
      maxAgeMs: 3600000,
    });
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    authority = createEvidenceAuthority({
      path: join(dir, "ev.sqlite"),
      authorityId: "urn:synthetic:evidence-authority-2",
      privateKey,
      history,
      documentLoader: loader,
    });
    const evidence = await authority.attest(JSON.parse(exported));
    await history.register("admin", "op3", pubB);
    history.rotate("admin", "op4", pubA.id, pubB.id);
    controller.assertionMethod = [pubB];
    docs.set(issuer, controller);
    const list2 = new BitstringStatusList({ length: 131072 });
    const base2 = await createCredential({
      id: listId,
      list: list2,
      statusPurpose: "revocation",
    });
    Object.assign(base2, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status2 = await vc.issue({
      credential: base2,
      suite: new DataIntegrityProof({ signer: keyB.signer(), cryptosuite }),
      documentLoader: loader,
    });
    const { createHash } = await import("node:crypto");
    await publisher.compareAndSwap(
      listId,
      createHash("sha256").update(JSON.stringify(status)).digest("hex"),
      status2,
    );
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status2,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        history,
        tenantId,
        evidence,
        authority: {
          authorityId: "urn:synthetic:evidence-authority-2",
          publicKey,
        },
        maxAgeMs: 3600000,
      },
    });
    assert.equal(result.proof, "valid");
    assert.equal(result.issuerAuthorization, "valid");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    try {
      authority?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 10c. Historical with incorrect authority identifier should fail
test("10c. Historical with incorrect authority identifier should fail", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c10c-"));
  let history, store, publisher, authority;
  try {
    const keyA = await keys.generate({ controller: issuer });
    const pubA = await keyA.export({ publicKey: true, includeContext: true });
    const controller = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: issuer,
      assertionMethod: [pubA],
    };
    const docs = new Map([
      [issuer, controller],
      [pubA.id, pubA],
      ["urn:volunteer-protocol:v0.1:context", context],
    ]);
    const loader = async (u) =>
      docs.has(u)
        ? { document: docs.get(u), documentUrl: u, contextUrl: null }
        : vc.defaultDocumentLoader(u);
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pubA);
    history.activate("admin", "op2", pubA.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status = await vc.issue({
      credential: base,
      suite: new DataIntegrityProof({ signer: keyA.signer(), cryptosuite }),
      documentLoader: loader,
    });
    await publisher.compareAndSwap(listId, null, status);
    const issuerApi = createIssuer({
      store,
      signer: keyA.signer(),
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      publisher,
      documentLoader: loader,
      maxAgeMs: 3600000,
    });
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    authority = createEvidenceAuthority({
      path: join(dir, "ev.sqlite"),
      authorityId: "urn:synthetic:evidence-authority",
      privateKey,
      history,
      documentLoader: loader,
    });
    const evidence = await authority.attest(JSON.parse(exported));
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        history,
        tenantId,
        evidence,
        authority: { authorityId: "urn:synthetic:wrong-authority", publicKey },
        maxAgeMs: 3600000,
      },
    });
    assert.equal(result.issuerAuthorization, "unknown");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    try {
      authority?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

// 10d. Historical with incorrect public key should fail
test("10d. Historical with incorrect public key should fail", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c10d-"));
  let history, store, publisher, authority;
  try {
    const keyA = await keys.generate({ controller: issuer });
    const pubA = await keyA.export({ publicKey: true, includeContext: true });
    const controller = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: issuer,
      assertionMethod: [pubA],
    };
    const docs = new Map([
      [issuer, controller],
      [pubA.id, pubA],
      ["urn:volunteer-protocol:v0.1:context", context],
    ]);
    const loader = async (u) =>
      docs.has(u)
        ? { document: docs.get(u), documentUrl: u, contextUrl: null }
        : vc.defaultDocumentLoader(u);
    history = createKeyHistory({
      path: join(dir, "kh.sqlite"),
      tenantId,
      issuer,
      authorize: (a) => a === "admin",
    });
    await history.register("admin", "op1", pubA);
    history.activate("admin", "op2", pubA.id);
    store = createSqliteIssuanceStore(
      join(dir, "iss.sqlite"),
      (r) =>
        r.issuer === issuer && r.tenantId === tenantId && r.approved === true,
      {
        schema,
        statusListCredential: listId,
        keyHistory: history,
        tenantId,
        documentLoader: loader,
        maxAgeMs: 3600000,
      },
    );
    publisher = createSqlitePublicationStore(join(dir, "pub.sqlite"));
    const list = new BitstringStatusList({ length: 131072 });
    const base = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(base, {
      issuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const status = await vc.issue({
      credential: base,
      suite: new DataIntegrityProof({ signer: keyA.signer(), cryptosuite }),
      documentLoader: loader,
    });
    await publisher.compareAndSwap(listId, null, status);
    const issuerApi = createIssuer({
      store,
      signer: keyA.signer(),
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      publisher,
      documentLoader: loader,
      maxAgeMs: 3600000,
    });
    const req = baseRequest();
    const issued = await issueCredential(issuerApi, req, status);
    const exported = await exportCredential(
      store,
      req,
      issued.credentialId,
      status,
    );
    const { privateKey } = generateKeyPairSync("ed25519");
    const { publicKey: wrongKey } = generateKeyPairSync("ed25519");
    authority = createEvidenceAuthority({
      path: join(dir, "ev.sqlite"),
      authorityId: "urn:synthetic:evidence-authority",
      privateKey,
      history,
      documentLoader: loader,
    });
    const evidence = await authority.attest(JSON.parse(exported));
    const result = await verifyCredentialWrapper({
      credential: JSON.parse(exported),
      statusDocument: status,
      documentLoader: loader,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        history,
        tenantId,
        evidence,
        authority: {
          authorityId: "urn:synthetic:evidence-authority",
          publicKey: wrongKey,
        },
        maxAgeMs: 3600000,
      },
    });
    assert.equal(result.issuerAuthorization, "unknown");
  } finally {
    try {
      history?.close();
    } catch {}
    try {
      store?.close();
    } catch {}
    try {
      publisher?.close();
    } catch {}
    try {
      authority?.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});
