import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { SqliteKeyHistory } from "../packages/verifier/dist/key-history.mjs";
import { LocalEvidenceAuthority } from "../packages/verifier/dist/historical-evidence.mjs";
import { verifyCredential } from "../packages/verifier/dist/verify.mjs";
import { SqliteIssuanceStore } from "../packages/issuer/dist/sqlite.js";
import { CredentialIssuer } from "../packages/issuer/dist/service.mjs";
import { createShapeValidator } from "../packages/core/dist/schema.js";
import { validateSemantics } from "../packages/core/dist/index.js";

const dir = await mkdtemp(join(tmpdir(), "volunteer-key-rotation-"));
const issuer = "https://issuer.example.org/org",
  listId = "https://issuer.example.org/status",
  tenantId = "synthetic-tenant";
const request = {
  issuer,
  tenantId,
  subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
  sourceVersion: "synthetic-a",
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
let history, store, authority;
try {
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
  const a = await keys.generate({ controller: issuer }),
    b = await keys.generate({ controller: issuer });
  const pubA = await a.export({ publicKey: true, includeContext: true }),
    pubB = await b.export({ publicKey: true, includeContext: true });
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
    [pubB.id, pubB],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]);
  const documentLoader = async (id) =>
    docs.has(id)
      ? { document: docs.get(id), documentUrl: id, contextUrl: null }
      : vc.defaultDocumentLoader(id);
  const path = join(dir, "history.sqlite"),
    evidencePath = join(dir, "evidence.sqlite"),
    issuancePath = join(dir, "issuance.sqlite");
  const config = {
    issuer,
    tenantId,
    authorize: (actor) => actor === "synthetic-admin",
  };
  history = new SqliteKeyHistory(path, config);
  await history.register("synthetic-admin", "register-a", pubA);
  history.activate("synthetic-admin", "activate-a", pubA.id);
  const security = {
    schema,
    tenantId,
    statusListCredential: listId,
    maxAgeMs: 3600000,
    documentLoader,
    keyHistory: history,
  };
  const authorize = (r) =>
    r.issuer === issuer &&
    r.tenantId === tenantId &&
    r.subject === request.subject;
  store = new SqliteIssuanceStore(issuancePath, authorize, security);
  const signStatus = async (signer, from) => {
    const list = new BitstringStatusList({ length: 131072 });
    const credential = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(credential, {
      issuer,
      validFrom: new Date(from).toISOString(),
      validUntil: new Date(from + 3600000).toISOString(),
    });
    return vc.issue({
      credential,
      suite: new DataIntegrityProof({ signer, cryptosuite }),
      documentLoader,
    });
  };
  const initialStatus = await signStatus(a.signer(), Date.now() - 1000);
  const issuerA = new CredentialIssuer({ store, signer: a.signer(), security });
  const old = await issuerA.issue(request, initialStatus);
  const oldBytes = await issuerA.exportCredential(
    request,
    old.credentialId,
    initialStatus,
  );
  const oldCredential = JSON.parse(oldBytes);
  const { publicKey: anchor, privateKey: evidenceKey } =
    generateKeyPairSync("ed25519");
  authority = new LocalEvidenceAuthority({
    path: evidencePath,
    authorityId: "urn:synthetic:evidence-authority",
    privateKey: evidenceKey,
    history,
    documentLoader,
  });
  const evidence = await authority.attest(oldCredential);
  await new Promise((resolve) => setTimeout(resolve, 5));
  await history.register("synthetic-admin", "register-b", pubB);
  history.rotate("synthetic-admin", "rotate", pubA.id, pubB.id);
  controller.assertionMethod = [pubB];
  const status = await signStatus(b.signer(), Date.now());
  const next = structuredClone(request);
  next.sourceVersion = "synthetic-b";
  next.contribution.start = "2025-01-02T09:00:00Z";
  next.contribution.end = "2025-01-02T12:00:00Z";
  await assert.rejects(issuerA.issue(next, status), /KEY_NOT_ACTIVE/);
  const issuerB = new CredentialIssuer({ store, signer: b.signer(), security });
  const issuedB = await issuerB.issue(next, status);
  const newCredential = JSON.parse(
    await issuerB.exportCredential(next, issuedB.credentialId, status),
  );
  assert.equal(newCredential.proof.verificationMethod, pubB.id);
  const args = {
    credential: oldCredential,
    documentLoader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    statusDocument: status,
    statusPolicy: { maxAgeMs: 3600000 },
    authorizationPolicy: {
      mode: "historical",
      tenantId,
      history,
      evidence,
      authority: {
        authorityId: "urn:synthetic:evidence-authority",
        publicKey: anchor,
      },
    },
  };
  const historical = await verifyCredential(args);
  assert.equal(historical.proof, "valid");
  assert.equal(historical.issuerAuthorization, "valid");
  assert.equal(historical.status, "active");
  const at = new Date().toISOString();
  history.compromise("synthetic-admin", "compromise-a", pubA.id, at);
  assert.equal((await verifyCredential(args)).issuerAuthorization, "valid");
  const forged = structuredClone(oldCredential);
  forged.id = "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  delete forged.proof;
  const backdated = await vc.issue({
    credential: forged,
    suite: new DataIntegrityProof({
      signer: a.signer(),
      cryptosuite,
      date: "2025-01-01T00:00:00Z",
    }),
    documentLoader,
  });
  assert.equal(backdated.proof.created, "2025-01-01T00:00:00Z");
  const rejected = await verifyCredential({ ...args, credential: backdated });
  assert.equal(rejected.proof, "valid");
  assert.equal(rejected.issuerAuthorization, "invalid");
  const checkpoint = history.checkpointValue();
  authority.close();
  authority = undefined;
  store.close();
  store = undefined;
  history.close();
  history = undefined;
  history = new SqliteKeyHistory(path, { ...config, checkpoint });
  authority = new LocalEvidenceAuthority({
    path: evidencePath,
    authorityId: "urn:synthetic:evidence-authority",
    privateKey: evidenceKey,
    history,
    documentLoader,
  });
  store = new SqliteIssuanceStore(issuancePath, authorize, {
    ...security,
    keyHistory: history,
  });
  assert.equal(authority.getEvidence(oldCredential), evidence);
  const recovered = await verifyCredential({
    ...args,
    authorizationPolicy: { ...args.authorizationPolicy, history },
  });
  assert.equal(recovered.issuerAuthorization, "valid");
  assert.equal(recovered.status, "active");
  console.log(
    JSON.stringify({
      keyA: "registered and retired",
      keyB: "active and issued",
      retiredKeyIssuance: "rejected",
      historicalProof: historical.proof,
      historicalAuthorization: historical.issuerAuthorization,
      status: historical.status,
      backdatedCredential: rejected.issuerAuthorization,
      compromise: "known time",
      restart: "verified",
      issuerTrust: historical.issuerTrust,
      identity: historical.presenterIdentity,
      claimAccuracy: historical.claimAccuracy,
    }),
  );
} finally {
  authority?.close();
  store?.close();
  history?.close();
  await rm(dir, { recursive: true, force: true });
}
