import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { SqliteIssuanceStore } from "../packages/issuer/dist/sqlite.js";
import { SqliteStatusPublisher } from "../packages/issuer/dist/publication-store.mjs";
import { SqliteKeyHistory } from "../packages/verifier/dist/key-history.mjs";
import { CredentialIssuer } from "../packages/issuer/dist/service.mjs";
import { createShapeValidator } from "../packages/core/dist/schema.js";
import { validateSemantics } from "../packages/core/dist/index.js";
import { verifyCredential } from "../packages/verifier/dist/verify.mjs";

const issuer = "https://issuer.example.org/org",
  listId = "https://issuer.example.org/status";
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
const request = {
  issuer,
  tenantId: "synthetic-tenant",
  subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
  sourceVersion: "synthetic-1",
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
const corrected = structuredClone(request);
corrected.sourceVersion = "synthetic-correction-1";
corrected.contribution.approvedMinutes = 90;
function config(publicKey, controller) {
  const docs = new Map([
    [publicKey.id, publicKey],
    [issuer, controller],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]);
  const documentLoader = async (url) =>
    docs.has(url)
      ? { contextUrl: null, documentUrl: url, document: docs.get(url) }
      : vc.defaultDocumentLoader(url);
  return {
    schema,
    tenantId: "synthetic-tenant",
    statusListCredential: listId,
    maxAgeMs: 3600000,
    documentLoader,
  };
}
const authorize = (r) =>
  r.tenantId === request.tenantId &&
  r.issuer === issuer &&
  r.subject === request.subject;
async function verify(bytes, security, evidence) {
  return verifyCredential({
    credential: JSON.parse(bytes),
    documentLoader: security.documentLoader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    statusDocument: evidence,
    statusPolicy: { maxAgeMs: security.maxAgeMs },
  });
}
if (process.argv[2] === "--recover") {
  const data = JSON.parse(await readFile(process.argv[3], "utf8"));
  const key = await keys.from(data.key);
  const security = config(data.publicKey, data.controller);
  const history = new SqliteKeyHistory(data.history, {
    tenantId: request.tenantId,
    issuer,
    authorize: (actor) => actor === "demo",
  });
  security.keyHistory = history;
  const store = new SqliteIssuanceStore(data.db, authorize, security);
  const publisher = new SqliteStatusPublisher(data.published);
  try {
    const api = new CredentialIssuer({
      store,
      signer: key.signer(),
      security,
      publisher,
    });
    assert.equal(store.publication(corrected, data.oldId).state, "pending");
    await assert.rejects(
      api.exportCredential(corrected, data.newId, await publisher.read(listId)),
      /NOT_ACTIVE/,
    );
    await api.publishRevocation(corrected, data.oldId);
    await api.publishRevocation(corrected, data.oldId);
    const evidence = await publisher.read(listId);
    const replacement = await api.exportCredential(
      corrected,
      data.newId,
      evidence,
    );
    const oldResult = await verify(data.oldBytes, security, evidence);
    const newResult = await verify(replacement, security, evidence);
    assert.equal(oldResult.proof, "valid");
    assert.equal(oldResult.issuerAuthorization, "valid");
    assert.equal(oldResult.status, "revoked");
    assert.equal(newResult.proof, "valid");
    assert.equal(newResult.issuerAuthorization, "valid");
    assert.equal(newResult.status, "active");
    assert.equal(newResult.issuerTrust, "not_checked");
    assert.equal(newResult.presenterIdentity, "not_checked");
    assert.equal(newResult.claimAccuracy, "not_checked");
    assert.equal(
      JSON.parse(replacement).credentialSubject.contribution.approvedMinutes,
      90,
    );
    assert.equal(
      (await api.requestCorrection(corrected, data.oldId)).credentialId,
      data.newId,
    );
    console.log(
      JSON.stringify({
        restart: "recovered",
        original: oldResult.status,
        replacement: newResult.status,
        proof: newResult.proof,
        issuerAuthorization: newResult.issuerAuthorization,
        issuerTrust: newResult.issuerTrust,
        presenterIdentity: newResult.presenterIdentity,
        claimAccuracy: newResult.claimAccuracy,
        replacementMinutes: 90,
        idempotent: true,
      }),
    );
  } finally {
    store.close();
    publisher.close();
    history.close();
  }
} else {
  const dir = await mkdtemp(join(tmpdir(), "volunteer-correction-demo-"));
  let store, publisher, history;
  try {
    const key = await keys.generate({ controller: issuer });
    const publicKey = await key.export({
      publicKey: true,
      includeContext: true,
    });
    const controller = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: issuer,
      assertionMethod: [publicKey],
    };
    const security = config(publicKey, controller);
    const historyPath = join(dir, "key-history.sqlite");
    history = new SqliteKeyHistory(historyPath, {
      tenantId: request.tenantId,
      issuer,
      authorize: (actor) => actor === "demo",
    });
    await history.register("demo", "register", publicKey);
    history.activate("demo", "activate", publicKey.id);
    security.keyHistory = history;
    const list = new BitstringStatusList({ length: 131072 });
    const unsigned = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    const now = Date.now();
    Object.assign(unsigned, {
      issuer,
      validFrom: new Date(now - 1000).toISOString(),
      validUntil: new Date(now + 3600000).toISOString(),
    });
    const evidence = await vc.issue({
      credential: unsigned,
      suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
      documentLoader: security.documentLoader,
    });
    const db = join(dir, "issuer.sqlite"),
      published = join(dir, "published.sqlite");
    store = new SqliteIssuanceStore(db, authorize, security);
    publisher = new SqliteStatusPublisher(published);
    await publisher.compareAndSwap(listId, null, evidence);
    const api = new CredentialIssuer({
      store,
      signer: key.signer(),
      security,
      publisher,
    });
    const old = await api.issue(request, evidence);
    const oldBytes = await api.exportCredential(
      request,
      old.credentialId,
      evidence,
    );
    assert.equal((await verify(oldBytes, security, evidence)).status, "active");
    const replacement = await api.requestCorrection(
      corrected,
      old.credentialId,
    );
    const outage = {
      read: publisher.read.bind(publisher),
      compareAndSwap: async () => {
        throw new Error("SIMULATED_OUTAGE");
      },
    };
    await assert.rejects(
      new CredentialIssuer({
        store,
        signer: key.signer(),
        security,
        publisher: outage,
      }).publishRevocation(corrected, old.credentialId),
      /SIMULATED_OUTAGE/,
    );
    await assert.rejects(
      api.exportCredential(corrected, replacement.credentialId, evidence),
      /NOT_ACTIVE/,
    );
    console.log(
      JSON.stringify({
        originalMinutes: 120,
        correctionMinutes: 90,
        signedDraft:
          typeof store.get(replacement.credentialId).credential_json ===
          "string",
        publication: "pending",
        prematureExport: "blocked",
      }),
    );
    store.close();
    store = undefined;
    publisher.close();
    publisher = undefined;
    history.close();
    history = undefined;
    const path = join(dir, "synthetic.json");
    await writeFile(
      path,
      JSON.stringify({
        db,
        published,
        history: historyPath,
        publicKey,
        controller,
        key: await key.export({
          publicKey: true,
          secretKey: true,
          includeContext: true,
        }),
        oldId: old.credentialId,
        newId: replacement.credentialId,
        oldBytes,
      }),
    );
    const child = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), "--recover", path],
      { encoding: "utf8" },
    );
    if (child.status !== 0) throw new Error(`RECOVERY_FAILED: ${child.stderr}`);
    process.stdout.write(child.stdout);
  } finally {
    store?.close();
    publisher?.close();
    history?.close();
    await rm(dir, { recursive: true, force: true });
  }
}
