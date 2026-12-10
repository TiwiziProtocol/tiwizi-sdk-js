import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { SqliteIssuanceStore } from "../packages/issuer/dist/sqlite.js";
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
    statusListCredential: listId,
    maxAgeMs: 3600000,
    documentLoader,
  };
}
const authorize = (r) => r.issuer === issuer && r.subject === request.subject;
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
if (process.argv[2] === "--restart") {
  const data = JSON.parse(await readFile(process.argv[3], "utf8"));
  const security = config(data.publicKey, data.controller);
  const history = new SqliteKeyHistory(data.history, {
    tenantId: "default",
    issuer,
    authorize: (actor) => actor === "demo",
  });
  security.keyHistory = history;
  const store = new SqliteIssuanceStore(data.path, authorize, security);
  try {
    const exported = await store.exportCredential(
      request,
      data.credentialId,
      data.evidence,
    );
    const result = await verify(exported, security, data.evidence);
    if (result.proof !== "valid" || result.status !== "active")
      throw Error("RESTART_VERIFICATION_FAILED");
    console.log(
      JSON.stringify({
        restart: "verified",
        credentialId: data.credentialId,
        proof: result.proof,
        status: result.status,
      }),
    );
  } finally {
    store.close();
    history.close();
  }
} else {
  const dir = await mkdtemp(join(tmpdir(), "volunteer-issuance-demo-"));
  let store, history;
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
      tenantId: "default",
      issuer,
      authorize: (actor) => actor === "demo",
    });
    await history.register("demo", "register", publicKey);
    history.activate("demo", "activate", publicKey.id);
    security.keyHistory = history;
    const list = new BitstringStatusList({ length: 131072 });
    const listCredential = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    const now = Date.now();
    Object.assign(listCredential, {
      issuer,
      validFrom: new Date(now - 1000).toISOString(),
      validUntil: new Date(now + 3600000).toISOString(),
    });
    const evidence = await vc.issue({
      credential: listCredential,
      suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
      documentLoader: security.documentLoader,
    });
    const path = join(dir, "issuer.sqlite");
    store = new SqliteIssuanceStore(path, authorize, security);
    const api = new CredentialIssuer({ store, signer: key.signer(), security });
    const issued = await api.issue(request, evidence);
    const exported = await api.exportCredential(
      request,
      issued.credentialId,
      evidence,
    );
    const result = await verify(exported, security, evidence);
    if (
      result.proof !== "valid" ||
      result.issuerAuthorization !== "valid" ||
      result.status !== "active"
    )
      throw Error("VERIFICATION_FAILED");
    console.log(
      JSON.stringify({
        approvedMinutes: 120,
        credentialId: issued.credentialId,
        statusIndex: issued.statusIndex,
        internalState: issued.state,
        proof: result.proof,
        issuerAuthorization: result.issuerAuthorization,
        status: result.status,
      }),
    );
    store.close();
    store = undefined;
    history.close();
    history = undefined;
    const dataPath = join(dir, "public.json");
    await writeFile(
      dataPath,
      JSON.stringify({
        path,
        history: historyPath,
        credentialId: issued.credentialId,
        evidence,
        publicKey,
        controller,
      }),
    );
    const child = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), "--restart", dataPath],
      { encoding: "utf8" },
    );
    if (child.status !== 0) throw Error(`RESTART_FAILED: ${child.stderr}`);
    process.stdout.write(child.stdout);
  } finally {
    store?.close();
    history?.close();
    await rm(dir, { recursive: true, force: true });
  }
}
