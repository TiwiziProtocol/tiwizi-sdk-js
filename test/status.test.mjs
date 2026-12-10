import { test } from "node:test";
import assert from "node:assert/strict";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { verifyStatus } from "../packages/verifier/src/status.mjs";
const issuer = "https://issuer.example.org/org",
  listId = "https://issuer.example.org/list";
const key = await keys.generate({ controller: issuer });
const publicKey = await key.export({ publicKey: true, includeContext: true });
const controller = {
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1",
  ],
  id: issuer,
  assertionMethod: [publicKey],
};
const docs = new Map([
  [issuer, controller],
  [publicKey.id, publicKey],
]);
const documentLoader = async (url) =>
  docs.has(url)
    ? { contextUrl: null, documentUrl: url, document: docs.get(url) }
    : vc.defaultDocumentLoader(url);
const credential = {
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  issuer,
  credentialStatus: {
    id: listId + "#42",
    type: "BitstringStatusListEntry",
    statusPurpose: "revocation",
    statusListIndex: "42",
    statusListCredential: listId,
  },
};
async function status(revoked = false, from = "2025-01-01T00:00:00Z") {
  const list = new BitstringStatusList({ length: 131072 });
  if (revoked) list.setStatus(42, true);
  const unsigned = await createCredential({
    id: listId,
    list,
    statusPurpose: "revocation",
  });
  Object.assign(unsigned, {
    issuer,
    validFrom: from,
    validUntil: "2030-01-01T00:00:00Z",
  });
  return vc.issue({
    credential: unsigned,
    suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
    documentLoader,
  });
}
const now = new Date("2025-01-02T00:00:00Z");
const active = await status(),
  revoked = await status(true);
const check = (doc) =>
  verifyStatus({
    credential,
    statusDocument: doc,
    documentLoader,
    now,
    maxAgeMs: 172800000,
  });
test("signed bitstring status active and revoked", async () => {
  assert.equal((await check(active)).status, "active");
  assert.equal((await check(revoked)).status, "revoked");
});
test("tampered, unavailable and stale status are unknown", async () => {
  const changed = structuredClone(active);
  changed.credentialSubject.encodedList = revoked.credentialSubject.encodedList;
  assert.equal((await check(changed)).status, "unknown");
  assert.equal((await check(null)).status, "unknown");
  assert.equal(
    (
      await verifyStatus({
        credential,
        statusDocument: active,
        documentLoader,
        now,
        maxAgeMs: 100,
      })
    ).status,
    "unknown",
  );
});
test("status rollback rejects previously verified older list", async () => {
  let last;
  const rollbackStore = {
    observe: async (_id, v) => {
      if (
        last &&
        (v.validFrom < last.validFrom ||
          (v.validFrom === last.validFrom && v.digest !== last.digest))
      )
        return false;
      last = v;
      return true;
    },
  };
  const recent = await status(false, "2025-01-01T12:00:00Z");
  const args = {
    credential,
    documentLoader,
    now,
    maxAgeMs: 172800000,
    rollbackStore,
  };
  assert.equal(
    (await verifyStatus({ ...args, statusDocument: recent })).status,
    "active",
  );
  assert.equal(
    (await verifyStatus({ ...args, statusDocument: active })).reason,
    "STATUS_ROLLBACK",
  );
});

test("end-to-end verifier reports independent proof and status outcomes", async () => {
  const { setup } = await import("../examples/crypto-poc.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/src/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const fs = await import("node:fs/promises");
  const context = JSON.parse(
    await fs.readFile(
      new URL("../spec/v0.1/contexts/contribution.jsonld", import.meta.url),
    ),
  );
  const schema = JSON.parse(
    await fs.readFile(
      new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
    ),
  );
  const fixture = await setup();
  const loader = async (url) =>
    url === "urn:volunteer-protocol:v0.1:context"
      ? { contextUrl: null, documentUrl: url, document: context }
      : url === fixture.publicKey.id
        ? { contextUrl: null, documentUrl: url, document: fixture.publicKey }
        : url === fixture.controller.id
          ? { contextUrl: null, documentUrl: url, document: fixture.controller }
          : vc.defaultDocumentLoader(url);
  const result = await verifyCredential({
    credential: fixture.signed,
    documentLoader: loader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    statusDocument: null,
    statusPolicy: { maxAgeMs: 1000 },
  });
  assert.equal(result.proof, "valid");
  assert.equal(result.issuerAuthorization, "valid");
  assert.equal(result.status, "unknown");
  assert.equal(result.issuerTrust, "not_checked");
  assert.equal(result.presenterIdentity, "not_checked");
  assert.equal(result.claimAccuracy, "not_checked");
  assert.equal("verified" in result, false);
});

test("credential proof and signed status independently detect revocation", async () => {
  const { setup } = await import("../examples/crypto-poc.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/src/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const fs = await import("node:fs/promises");
  const context = JSON.parse(
    await fs.readFile(
      new URL("../spec/v0.1/contexts/contribution.jsonld", import.meta.url),
    ),
  );
  const schema = JSON.parse(
    await fs.readFile(
      new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
    ),
  );
  const template = (await setup()).signed;
  delete template.proof;
  template.issuer = issuer;
  template.credentialStatus = credential.credentialStatus;
  const loader = async (url) =>
    url === "urn:volunteer-protocol:v0.1:context"
      ? { contextUrl: null, documentUrl: url, document: context }
      : documentLoader(url);
  const signed = await vc.issue({
    credential: template,
    suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
    documentLoader: loader,
  });
  const args = {
    credential: signed,
    documentLoader: loader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    now,
    statusPolicy: { maxAgeMs: 172800000 },
  };
  assert.equal(
    (await verifyCredential({ ...args, statusDocument: active })).status,
    "active",
  );
  const result = await verifyCredential({ ...args, statusDocument: revoked });
  assert.equal(result.proof, "valid");
  assert.equal(result.status, "revoked");
  assert.equal(result.issuerTrust, "not_checked");
});

test("durable cache and rollback survive restart, equivocation and expiry", async () => {
  const { SqliteStatusStore } =
    await import("../packages/verifier/src/status-store.mjs");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = await mkdtemp(join(tmpdir(), "status-store-"));
  const path = join(dir, "status.sqlite");
  try {
    let store = new SqliteStatusStore(path);
    const args = {
      credential,
      documentLoader,
      now,
      maxAgeMs: 172800000,
      rollbackStore: store,
    };
    const recent = await status(false, "2025-01-01T12:00:00Z");
    assert.equal(
      (await verifyStatus({ ...args, statusDocument: recent })).status,
      "active",
    );
    assert.equal(store.getCached(listId, now.getTime()).id, listId);
    store.close();
    store = new SqliteStatusStore(path);
    assert.equal(
      (
        await verifyStatus({
          ...args,
          rollbackStore: store,
          statusDocument: active,
        })
      ).reason,
      "STATUS_ROLLBACK",
    );
    const changedAtSameTime = await status(true, "2025-01-01T12:00:00Z");
    assert.equal(
      (
        await verifyStatus({
          ...args,
          rollbackStore: store,
          statusDocument: changedAtSameTime,
        })
      ).reason,
      "STATUS_ROLLBACK",
    );
    assert.equal(
      store.getCached(listId, Date.parse("2025-01-03T12:00:00Z")),
      undefined,
    );
    store.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("durable observation updates are atomic between processes", async () => {
  const { mkdtemp, rm, writeFile } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { spawn } = await import("node:child_process");
  const dir = await mkdtemp(join(tmpdir(), "status-race-"));
  const db = join(dir, "status.sqlite");
  const worker = join(dir, "worker.mjs");
  const mod = new URL(
    "../packages/verifier/src/status-store.mjs",
    import.meta.url,
  ).href;
  await writeFile(
    worker,
    `import {SqliteStatusStore} from ${JSON.stringify(mod)}; const s=new SqliteStatusStore(process.argv[2]); const ok=await s.observe('list',{validFrom:1,digest:process.argv[3].repeat(64)}); s.close(); process.stdout.write(String(ok));`,
  );
  const run = (digest) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [worker, db, digest]);
      let out = "",
        err = "";
      child.stdout.on("data", (x) => (out += x));
      child.stderr.on("data", (x) => (err += x));
      child.on("error", reject);
      child.on("close", (code) =>
        code === 0 ? resolve(out) : reject(new Error(err)),
      );
    });
  try {
    const values = await Promise.all([run("a"), run("b")]);
    assert.deepEqual(values.sort(), ["false", "true"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
