import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { SqliteIssuanceStore } from "../packages/issuer/dist/sqlite.js";
import { CredentialIssuer } from "../packages/issuer/dist/service.mjs";
import { SqliteKeyHistory } from "../packages/verifier/dist/key-history.mjs";
const issuer = "https://issuer.example.org/org",
  listId = "https://issuer.example.org/list";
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
  sourceVersion: "source-1",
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
async function fixture() {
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
    ["urn:volunteer-protocol:v0.1:context", context],
  ]);
  const documentLoader = async (url) =>
    docs.has(url)
      ? { contextUrl: null, documentUrl: url, document: docs.get(url) }
      : vc.defaultDocumentLoader(url);
  async function status(revoked = false) {
    const list = new BitstringStatusList({ length: 131072 });
    if (revoked) list.setStatus(0, true);
    const c = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    const now = Date.now();
    Object.assign(c, {
      issuer,
      validFrom: new Date(now - 1000).toISOString(),
      validUntil: new Date(now + 3600000).toISOString(),
    });
    return vc.issue({
      credential: c,
      suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
      documentLoader,
    });
  }
  const security = {
    schema,
    statusListCredential: listId,
    maxAgeMs: 3600000,
    documentLoader,
  };
  const history = new SqliteKeyHistory(":memory:", {
    tenantId: "default",
    issuer,
    authorize: (actor) => actor === "fixture",
  });
  await history.register("fixture", "register-a", publicKey);
  history.activate("fixture", "activate-a", publicKey.id);
  security.keyHistory = history;
  const evidence = await status();
  return { key, publicKey, controller, security, evidence, status, history };
}
const authorized = (r) => r.issuer === issuer && r.subject === request.subject;
function open(path, f, auth = authorized, signer = f.key.signer()) {
  const store = new SqliteIssuanceStore(path, auth, f.security);
  return {
    store,
    api: new CredentialIssuer({ store, signer, security: f.security }),
  };
}
test("approved issuance exports only with fresh signed status and survives restart", async () => {
  const dir = await mkdtemp(join(tmpdir(), "issuance-life-"));
  const path = join(dir, "store.db");
  const f = await fixture();
  try {
    let { store, api } = open(path, f);
    const first = await api.issue(request, f.evidence);
    const exported = await api.exportCredential(
      request,
      first.credentialId,
      f.evidence,
    );
    assert.equal(
      JSON.parse(exported).credentialSubject.contribution.approvedMinutes,
      120,
    );
    const retry = await api.issue(request, f.evidence);
    assert.equal(retry.credentialId, first.credentialId);
    await assert.rejects(
      api.exportCredential(request, first.credentialId, null),
      /VERIFICATION_FAILED/,
    );
    const bad = structuredClone(f.evidence);
    bad.credentialSubject.encodedList = "uAAAA";
    await assert.rejects(
      api.exportCredential(request, first.credentialId, bad),
      /VERIFICATION_FAILED/,
    );
    store.close();
    ({ store, api } = open(path, f));
    assert.equal(
      await api.exportCredential(request, first.credentialId, f.evidence),
      exported,
    );
    await assert.rejects(
      api.exportCredential(request, first.credentialId, await f.status(true)),
      /VERIFICATION_FAILED/,
    );
    await assert.rejects(
      api.exportCredential(request, first.credentialId, f.evidence),
      /VERIFICATION_FAILED/,
    );
    store.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("unauthorized unapproved and invalid contribution rejected", async () => {
  const f = await fixture();
  const { store, api } = open(":memory:", f, () => false);
  try {
    await assert.rejects(api.issue(request, f.evidence), /UNAUTHORIZED/);
    await assert.rejects(
      api.issue({ ...request, approved: false }, f.evidence),
      /UNAUTHORIZED/,
    );
    const invalid = structuredClone(request);
    invalid.contribution.approvedMinutes = 999;
    await assert.rejects(
      api.issue(invalid, f.evidence),
      /INVALID_CONTRIBUTION/,
    );
  } finally {
    store.close();
  }
});
test("tampered and mismatched drafts cannot activate or export", async () => {
  const f = await fixture();
  let seed = open(":memory:", f);
  const issued = await seed.api.issue(request, f.evidence);
  const valid = JSON.parse(
    await seed.api.exportCredential(request, issued.credentialId, f.evidence),
  );
  seed.store.close();
  const cases = [
    (c) => {
      c.proof.proofValue = "z123";
    },
    (c) => {
      c.id = "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    },
    (c) => {
      c.credentialSubject.id = "urn:uuid:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    },
    (c) => {
      c.credentialSubject.contribution.approvedMinutes = 119;
    },
    (c) => {
      c.credentialStatus.statusListIndex = "1";
    },
  ];
  for (const [caseIndex, mutate] of cases.entries()) {
    const { store, api } = open(":memory:", f);
    try {
      store.reserve(request, issued.credentialId);
      let c = structuredClone(valid);
      mutate(c);
      if (caseIndex > 0) {
        delete c.proof;
        c = await vc.issue({
          credential: c,
          suite: new DataIntegrityProof({
            signer: f.key.signer(),
            cryptosuite,
          }),
          documentLoader: f.security.documentLoader,
        });
      }
      store.storeSignedDraft(issued.credentialId, JSON.stringify(c));
      await assert.rejects(
        store.activate(request, issued.credentialId, f.evidence),
        caseIndex === 0 ? /VERIFICATION_FAILED/ : /CREDENTIAL_MISMATCH/,
      );
      assert.equal(store.get(issued.credentialId).state, "reserved");
      await assert.rejects(
        api.exportCredential(request, issued.credentialId, f.evidence),
        /NOT_ACTIVE/,
      );
      assert.throws(
        () => store.storeSignedDraft(issued.credentialId, "altered"),
        /IMMUTABLE/,
      );
    } finally {
      store.close();
    }
  }
});
test("issuer assertion authorization is required for activation", async () => {
  const f = await fixture();
  const attacker = await keys.generate({ controller: issuer });
  const pub = await attacker.export({ publicKey: true, includeContext: true });
  const base = f.security.documentLoader;
  f.security.documentLoader = async (url) =>
    url === pub.id
      ? { contextUrl: null, documentUrl: url, document: pub }
      : base(url);
  const { store, api } = open(":memory:", f, authorized, attacker.signer());
  try {
    await assert.rejects(api.issue(request, f.evidence), /KEY_NOT_ACTIVE/);
  } finally {
    store.close();
  }
});

test("draft survives crash before activation and retries recover without changing signed bytes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "issuance-recover-"));
  const path = join(dir, "store.db");
  const f = await fixture();
  try {
    let { store } = open(path, f);
    const original = store.activate.bind(store);
    store.activate = async () => {
      throw new Error("SIMULATED_CRASH");
    };
    let api = new CredentialIssuer({
      store,
      signer: f.key.signer(),
      security: f.security,
    });
    await assert.rejects(api.issue(request, f.evidence), /SIMULATED_CRASH/);
    const reservation = store.reserve(request, "urn:uuid:unused");
    const before = store.get(reservation.credentialId);
    assert.equal(before.state, "reserved");
    assert.equal(typeof before.credential_json, "string");
    store.activate = original;
    store.close();
    ({ store, api } = open(path, f));
    const recovered = await api.issue(request, f.evidence);
    assert.equal(recovered.credentialId, reservation.credentialId);
    assert.equal(
      await api.exportCredential(request, recovered.credentialId, f.evidence),
      before.credential_json,
    );
    store.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("revoked, invalid or missing evidence cannot activate an issued draft", async () => {
  for (const evidenceKind of ["missing", "revoked", "tampered"]) {
    const f = await fixture();
    const { store, api } = open(":memory:", f);
    try {
      let evidence = evidenceKind === "missing" ? null : await f.status(true);
      if (evidenceKind === "tampered") {
        evidence = structuredClone(f.evidence);
        evidence.proof.proofValue = "z123";
      }
      await assert.rejects(api.issue(request, evidence), /VERIFICATION_FAILED/);
      const res = store.reserve(request, "urn:uuid:unused");
      assert.equal(store.get(res.credentialId).state, "reserved");
      await assert.rejects(
        api.exportCredential(request, res.credentialId, f.evidence),
        /NOT_ACTIVE/,
      );
    } finally {
      store.close();
    }
  }
});
test("failed activation does not allocate a missing reservation", async () => {
  const f = await fixture();
  const { store } = open(":memory:", f);
  try {
    await assert.rejects(
      store.activate(request, "urn:uuid:missing", f.evidence),
      /RESERVATION_MISMATCH/,
    );
    assert.equal(store.get("urn:uuid:missing"), undefined);
  } finally {
    store.close();
  }
});

test("concurrent independent processes issue the same source only once", async () => {
  const { spawn } = await import("node:child_process");
  const { writeFile } = await import("node:fs/promises");
  const { fileURLToPath } = await import("node:url");
  const dir = await mkdtemp(join(tmpdir(), "issuance-workers-"));
  const path = join(dir, "store.db");
  const input = join(dir, "synthetic-keys.json");
  const f = await fixture();
  try {
    await writeFile(
      input,
      JSON.stringify({
        key: await f.key.export({
          publicKey: true,
          secretKey: true,
          includeContext: true,
        }),
        publicKey: f.publicKey,
        controller: f.controller,
        request,
        evidence: f.evidence,
        listId,
      }),
    );
    const worker = fileURLToPath(
      new URL("./support/issuance-worker.mjs", import.meta.url),
    );
    const run = () =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [worker, path, input]);
        let out = "",
          err = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("error", reject);
        child.on("close", (code) =>
          code === 0 ? resolve(JSON.parse(out)) : reject(new Error(err)),
        );
      });
    const results = await Promise.all([run(), run()]);
    assert.equal(results[0].credentialId, results[1].credentialId);
    assert.equal(results[0].statusIndex, results[1].statusIndex);
    assert.equal(results[0].state, "active");
    assert.equal(results[1].state, "active");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("correction reservation is durable, idempotent and cannot activate a draft", async () => {
  const dir = await mkdtemp(join(tmpdir(), "correction-reservation-"));
  const path = join(dir, "store.db");
  const f = await fixture();
  let store;
  try {
    let api;
    ({ store, api } = open(path, f));
    const old = await api.issue(request, f.evidence);
    const correction = structuredClone(request);
    correction.sourceVersion = "source-corrected";
    correction.contribution.approvedMinutes = 110;
    const [first, second] = await Promise.all([
      api.requestCorrection(correction, old.credentialId),
      api.requestCorrection(correction, old.credentialId),
    ]);
    assert.equal(first.credentialId, second.credentialId);
    assert.equal(first.state, "pending");
    assert.equal(store.get(old.credentialId).state, "correction_pending");
    assert.equal(
      typeof store.get(first.credentialId).credential_json,
      "string",
    );
    await assert.rejects(
      api.exportCredential(correction, first.credentialId, f.evidence),
      /NOT_ACTIVE/,
    );
    await assert.rejects(
      store.activate(correction, first.credentialId, f.evidence),
      /CORRECTION_PENDING/,
    );
    const conflicting = structuredClone(correction);
    conflicting.contribution.approvedMinutes = 100;
    await assert.rejects(
      api.requestCorrection(conflicting, old.credentialId),
      /CORRECTION_CONFLICT/,
    );
    await assert.rejects(
      api.requestCorrection(
        { ...correction, approved: false },
        old.credentialId,
      ),
      /UNAUTHORIZED/,
    );
    store.close();
    ({ store, api } = open(path, f));
    const recovered = await api.requestCorrection(correction, old.credentialId);
    assert.equal(recovered.credentialId, first.credentialId);
    await assert.rejects(
      api.exportCredential(correction, first.credentialId, f.evidence),
      /NOT_ACTIVE/,
    );
  } finally {
    store?.close();
    await rm(dir, { recursive: true, force: true });
  }
});

function withPublisher(store, f, publisher) {
  return new CredentialIssuer({
    store,
    signer: f.key.signer(),
    security: f.security,
    publisher,
  });
}

test("correction publishes signed evidence after outage and survives restart", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/dist/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const dir = await mkdtemp(join(tmpdir(), "correction-publication-"));
  const path = join(dir, "issuer.sqlite");
  const f = await fixture();
  let { store, api } = open(path, f);
  let publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  const corrected = structuredClone(request);
  corrected.sourceVersion = "corrected";
  corrected.contribution.approvedMinutes = 90;
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const old = await api.issue(request, f.evidence);
    const oldBytes = await api.exportCredential(
      request,
      old.credentialId,
      f.evidence,
    );
    const replacement = await api.requestCorrection(
      corrected,
      old.credentialId,
    );
    const outage = {
      read: publisher.read.bind(publisher),
      compareAndSwap: async () => {
        throw new Error("OUTAGE");
      },
    };
    await assert.rejects(
      withPublisher(store, f, outage).publishRevocation(
        corrected,
        old.credentialId,
      ),
      /OUTAGE/,
    );
    await assert.rejects(
      api.exportCredential(corrected, replacement.credentialId, f.evidence),
      /NOT_ACTIVE/,
    );
    assert.equal(
      store.publication(corrected, old.credentialId).state,
      "pending",
    );
    const outbox = store.publication(corrected, old.credentialId).signed_json;
    store.close();
    publisher.close();
    ({ store, api } = open(path, f));
    publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
    assert.equal(
      store.publication(corrected, old.credentialId).signed_json,
      outbox,
    );
    // A successful acknowledgment without publishing cannot activate the replacement.
    const dishonest = {
      read: publisher.read.bind(publisher),
      compareAndSwap: async () => {},
    };
    await assert.rejects(
      withPublisher(store, f, dishonest).publishRevocation(
        corrected,
        old.credentialId,
      ),
      /READBACK_MISMATCH/,
    );
    await withPublisher(store, f, publisher).publishRevocation(
      corrected,
      old.credentialId,
    );
    await withPublisher(store, f, publisher).publishRevocation(
      corrected,
      old.credentialId,
    );
    const evidence = await publisher.read(listId);
    const newBytes = await api.exportCredential(
      corrected,
      replacement.credentialId,
      evidence,
    );
    const verify = (bytes) =>
      verifyCredential({
        credential: JSON.parse(bytes),
        documentLoader: f.security.documentLoader,
        validateShape: createShapeValidator(schema),
        validateSemantics,
        statusDocument: evidence,
        statusPolicy: { maxAgeMs: f.security.maxAgeMs },
      });
    const oldResult = await verify(oldBytes),
      newResult = await verify(newBytes);
    assert.equal(oldResult.proof, "valid");
    assert.equal(oldResult.status, "revoked");
    assert.equal(newResult.proof, "valid");
    assert.equal(newResult.status, "active");
    assert.equal(newResult.issuerTrust, "not_checked");
    assert.equal(newResult.presenterIdentity, "not_checked");
    assert.equal(newResult.claimAccuracy, "not_checked");
    assert.equal(
      JSON.parse(newBytes).credentialSubject.contribution.approvedMinutes,
      90,
    );
    assert.equal(
      (await api.requestCorrection(corrected, old.credentialId)).credentialId,
      replacement.credentialId,
    );
    store.close();
    publisher.close();
    ({ store, api } = open(path, f));
    publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
    assert.equal(
      await api.exportCredential(
        corrected,
        replacement.credentialId,
        await publisher.read(listId),
      ),
      newBytes,
    );
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("standalone revocation and tenant boundary reject unauthorized access", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const dir = await mkdtemp(join(tmpdir(), "revocation-"));
  const f = await fixture();
  f.security.tenantId = "tenant-a";
  const tenantHistory = new SqliteKeyHistory(":memory:", {
    tenantId: "tenant-a",
    issuer,
    authorize: (actor) => actor === "fixture",
  });
  await tenantHistory.register("fixture", "register-a", f.publicKey);
  tenantHistory.activate("fixture", "activate-a", f.publicKey.id);
  f.security.keyHistory = tenantHistory;
  const tenantRequest = { ...request, tenantId: "tenant-a" };
  const { store, api } = open(join(dir, "issuer.sqlite"), f);
  const publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const issued = await api.issue(tenantRequest, f.evidence);
    await assert.rejects(
      api.requestCorrection(
        { ...tenantRequest, tenantId: "tenant-b" },
        issued.credentialId,
      ),
      /UNAUTHORIZED/,
    );
    assert.throws(
      () =>
        api.requestRevocation(
          { ...tenantRequest, tenantId: "tenant-b" },
          issued.credentialId,
        ),
      /UNAUTHORIZED/,
    );
    assert.throws(
      () =>
        api.requestRevocation(
          { ...tenantRequest, approved: false },
          issued.credentialId,
        ),
      /UNAUTHORIZED/,
    );
    api.requestRevocation(tenantRequest, issued.credentialId);
    api.requestRevocation(tenantRequest, issued.credentialId);
    await withPublisher(store, f, publisher).publishRevocation(
      tenantRequest,
      issued.credentialId,
    );
    assert.equal(store.get(issued.credentialId).state, "revoked");
    await assert.rejects(
      api.exportCredential(
        tenantRequest,
        issued.credentialId,
        await publisher.read(listId),
      ),
      /NOT_ACTIVE/,
    );
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("independent processes cannot reserve unintended replacement credentials", async () => {
  const { spawn } = await import("node:child_process");
  const { writeFile } = await import("node:fs/promises");
  const { fileURLToPath } = await import("node:url");
  const dir = await mkdtemp(join(tmpdir(), "correction-workers-"));
  const path = join(dir, "store.db"),
    input = join(dir, "synthetic.json");
  const f = await fixture();
  let { store, api } = open(path, f);
  try {
    const issued = await api.issue(request, f.evidence);
    store.close();
    const corrected = structuredClone(request);
    corrected.sourceVersion = "concurrent-correction";
    corrected.contribution.approvedMinutes = 90;
    await writeFile(
      input,
      JSON.stringify({
        key: await f.key.export({
          publicKey: true,
          secretKey: true,
          includeContext: true,
        }),
        publicKey: f.publicKey,
        controller: f.controller,
        request: corrected,
        evidence: f.evidence,
        listId,
        oldId: issued.credentialId,
      }),
    );
    const worker = fileURLToPath(
      new URL("./support/issuance-worker.mjs", import.meta.url),
    );
    const run = () =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [worker, path, input]);
        let out = "",
          err = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("error", reject);
        child.on("close", (code) =>
          code === 0 ? resolve(JSON.parse(out)) : reject(new Error(err)),
        );
      });
    const [a, b] = await Promise.all([run(), run()]);
    assert.equal(a.credentialId, b.credentialId);
    assert.equal(a.statusIndex, b.statusIndex);
    ({ store, api } = open(path, f));
    assert.equal(store.get(a.credentialId).state, "reserved");
    assert.equal(
      store.publication(corrected, issued.credentialId).state,
      "pending",
    );
  } finally {
    try {
      store.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

test("invalid, stale, substituted and rolled-back publication evidence is rejected", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const dir = await mkdtemp(join(tmpdir(), "publication-evidence-"));
  const f = await fixture();
  const { store, api } = open(join(dir, "issuer.sqlite"), f);
  const publisher = new SqliteStatusPublisher(join(dir, "publication.sqlite"));
  const correction = structuredClone(request);
  correction.sourceVersion = "evidence-correction";
  correction.contribution.approvedMinutes = 90;
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const issued = await api.issue(request, f.evidence);
    const replacement = await api.requestCorrection(
      correction,
      issued.credentialId,
    );
    const changed = structuredClone(f.evidence);
    changed.credentialSubject.encodedList = "uAAAA";
    const wrong = structuredClone(f.evidence);
    wrong.issuer = "https://wrong.example/issuer";
    const stale = structuredClone(f.evidence);
    stale.validFrom = "2020-01-01T00:00:00Z";
    for (const document of [changed, wrong, stale, null]) {
      await assert.rejects(
        withPublisher(store, f, {
          read: async () => document,
          compareAndSwap: async () => {},
        }).publishRevocation(correction, issued.credentialId),
        /PUBLICATION_BASE_INVALID/,
      );
      assert.equal(store.get(replacement.credentialId).state, "reserved");
    }
    // An equal-time, differently signed list is equivocation and rejected by the durable observer.
    const equivocation = await f.status(true);
    equivocation.validFrom = f.evidence.validFrom;
    // The altered proof is also invalid; neither failure can authorize publication.
    await assert.rejects(
      withPublisher(store, f, {
        read: async () => equivocation,
        compareAndSwap: async () => {},
      }).publishRevocation(correction, issued.credentialId),
      /PUBLICATION_BASE_INVALID/,
    );
    await withPublisher(store, f, publisher).publishRevocation(
      correction,
      issued.credentialId,
    );
    assert.throws(
      () => store.storeSignedDraft(replacement.credentialId, "altered"),
      /IMMUTABLE/,
    );
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("crash after delivery and an expired outbox can be recovered with fresh signed evidence", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const dir = await mkdtemp(join(tmpdir(), "correction-expired-"));
  const f = await fixture();
  f.security.maxAgeMs = 2000;
  let { store, api } = open(join(dir, "issuer.sqlite"), f);
  let publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  const correction = structuredClone(request);
  correction.sourceVersion = "expired-correction";
  correction.contribution.approvedMinutes = 90;
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const old = await api.issue(request, f.evidence);
    const replacement = await api.requestCorrection(
      correction,
      old.credentialId,
    );
    const deliveredThenCrashed = {
      read: publisher.read.bind(publisher),
      compareAndSwap: async (...args) => {
        await publisher.compareAndSwap(...args);
        throw new Error("CRASH_AFTER_DELIVERY");
      },
    };
    await assert.rejects(
      withPublisher(store, f, deliveredThenCrashed).publishRevocation(
        correction,
        old.credentialId,
      ),
      /CRASH_AFTER_DELIVERY/,
    );
    store.close();
    publisher.close();
    await new Promise((resolve) => setTimeout(resolve, 2100));
    ({ store, api } = open(join(dir, "issuer.sqlite"), f));
    publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
    await withPublisher(store, f, publisher).publishRevocation(
      correction,
      old.credentialId,
    );
    assert.equal(store.get(old.credentialId).state, "revoked");
    assert.equal(store.get(replacement.credentialId).state, "active");
    await api.exportCredential(
      correction,
      replacement.credentialId,
      await publisher.read(listId),
    );
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("publication rejects a validly signed rollback and an unauthorized publication signer", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const dir = await mkdtemp(join(tmpdir(), "publication-signers-"));
  const f = await fixture();
  const { store, api } = open(join(dir, "issuer.sqlite"), f);
  const publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  const correction = structuredClone(request);
  correction.sourceVersion = "signer-correction";
  correction.contribution.approvedMinutes = 90;
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const old = await api.issue(request, f.evidence);
    await api.requestCorrection(correction, old.credentialId);
    const oldList = structuredClone(f.evidence);
    delete oldList.proof;
    oldList.validFrom = new Date(
      Date.parse(f.evidence.validFrom) - 1000,
    ).toISOString();
    const rollback = await vc.issue({
      credential: oldList,
      suite: new DataIntegrityProof({ signer: f.key.signer(), cryptosuite }),
      documentLoader: f.security.documentLoader,
    });
    const rollbackPublisher = {
      read: async () => rollback,
      compareAndSwap: async () => {},
    };
    await assert.rejects(
      withPublisher(store, f, rollbackPublisher).publishRevocation(
        correction,
        old.credentialId,
      ),
      /PUBLICATION_BASE_INVALID/,
    );
    const attacker = await keys.generate({ controller: issuer });
    const pub = await attacker.export({
      publicKey: true,
      includeContext: true,
    });
    const originalLoader = f.security.documentLoader;
    const badSecurity = {
      ...f.security,
      documentLoader: async (url) =>
        url === pub.id
          ? { contextUrl: null, documentUrl: url, document: pub }
          : originalLoader(url),
    };
    const bad = new CredentialIssuer({
      store,
      signer: attacker.signer(),
      security: badSecurity,
      publisher,
    });
    await assert.rejects(
      bad.publishRevocation(correction, old.credentialId),
      /KEY_NOT_ACTIVE/,
    );
    assert.equal(store.get(old.credentialId).state, "correction_pending");
    assert.deepEqual(await publisher.read(listId), f.evidence);
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("serialized publications retain prior revocations", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const { verifyStatus } = await import("../packages/verifier/dist/status.mjs");
  const dir = await mkdtemp(join(tmpdir(), "publication-queue-"));
  const f = await fixture();
  const { store, api } = open(join(dir, "issuer.sqlite"), f);
  const publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  const second = structuredClone(request);
  second.sourceVersion = "second-source";
  second.contribution.start = "2025-01-02T09:00:00Z";
  second.contribution.end = "2025-01-02T12:00:00Z";
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const a = await api.issue(request, f.evidence);
    const b = await api.issue(second, f.evidence);
    const ca = JSON.parse(
      await api.exportCredential(request, a.credentialId, f.evidence),
    );
    const cb = JSON.parse(
      await api.exportCredential(second, b.credentialId, f.evidence),
    );
    api.requestRevocation(request, a.credentialId);
    api.requestRevocation(second, b.credentialId);
    const publishing = withPublisher(store, f, publisher);
    await assert.rejects(
      publishing.publishRevocation(second, b.credentialId),
      /PUBLICATION_QUEUE_BLOCKED/,
    );
    await publishing.publishRevocation(request, a.credentialId);
    await publishing.publishRevocation(second, b.credentialId);
    const evidence = await publisher.read(listId);
    for (const credential of [ca, cb])
      assert.equal(
        (
          await verifyStatus({
            credential,
            statusDocument: evidence,
            documentLoader: f.security.documentLoader,
            maxAgeMs: f.security.maxAgeMs,
          })
        ).status,
        "revoked",
      );
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("legacy records cannot be claimed by the first non-default tenant", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const dir = await mkdtemp(join(tmpdir(), "legacy-tenant-"));
  const path = join(dir, "issuer.sqlite");
  const f = await fixture();
  let { store, api } = open(path, f);
  try {
    const old = await api.issue(request, f.evidence);
    store.close();
    const db = new DatabaseSync(path);
    db.exec("DELETE FROM issuer_scope");
    db.close();
    const other = { ...f, security: { ...f.security, tenantId: "tenant-b" } };
    ({ store, api } = open(path, other));
    const correction = {
      ...request,
      tenantId: "tenant-b",
      sourceVersion: "stolen-correction",
    };
    await assert.rejects(
      api.requestCorrection(correction, old.credentialId),
      /UNAUTHORIZED/,
    );
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a previously observed baseline can be refreshed after a prolonged read outage", async () => {
  const { SqliteStatusPublisher } =
    await import("../packages/issuer/dist/publication-store.mjs");
  const dir = await mkdtemp(join(tmpdir(), "baseline-expired-"));
  const f = await fixture();
  f.security.maxAgeMs = 2000;
  let { store, api } = open(join(dir, "issuer.sqlite"), f);
  let publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
  const correction = structuredClone(request);
  correction.sourceVersion = "baseline-outage";
  correction.contribution.approvedMinutes = 90;
  try {
    await publisher.compareAndSwap(listId, null, f.evidence);
    const old = await api.issue(request, f.evidence);
    const replacement = await api.requestCorrection(
      correction,
      old.credentialId,
    );
    const outage = {
      read: async () => {
        throw new Error("READ_OUTAGE");
      },
      compareAndSwap: async () => {},
    };
    await assert.rejects(
      withPublisher(store, f, outage).publishRevocation(
        correction,
        old.credentialId,
      ),
      /READ_OUTAGE/,
    );
    store.close();
    publisher.close();
    await new Promise((resolve) => setTimeout(resolve, 2100));
    ({ store, api } = open(join(dir, "issuer.sqlite"), f));
    publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
    await withPublisher(store, f, publisher).publishRevocation(
      correction,
      old.credentialId,
    );
    await api.exportCredential(
      correction,
      replacement.credentialId,
      await publisher.read(listId),
    );
    assert.equal(store.get(old.credentialId).state, "revoked");
  } finally {
    store.close();
    publisher.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("historical proof requires authenticated credential-bound evidence and survives rotation", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { SqliteKeyHistory } =
    await import("../packages/verifier/dist/key-history.mjs");
  const { LocalEvidenceAuthority } =
    await import("../packages/verifier/dist/historical-evidence.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/dist/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const dir = await mkdtemp(join(tmpdir(), "historical-verification-"));
  const f = await fixture();
  const config = {
    tenantId: "default",
    issuer,
    authorize: (actor) => actor === "admin",
  };
  let history = new SqliteKeyHistory(join(dir, "history.sqlite"), config);
  const { publicKey: authorityPublic, privateKey: authorityPrivate } =
    generateKeyPairSync("ed25519");
  let store, authority;
  try {
    await history.register("admin", "register-a", f.publicKey);
    history.activate("admin", "activate-a", f.publicKey.id);
    f.security.keyHistory = history;
    let api;
    ({ store, api } = open(join(dir, "issuer.sqlite"), f));
    const old = await api.issue(request, f.evidence);
    const credential = JSON.parse(
      await api.exportCredential(request, old.credentialId, f.evidence),
    );
    authority = new LocalEvidenceAuthority({
      path: join(dir, "evidence.sqlite"),
      authorityId: "urn:synthetic:authority",
      privateKey: authorityPrivate,
      history,
      documentLoader: f.security.documentLoader,
    });
    f.controller.assertionMethod = [];
    await assert.rejects(
      authority.attest(credential),
      /CONTROLLER_INVALID|KEY_NOT_AUTHORIZED/,
    );
    f.controller.assertionMethod = [f.publicKey];
    const evidence = await authority.attest(credential);
    assert.equal(await authority.attest(credential), evidence);
    const { DatabaseSync } = await import("node:sqlite");
    const evidenceDb = new DatabaseSync(join(dir, "evidence.sqlite"));
    assert.throws(
      () => evidenceDb.exec("UPDATE historical_evidence SET token='altered'"),
      /IMMUTABLE_EVIDENCE/,
    );
    assert.throws(
      () => evidenceDb.exec("DELETE FROM historical_evidence"),
      /IMMUTABLE_EVIDENCE/,
    );
    evidenceDb.close();
    await new Promise((resolve) => setTimeout(resolve, 5));
    const b = await keys.generate({ controller: issuer }),
      pubB = await b.export({ publicKey: true, includeContext: true });
    await history.register("admin", "register-b", pubB);
    history.rotate("admin", "rotate", f.publicKey.id, pubB.id);
    f.controller.assertionMethod = [pubB];
    const base = f.security.documentLoader;
    f.security.documentLoader = async (url) =>
      url === pubB.id
        ? { document: pubB, contextUrl: null, documentUrl: url }
        : base(url);
    const list = new BitstringStatusList({ length: 131072 });
    const unsigned = await createCredential({
      id: listId,
      list,
      statusPurpose: "revocation",
    });
    const now = Date.now();
    Object.assign(unsigned, {
      issuer,
      validFrom: new Date(now).toISOString(),
      validUntil: new Date(now + 3600000).toISOString(),
    });
    const currentStatus = await vc.issue({
      credential: unsigned,
      suite: new DataIntegrityProof({ signer: b.signer(), cryptosuite }),
      documentLoader: f.security.documentLoader,
    });
    const nextRequest = structuredClone(request);
    nextRequest.sourceVersion = "after-rotation";
    nextRequest.contribution.start = "2025-01-02T09:00:00Z";
    nextRequest.contribution.end = "2025-01-02T12:00:00Z";
    await assert.rejects(
      api.issue(nextRequest, currentStatus),
      /KEY_NOT_ACTIVE/,
    );
    store.close();
    ({ store, api } = open(
      join(dir, "issuer.sqlite"),
      f,
      authorized,
      b.signer(),
    ));
    const issuedB = await api.issue(nextRequest, currentStatus);
    assert.equal(issuedB.state, "active");
    const bytesB = await api.exportCredential(
      nextRequest,
      issuedB.credentialId,
      currentStatus,
    );
    assert.equal(JSON.parse(bytesB).proof.verificationMethod, pubB.id);
    const credentialB = JSON.parse(bytesB);
    const evidenceB = await authority.attest(credentialB);
    const currentResult = await verifyCredential({
      credential: credentialB,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: { mode: "current", tenantId: "default", history },
    });
    assert.equal(currentResult.proof, "valid");
    assert.equal(currentResult.issuerAuthorization, "valid");
    assert.equal(currentResult.status, "active");
    const unavailableHistory = {
      issuer,
      tenantId: "default",
      checkpointValue: () => {
        throw new Error("OFFLINE");
      },
    };
    const unavailable = await verifyCredential({
      credential: credentialB,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "current",
        tenantId: "default",
        history: unavailableHistory,
      },
    });
    assert.equal(unavailable.proof, "valid");
    assert.equal(unavailable.issuerAuthorization, "unknown");
    assert.equal(unavailable.status, "unknown");
    const noHistory = await verifyCredential({
      credential: credentialB,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: { mode: "current" },
    });
    assert.equal(noHistory.proof, "valid");
    assert.equal(noHistory.issuerAuthorization, "unknown");
    const mismatched = await verifyCredential({
      credential: credentialB,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        tenantId: "default",
        history,
        evidence,
        authority: {
          authorityId: "urn:synthetic:authority",
          publicKey: authorityPublic,
        },
      },
    });
    assert.equal(mismatched.proof, "valid");
    assert.equal(mismatched.issuerAuthorization, "invalid");

    const args = {
      credential,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      historicalPolicy: {
        mode: "historical",
        tenantId: "default",
        history,
        evidence,
        authority: {
          authorityId: "urn:synthetic:authority",
          publicKey: authorityPublic,
        },
      },
    };
    const verified = await verifyCredential(args);
    assert.equal(verified.proof, "valid");
    assert.equal(verified.issuerAuthorization, "valid");
    assert.equal(verified.status, "active");
    assert.equal(verified.issuerTrust, "not_checked");
    assert.equal(verified.presenterIdentity, "not_checked");
    const retiredCurrent = await verifyCredential({
      ...args,
      historicalPolicy: undefined,
      authorizationPolicy: { mode: "current", tenantId: "default", history },
    });
    assert.equal(retiredCurrent.proof, "valid");
    assert.equal(retiredCurrent.issuerAuthorization, "invalid");
    const tampered = structuredClone(credential);
    tampered.credentialSubject.contribution.approvedMinutes = 100;
    const badProof = await verifyCredential({ ...args, credential: tampered });
    assert.equal(badProof.proof, "unknown");
    assert.notEqual(badProof.issuerAuthorization, "valid");
    const wrong = structuredClone(credential);
    wrong.id = "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    delete wrong.proof;
    const backdated = await vc.issue({
      credential: wrong,
      suite: new DataIntegrityProof({
        signer: f.key.signer(),
        cryptosuite,
        date: "2025-01-01T00:00:00Z",
      }),
      documentLoader: f.security.documentLoader,
    });
    assert.equal(backdated.proof.created, "2025-01-01T00:00:00Z");
    const rejected = await verifyCredential({ ...args, credential: backdated });
    assert.equal(rejected.proof, "valid");
    assert.equal(rejected.issuerAuthorization, "invalid");
    await assert.rejects(authority.attest(backdated), /KEY_NOT_ACTIVE/);
    assert.equal(
      (
        await verifyCredential({
          ...args,
          historicalPolicy: {
            ...args.historicalPolicy,
            evidence: evidence + "x",
          },
        })
      ).issuerAuthorization,
      "unknown",
    );
    assert.equal(
      (
        await verifyCredential({
          ...args,
          historicalPolicy: { ...args.historicalPolicy, tenantId: "other" },
        })
      ).issuerAuthorization,
      "unknown",
    );
    const tokenParts = evidence.split(".");
    const alteredSignature = Buffer.from(tokenParts[2], "base64url");
    alteredSignature[0] ^= 1;
    const forgedToken = `${tokenParts[0]}.${tokenParts[1]}.${alteredSignature.toString("base64url")}`;
    for (const policy of [
      { ...args.historicalPolicy, evidence: forgedToken },
      { ...args.historicalPolicy, evidence: undefined },
      {
        ...args.historicalPolicy,
        authority: {
          ...args.historicalPolicy.authority,
          publicKey: generateKeyPairSync("ed25519").publicKey,
        },
      },
      {
        ...args.historicalPolicy,
        authority: { ...args.historicalPolicy.authority, maxAgeMs: 1 },
      },
    ]) {
      const failed = await verifyCredential({
        ...args,
        historicalPolicy: policy,
      });
      assert.equal(failed.proof, "valid");
      assert.equal(failed.issuerAuthorization, "unknown");
    }
    const compromiseAt = new Date().toISOString();
    history.compromise("admin", "compromise-a", f.publicKey.id, compromiseAt);
    assert.equal((await verifyCredential(args)).issuerAuthorization, "valid");
    // An independently witnessed old credential remains correctable after rotation.
    const { SqliteStatusPublisher } =
      await import("../packages/issuer/dist/publication-store.mjs");
    const publisher = new SqliteStatusPublisher(join(dir, "published.sqlite"));
    try {
      await publisher.compareAndSwap(listId, null, currentStatus);
      store.close();
      f.security.historicalEvidence = {
        getEvidence: (value) => authority.getEvidence(value),
        authority: {
          authorityId: "urn:synthetic:authority",
          publicKey: authorityPublic,
        },
      };
      ({ store } = open(join(dir, "issuer.sqlite"), f, authorized, b.signer()));
      api = new CredentialIssuer({
        store,
        signer: b.signer(),
        security: f.security,
        publisher,
      });
      const correction = structuredClone(request);
      correction.sourceVersion = "correction-after-rotation";
      correction.contribution.approvedMinutes = 90;
      const replacement = await api.requestCorrection(
        correction,
        old.credentialId,
      );
      await api.publishRevocation(correction, old.credentialId);
      const published = await publisher.read(listId);
      const corrected = await api.exportCredential(
        correction,
        replacement.credentialId,
        published,
      );
      assert.equal(
        JSON.parse(corrected).credentialSubject.contribution.approvedMinutes,
        90,
      );
      const oldStatus = await verifyCredential({
        ...args,
        statusDocument: published,
      });
      assert.equal(oldStatus.issuerAuthorization, "valid");
      assert.equal(oldStatus.status, "revoked");
    } finally {
      publisher.close();
    }
    history.compromise("admin", "compromise-b-unknown", pubB.id);
    const compromisedB = await verifyCredential({
      credential: credentialB,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: currentStatus,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        tenantId: "default",
        history,
        evidence: evidenceB,
        authority: {
          authorityId: "urn:synthetic:authority",
          publicKey: authorityPublic,
        },
      },
    });
    assert.equal(compromisedB.proof, "valid");
    assert.equal(compromisedB.issuerAuthorization, "invalid");
    assert.equal(compromisedB.status, "unknown");
    await assert.rejects(
      api.issue(
        { ...nextRequest, sourceVersion: "after-compromise" },
        currentStatus,
      ),
      /KEY_NOT_ACTIVE/,
    );
    const checkpoint = history.checkpointValue();
    authority.close();
    authority = undefined;
    history.close();
    const { writeFile } = await import("node:fs/promises");
    const { spawn } = await import("node:child_process");
    const { fileURLToPath } = await import("node:url");
    const input = join(dir, "restart.json");
    await writeFile(
      input,
      JSON.stringify({
        issuer,
        historyPath: join(dir, "history.sqlite"),
        evidencePath: join(dir, "evidence.sqlite"),
        checkpoint,
        credential,
        evidence,
        status: currentStatus,
        controller: f.controller,
        publicKey: pubB,
        authorityPrivate: authorityPrivate.export({
          type: "pkcs8",
          format: "pem",
        }),
        authorityPublic: authorityPublic.export({
          type: "spki",
          format: "pem",
        }),
      }),
    );
    const worker = fileURLToPath(
      new URL("./support/key-history-restart.mjs", import.meta.url),
    );
    const restarted = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [worker, input]);
      let out = "",
        err = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (err += d));
      child.on("error", reject);
      child.on("close", (code) =>
        code === 0 ? resolve(JSON.parse(out)) : reject(new Error(err)),
      );
    });
    assert.deepEqual(restarted, {
      proof: "valid",
      authorization: "valid",
      status: "unknown",
      evidenceRecovered: true,
    });
    history = new SqliteKeyHistory(join(dir, "history.sqlite"), {
      ...config,
      checkpoint,
    });
    authority = new LocalEvidenceAuthority({
      path: join(dir, "evidence.sqlite"),
      authorityId: "urn:synthetic:authority",
      privateKey: authorityPrivate,
      history,
      documentLoader: f.security.documentLoader,
    });
    assert.equal(authority.getEvidence(credential), evidence);
    assert.equal(
      (
        await verifyCredential({
          ...args,
          historicalPolicy: { ...args.historicalPolicy, history },
        })
      ).issuerAuthorization,
      "valid",
    );
  } finally {
    authority?.close();
    store?.close();
    try {
      history.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

test("signed observation after a known compromise cannot authorize a backdated credential", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { LocalEvidenceAuthority, authenticateHistoricalEvidence } =
    await import("../packages/verifier/dist/historical-evidence.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/dist/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const dir = await mkdtemp(join(tmpdir(), "observed-after-compromise-"));
  const f = await fixture(),
    { store, api } = open(join(dir, "issuer.sqlite"), f);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const authority = new LocalEvidenceAuthority({
    path: join(dir, "evidence.sqlite"),
    authorityId: "urn:synthetic:authority",
    privateKey,
    history: f.history,
    documentLoader: f.security.documentLoader,
  });
  try {
    const issued = await api.issue(request, f.evidence);
    const credential = JSON.parse(
      await api.exportCredential(request, issued.credentialId, f.evidence),
    );
    const evidence = await authority.attest(credential);
    const claims = authenticateHistoricalEvidence(evidence, {
      authorityId: "urn:synthetic:authority",
      publicKey,
    });
    f.history.compromise(
      "fixture",
      "compromise",
      f.publicKey.id,
      new Date(Date.parse(claims.independentlyObservedAt) - 1).toISOString(),
    );
    const result = await verifyCredential({
      credential,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: f.evidence,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        tenantId: "default",
        history: f.history,
        evidence,
        authority: { authorityId: "urn:synthetic:authority", publicKey },
      },
    });
    assert.equal(result.proof, "valid");
    assert.equal(result.issuerAuthorization, "invalid");
    assert.equal(result.status, "unknown");
  } finally {
    authority.close();
    store.close();
    f.history.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("revoked historical keys require prior independent evidence and cannot sign new credentials", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { LocalEvidenceAuthority } =
    await import("../packages/verifier/dist/historical-evidence.mjs");
  const { verifyCredential } =
    await import("../packages/verifier/dist/verify.mjs");
  const { createShapeValidator } =
    await import("../packages/core/dist/schema.js");
  const { validateSemantics } = await import("../packages/core/dist/index.js");
  const dir = await mkdtemp(join(tmpdir(), "revoked-history-"));
  const f = await fixture(),
    { store, api } = open(join(dir, "issuer.sqlite"), f);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const authority = new LocalEvidenceAuthority({
    path: join(dir, "evidence.sqlite"),
    authorityId: "urn:synthetic:authority",
    privateKey,
    history: f.history,
    documentLoader: f.security.documentLoader,
  });
  try {
    const issued = await api.issue(request, f.evidence);
    const credential = JSON.parse(
      await api.exportCredential(request, issued.credentialId, f.evidence),
    );
    const evidence = await authority.attest(credential);
    await new Promise((resolve) => setTimeout(resolve, 5));
    f.history.revoke("fixture", "revoke", f.publicKey.id);
    const args = {
      credential,
      documentLoader: f.security.documentLoader,
      validateShape: createShapeValidator(schema),
      validateSemantics,
      statusDocument: f.evidence,
      statusPolicy: { maxAgeMs: 3600000 },
      authorizationPolicy: {
        mode: "historical",
        tenantId: "default",
        history: f.history,
        evidence,
        authority: { authorityId: "urn:synthetic:authority", publicKey },
      },
    };
    const result = await verifyCredential(args);
    assert.equal(result.proof, "valid");
    assert.equal(result.issuerAuthorization, "valid");
    assert.equal(result.status, "unknown");
    const missing = await verifyCredential({
      ...args,
      authorizationPolicy: { ...args.authorizationPolicy, evidence: undefined },
    });
    assert.equal(missing.issuerAuthorization, "unknown");
    await assert.rejects(
      api.issue({ ...request, sourceVersion: "after-revocation" }, f.evidence),
      /KEY_NOT_ACTIVE/,
    );
  } finally {
    authority.close();
    store.close();
    f.history.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("status becomes indeterminate if key history changes during verification", async () => {
  const { verifyStatus } = await import("../packages/verifier/dist/status.mjs");
  const f = await fixture();
  const { store, api } = open(":memory:", f);
  try {
    const issued = await api.issue(request, f.evidence);
    const credential = JSON.parse(
      await api.exportCredential(request, issued.credentialId, f.evidence),
    );
    let changed = false;
    const loader = async (url) => {
      if (url === f.publicKey.id && !changed) {
        changed = true;
        f.history.compromise("fixture", "during-status", f.publicKey.id);
      }
      return f.security.documentLoader(url);
    };
    const result = await verifyStatus({
      credential,
      statusDocument: f.evidence,
      documentLoader: loader,
      maxAgeMs: 3600000,
      keyHistory: f.history,
      tenantId: "default",
    });
    assert.equal(result.status, "unknown");
    assert.equal(result.reason, "STATUS_HISTORY_CHANGED");
  } finally {
    store.close();
    f.history.close();
  }
});

test("issuer cannot substitute different key material under an active method identifier", async () => {
  const f = await fixture();
  const attacker = await keys.generate({
    controller: issuer,
    id: f.publicKey.id,
  });
  const substituted = await attacker.export({
    publicKey: true,
    includeContext: true,
  });
  const originalLoader = f.security.documentLoader;
  f.security.documentLoader = async (url) =>
    url === f.publicKey.id
      ? { document: substituted, documentUrl: url, contextUrl: null }
      : originalLoader(url);
  f.controller.assertionMethod = [substituted];
  const unsigned = structuredClone(f.evidence);
  delete unsigned.proof;
  const forgedStatus = await vc.issue({
    credential: unsigned,
    suite: new DataIntegrityProof({ signer: attacker.signer(), cryptosuite }),
    documentLoader: f.security.documentLoader,
  });
  const { store, api } = open(":memory:", f, authorized, attacker.signer());
  try {
    await assert.rejects(
      api.issue(request, forgedStatus),
      /CREDENTIAL_VERIFICATION_FAILED/,
    );
    const reserved = store.reserve(request, "urn:uuid:unused");
    assert.equal(store.get(reserved.credentialId).state, "reserved");
    await assert.rejects(
      api.exportCredential(request, reserved.credentialId, forgedStatus),
      /NOT_ACTIVE/,
    );
  } finally {
    store.close();
    f.history.close();
  }
});
