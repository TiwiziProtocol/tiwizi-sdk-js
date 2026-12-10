import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateHistoricalAuthorization } from "../packages/verifier/src/key-policy.mjs";
const now = new Date("2026-01-01T00:00:00Z");
const evidence = {
  issuer: "https://issuer.example.org",
  verificationMethod: "https://issuer.example.org#old",
  purpose: "assertionMethod",
  authorizedFrom: "2024-01-01T00:00:00Z",
  authorizedUntil: "2025-01-01T00:00:00Z",
  independentlyObservedAt: "2024-06-01T00:00:00Z",
};
const args = {
  issuer: evidence.issuer,
  verificationMethod: evidence.verificationMethod,
  evidence,
  authenticateEvidence: async () => true,
  now,
};
test("rotated keys require independently authenticated historical time", async () => {
  assert.equal(
    (await evaluateHistoricalAuthorization({ ...args, policy: "current" }))
      .authorization,
    "invalid",
  );
  assert.equal(
    (await evaluateHistoricalAuthorization({ ...args, policy: "historical" }))
      .authorization,
    "valid",
  );
  const untrusted = {
    ...evidence,
    independentlyObservedAt: undefined,
    created: "2024-06-01T00:00:00Z",
  };
  assert.equal(
    (
      await evaluateHistoricalAuthorization({
        ...args,
        evidence: untrusted,
        policy: "historical",
      })
    ).authorization,
    "unknown",
  );
});
test("compromise and unauthenticated evidence fail closed", async () => {
  assert.equal(
    (
      await evaluateHistoricalAuthorization({
        ...args,
        policy: "historical",
        evidence: { ...evidence, compromisedFrom: "2024-05-01T00:00:00Z" },
      })
    ).authorization,
    "invalid",
  );
  assert.equal(
    (
      await evaluateHistoricalAuthorization({
        ...args,
        policy: "historical",
        authenticateEvidence: async () => false,
      })
    ).authorization,
    "unknown",
  );
});

test("key history enforces idempotent scoped rotation and survives restart", async () => {
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const keys = await import("@digitalbazaar/ed25519-multikey");
  const { SqliteKeyHistory } =
    await import("../packages/verifier/src/key-history.mjs");
  const dir = await mkdtemp(join(tmpdir(), "key-history-"));
  const issuer = "https://issuer.example.org/org",
    path = join(dir, "history.sqlite");
  const a = await keys.generate({ controller: issuer }),
    b = await keys.generate({ controller: issuer });
  const pubA = await a.export({ publicKey: true, includeContext: true }),
    pubB = await b.export({ publicKey: true, includeContext: true });
  const config = {
    tenantId: "synthetic",
    issuer,
    authorize: (actor) => actor === "admin",
  };
  let history = new SqliteKeyHistory(path, config);
  try {
    await assert.rejects(history.register("wrong", "a", pubA), /UNAUTHORIZED/);
    await history.register("admin", "a", pubA);
    await history.register("admin", "a", pubA);
    await assert.rejects(
      history.register("admin", "alias", { ...pubA, id: `${issuer}#alias` }),
      /KEY_MATERIAL_REUSED/,
    );
    history.activate("admin", "activate-a", pubA.id);
    history.activate("admin", "activate-a", pubA.id);
    await history.register("admin", "b", pubB);
    const { DatabaseSync } = await import("node:sqlite");
    const rawDb = new DatabaseSync(path);
    assert.throws(
      () => rawDb.exec("UPDATE key_events SET payload='{}'"),
      /IMMUTABLE_HISTORY/,
    );
    assert.throws(
      () => rawDb.exec("DELETE FROM key_events"),
      /IMMUTABLE_HISTORY/,
    );
    rawDb.close();
    const before = history.checkpointValue();
    history.rotate("admin", "rotation", pubA.id, pubB.id);
    history.rotate("admin", "rotation", pubA.id, pubB.id);
    assert.equal(history.getKey(pubA.id).state, "retired");
    assert.equal(history.getKey(pubB.id).state, "active");
    assert.throws(
      () => history.assertActive(issuer, "other", pubB.id),
      /UNAUTHORIZED/,
    );
    assert.throws(
      () => history.assertActive(issuer, "synthetic", pubA.id),
      /KEY_NOT_ACTIVE/,
    );
    const after = history.checkpointValue();
    history.close();
    history = new SqliteKeyHistory(path, { ...config, checkpoint: before });
    assert.deepEqual(history.checkpointValue(), after);
    history.close();
    assert.throws(
      () =>
        new SqliteKeyHistory(path, {
          ...config,
          checkpoint: { ...after, seq: after.seq + 1 },
        }),
      /HISTORY_ROLLBACK/,
    );
  } finally {
    try {
      history.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

test("key history rejects concurrent competing activations and restored older state", async () => {
  const { mkdtemp, rm, copyFile, writeFile } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { spawn } = await import("node:child_process");
  const keys = await import("@digitalbazaar/ed25519-multikey");
  const { SqliteKeyHistory } =
    await import("../packages/verifier/src/key-history.mjs");
  const dir = await mkdtemp(join(tmpdir(), "history-race-"));
  const path = join(dir, "history.sqlite"),
    issuer = "https://issuer.example.org/org";
  const config = {
    tenantId: "tenant-a",
    issuer,
    authorize: (actor) => actor === "admin",
  };
  let history = new SqliteKeyHistory(path, config);
  try {
    const a = await keys.generate({ controller: issuer }),
      b = await keys.generate({ controller: issuer });
    const pa = await a.export({ publicKey: true, includeContext: true }),
      pb = await b.export({ publicKey: true, includeContext: true });
    await history.register("admin", "a", pa);
    await history.register("admin", "b", pb);
    history.close();
    const worker = join(dir, "worker.mjs");
    await writeFile(
      worker,
      `import {SqliteKeyHistory} from ${JSON.stringify(new URL("../packages/verifier/src/key-history.mjs", import.meta.url).href)};const h=new SqliteKeyHistory(process.argv[2],{tenantId:'tenant-a',issuer:'https://issuer.example.org/org',authorize:a=>a==='admin'});try{h.activate('admin',process.argv[3],process.argv[4]);process.stdout.write('ok')}catch(e){process.stdout.write(e.message)}finally{h.close()}`,
    );
    const run = (op, id) =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [worker, path, op, id]);
        let out = "",
          err = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("error", reject);
        child.on("close", (code) =>
          code === 0 ? resolve(out) : reject(new Error(err)),
        );
      });
    const values = await Promise.all([
      run("activate-a", pa.id),
      run("activate-b", pb.id),
    ]);
    assert.deepEqual(values.sort(), ["INVALID_KEY_TRANSITION", "ok"]);
    history = new SqliteKeyHistory(path, config);
    const active = [pa, pb].find(
      (k) => history.getKey(k.id).state === "active",
    );
    assert.ok(active);
    history.close();
    const backup = join(dir, "backup.sqlite");
    await copyFile(path, backup);
    history = new SqliteKeyHistory(path, config);
    history.retire("admin", "retire", active.id);
    const checkpoint = history.checkpointValue();
    history.close();
    await copyFile(backup, path);
    assert.throws(
      () => new SqliteKeyHistory(path, { ...config, checkpoint }),
      /HISTORY_ROLLBACK/,
    );
  } finally {
    try {
      history.close();
    } catch {}
    await rm(dir, { recursive: true, force: true });
  }
});

test("strict controller validation rejects substituted, conflicting and private methods", async () => {
  const keys = await import("@digitalbazaar/ed25519-multikey");
  const { validatePublicMethod, validateController } =
    await import("../packages/verifier/src/key-history.mjs");
  const issuer = "https://issuer.example.org/org";
  const a = await keys.generate({ controller: issuer }),
    b = await keys.generate({ controller: issuer });
  const pa = await a.export({ publicKey: true, includeContext: true }),
    pb = await b.export({ publicKey: true, includeContext: true });
  await validatePublicMethod(issuer, pa);
  const controller = {
    "@context": "https://www.w3.org/ns/did/v1",
    id: issuer,
    assertionMethod: [pa],
  };
  await validateController(issuer, controller, pa);
  await assert.rejects(
    validateController(
      issuer,
      { ...controller, authentication: [{ ...pb, id: pa.id }] },
      pa,
    ),
    /VERIFICATION_METHOD_MISMATCH/,
  );
  await assert.rejects(
    validateController(
      issuer,
      {
        ...controller,
        assertionMethod: [pa.id],
        verificationMethod: [{ ...pb, id: pa.id }],
      },
      pa,
    ),
    /VERIFICATION_METHOD_MISMATCH/,
  );
  await assert.rejects(
    validateController(
      issuer,
      { ...controller, verificationMethod: [pa, pa] },
      pa,
    ),
    /CONTROLLER_INVALID/,
  );
  await assert.rejects(
    validateController(
      issuer,
      {
        ...controller,
        "@context": [
          "https://www.w3.org/ns/did/v1",
          { assertionMethod: "https://attacker.example/other" },
        ],
      },
      pa,
    ),
    /CONTROLLER_INVALID/,
  );
  await assert.rejects(
    validatePublicMethod(issuer, { ...pa, secretKeyMultibase: "zsecret" }),
    /VERIFICATION_METHOD_INVALID/,
  );
  await assert.rejects(
    validatePublicMethod(issuer, {
      ...pa,
      controller: "https://other.example/",
    }),
    /VERIFICATION_METHOD_INVALID/,
  );
  await assert.rejects(
    validatePublicMethod(issuer, { ...pa, publicKeyMultibase: "z123" }),
    /VERIFICATION_METHOD_INVALID/,
  );
  await assert.rejects(
    validateController(
      issuer,
      { ...controller, assertionMethod: [pa, pa.id] },
      pa,
    ),
    /CONTROLLER_INVALID/,
  );
  await assert.rejects(
    validateController(
      issuer,
      { ...controller, assertionMethod: [{ ...pb, id: pa.id }] },
      pa,
    ),
    /VERIFICATION_METHOD_MISMATCH/,
  );
  await assert.rejects(
    validateController(
      issuer,
      { ...controller, id: "https://other.example/" },
      pa,
    ),
    /CONTROLLER_INVALID/,
  );
});

test("evidence authority rejects reuse of an issuer signing key as its trust anchor", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { mkdtemp, rm } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const keys = await import("@digitalbazaar/ed25519-multikey");
  const { SqliteKeyHistory } =
    await import("../packages/verifier/src/key-history.mjs");
  const { LocalEvidenceAuthority } =
    await import("../packages/verifier/src/historical-evidence.mjs");
  const dir = await mkdtemp(join(tmpdir(), "evidence-anchor-")),
    issuer = "https://issuer.example.org/org";
  const pair = generateKeyPairSync("ed25519");
  const signer = await keys.fromJwk({
    jwk: pair.privateKey.export({ format: "jwk" }),
    controller: issuer,
  });
  const pub = await signer.export({ publicKey: true, includeContext: true });
  const history = new SqliteKeyHistory(join(dir, "history.sqlite"), {
    tenantId: "default",
    issuer,
    authorize: () => true,
  });
  const authority = new LocalEvidenceAuthority({
    path: join(dir, "evidence.sqlite"),
    authorityId: "urn:synthetic:authority",
    privateKey: pair.privateKey,
    history,
    documentLoader: async () => {
      throw Error("not needed");
    },
  });
  try {
    await history.register("admin", "register", pub);
    history.activate("admin", "activate", pub.id);
    const credential = {
      issuer,
      proof: {
        type: "DataIntegrityProof",
        cryptosuite: "eddsa-rdfc-2022",
        proofPurpose: "assertionMethod",
        verificationMethod: pub.id,
      },
    };
    await assert.rejects(
      authority.attest(credential),
      /EVIDENCE_KEY_NOT_INDEPENDENT/,
    );
  } finally {
    authority.close();
    history.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a concurrent process cannot rotate a key until the signing lease finishes", async () => {
  const { mkdtemp, rm, writeFile } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { spawn } = await import("node:child_process");
  const keys = await import("@digitalbazaar/ed25519-multikey");
  const { SqliteKeyHistory } =
    await import("../packages/verifier/src/key-history.mjs");
  const dir = await mkdtemp(join(tmpdir(), "key-lease-")),
    path = join(dir, "history.sqlite"),
    issuer = "https://issuer.example.org/org";
  const history = new SqliteKeyHistory(path, {
    tenantId: "default",
    issuer,
    authorize: (a) => a === "admin",
  });
  try {
    const a = await keys.generate({ controller: issuer }),
      b = await keys.generate({ controller: issuer });
    const pa = await a.export({ publicKey: true, includeContext: true }),
      pb = await b.export({ publicKey: true, includeContext: true });
    await history.register("admin", "a", pa);
    history.activate("admin", "activate", pa.id);
    await history.register("admin", "b", pb);
    let unlock, ready;
    const blocked = new Promise((resolve) => (unlock = resolve)),
      started = new Promise((resolve) => (ready = resolve));
    const data = Buffer.from("synthetic lease check");
    const signing = history.withActiveAsync(
      issuer,
      "default",
      pa.id,
      async () => {
        ready();
        await blocked;
        return a.signer().sign({ data });
      },
    );
    await started;
    const worker = join(dir, "rotate.mjs");
    await writeFile(
      worker,
      `import {SqliteKeyHistory} from ${JSON.stringify(new URL("../packages/verifier/src/key-history.mjs", import.meta.url).href)};const h=new SqliteKeyHistory(process.argv[2],{tenantId:'default',issuer:'https://issuer.example.org/org',authorize:a=>a==='admin'});process.stdout.write('started\\n');try{h.rotate('admin','rotation',process.argv[3],process.argv[4]);process.stdout.write('rotated')}finally{h.close()}`,
    );
    let out = "",
      err = "";
    const child = spawn(process.execPath, [worker, path, pa.id, pb.id]);
    const began = new Promise((resolve, reject) => {
      child.stdout.on("data", (d) => {
        out += d;
        if (out.includes("started\n")) resolve();
      });
      child.on("error", reject);
    });
    child.stderr.on("data", (d) => (err += d));
    const completed = new Promise((resolve, reject) =>
      child.on("close", (code) =>
        code === 0 ? resolve() : reject(new Error(err)),
      ),
    );
    await began;
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(history.getKey(pa.id).state, "active");
    unlock();
    const signature = await signing;
    await completed;
    assert.equal(await a.verifier().verify({ data, signature }), true);
    assert.equal(history.getKey(pa.id).state, "retired");
    assert.equal(history.getKey(pb.id).state, "active");
    assert.match(out, /rotated/);
  } finally {
    history.close();
    await rm(dir, { recursive: true, force: true });
  }
});
