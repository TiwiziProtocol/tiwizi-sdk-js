import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { SqliteIssuanceStore } from "../packages/issuer/dist/sqlite.js";
const request = {
  issuer: "https://issuer.example.org/org",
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
test("reservations persist, reject conflicts and overlapping contributions", async () => {
  const dir = await mkdtemp(join(tmpdir(), "volunteer-test-"));
  const path = join(dir, "store.sqlite");
  try {
    let store = new SqliteIssuanceStore(path, () => true);
    assert.equal(store.reserve(request, "urn:uuid:first").statusIndex, 0);
    assert.equal(store.reserve(request, "urn:uuid:other").result, "duplicate");
    const changed = structuredClone(request);
    changed.contribution.approvedMinutes = 90;
    assert.throws(
      () => store.reserve(changed, "urn:uuid:changed"),
      /IDEMPOTENCY_CONFLICT/,
    );
    const overlap = { ...request, sourceVersion: "other" };
    assert.throws(() => store.reserve(overlap, "urn:uuid:overlap"), /OVERLAP/);
    store.storeSignedDraft("urn:uuid:first", "signed-example");
    assert.throws(
      () => store.storeSignedDraft("urn:uuid:first", "modified"),
      /IMMUTABLE/,
    );
    store.close();
    store = new SqliteIssuanceStore(path, () => true);
    assert.equal(store.reserve(request, "urn:uuid:retry").result, "duplicate");
    assert.equal(store.get("urn:uuid:first").credential_json, "signed-example");
    assert.equal(store.get("urn:uuid:first").state, "reserved");
    store.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
test("unapproved and unauthorized reservation rejected", () => {
  const store = new SqliteIssuanceStore(":memory:", () => false);
  try {
    assert.throws(() => store.reserve(request, "id"), /UNAUTHORIZED/);
    assert.throws(
      () => store.reserve({ ...request, approved: false }, "id"),
      /UNAUTHORIZED/,
    );
  } finally {
    store.close();
  }
});

test("concurrent processes reserve one source version exactly once", async () => {
  const { spawn } = await import("node:child_process");
  const dir = await mkdtemp(join(tmpdir(), "issuer-race-"));
  const path = join(dir, "store.sqlite");
  const { writeFile } = await import("node:fs/promises");
  const worker = join(dir, "worker.mjs");
  const mod = new URL("../packages/issuer/dist/sqlite.js", import.meta.url)
    .href;
  await writeFile(
    worker,
    `import {SqliteIssuanceStore} from ${JSON.stringify(mod)};const store=new SqliteIssuanceStore(process.argv[2],()=>true);const value=store.reserve(${JSON.stringify(request)},process.argv[3]);store.close();process.stdout.write(JSON.stringify(value));`,
  );
  const run = (id) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [worker, path, id]);
      let out = "",
        err = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (err += d));
      child.on("error", reject);
      child.on("close", (code) =>
        code === 0 ? resolve(JSON.parse(out)) : reject(new Error(err)),
      );
    });
  try {
    const results = await Promise.all([run("first"), run("second")]);
    assert.deepEqual(results.map((x) => x.result).sort(), [
      "duplicate",
      "reserved",
    ]);
    assert.equal(results[0].credentialId, results[1].credentialId);
    assert.equal(results[0].statusIndex, results[1].statusIndex);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// Security refresh: the reference status list has 131072 bits. Reservation must refuse an index it cannot
// represent instead of handing it out (which wedged the lifecycle queue for the whole issuer).
test("reservation refuses an index beyond the status list capacity and changes no state", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const dir = await mkdtemp(join(tmpdir(), "volunteer-cap-"));
  const path = join(dir, "store.sqlite");
  try {
    let store = new SqliteIssuanceStore(path, () => true);
    assert.equal(store.reserve(request, "urn:uuid:first").statusIndex, 0);
    store.close();
    const raw = new DatabaseSync(path);
    raw
      .prepare("UPDATE counters SET next_index=131071 WHERE issuer=?")
      .run(request.issuer);
    raw.close();
    store = new SqliteIssuanceStore(path, () => true);
    const last = {
      ...request,
      sourceVersion: "last",
      contribution: {
        ...request.contribution,
        start: "2025-02-01T09:00:00Z",
        end: "2025-02-01T12:00:00Z",
      },
    };
    assert.equal(store.reserve(last, "urn:uuid:last").statusIndex, 131071);
    const over = {
      ...request,
      sourceVersion: "over",
      contribution: {
        ...request.contribution,
        start: "2025-03-01T09:00:00Z",
        end: "2025-03-01T12:00:00Z",
      },
    };
    assert.throws(
      () => store.reserve(over, "urn:uuid:over"),
      /STATUS_LIST_FULL/,
    );
    assert.equal(store.get("urn:uuid:over"), undefined);
    store.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
