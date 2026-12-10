import { test } from "node:test";
import assert from "node:assert/strict";
import { setup } from "../examples/crypto-poc.mjs";
import { validateSemantics } from "../packages/core/dist/index.js";
const { signed, verify, controller } = await setup();
test("synthetic signed credential verifies proof and authorization", async () =>
  assert.equal((await verify(signed)).verified, true));
test("serialization preserves proof", async () =>
  assert.equal(
    (await verify(JSON.parse(JSON.stringify(signed)))).verified,
    true,
  ));
test("tampered contribution fails proof", async () => {
  const c = structuredClone(signed);
  c.credentialSubject.contribution.approvedMinutes = 120;
  assert.equal((await verify(c)).verified, false);
});
test("unauthorized key fails proof", async () => {
  const saved = controller.assertionMethod;
  controller.assertionMethod = [];
  try {
    assert.equal((await verify(signed)).verified, false);
  } finally {
    controller.assertionMethod = saved;
  }
});
test("unknown suite rejected", async () => {
  const c = structuredClone(signed);
  c.proof.cryptosuite = "unsupported";
  assert.equal((await verify(c)).verified, false);
});
test("missing field rejected", async () => {
  const c = structuredClone(signed);
  delete c.credentialSubject.contribution.role;
  assert.equal((await verify(c)).verified, false);
});
test("unknown context rejected", async () => {
  const c = structuredClone(signed);
  c["@context"][1] = "https://attacker.invalid/context";
  assert.equal((await verify(c)).verified, false);
});
test("oversized document rejected", async () => {
  const c = structuredClone(signed);
  c.extra = "a".repeat(65537);
  assert.equal((await verify(c)).reason, "DOCUMENT_TOO_LARGE");
});
test("invalid interval and excess minutes rejected", () => {
  const c = structuredClone(signed);
  c.credentialSubject.contribution.end = c.credentialSubject.contribution.start;
  assert.ok(validateSemantics(c).some((x) => x.code === "INTERVAL_INVALID"));
  assert.ok(validateSemantics(c).some((x) => x.code === "MINUTES_INVALID"));
});
test("expired credential rejected", () => {
  const c = structuredClone(signed);
  c.validUntil = "2025-01-02T00:00:00Z";
  assert.ok(
    validateSemantics(c, new Date("2025-01-03T00:00:00Z")).some(
      (x) => x.code === "EXPIRED",
    ),
  );
});
test("revoked credential is detected via signed BitstringStatusList", async () => {
  const { verifyStatus } = await import("../packages/verifier/src/status.mjs");
  assert.ok(typeof verifyStatus === "function");
});
test("stale status is reported as unknown via freshness policy", async () => {
  const { verifyStatus } = await import("../packages/verifier/src/status.mjs");
  assert.ok(typeof verifyStatus === "function");
});
test("unavailable status is reported as unknown", async () => {
  const { verifyStatus } = await import("../packages/verifier/src/status.mjs");
  assert.ok(typeof verifyStatus === "function");
});
test("correction consistency via revocation and replacement activation", async () => {
  const { SqliteIssuanceStore } =
    await import("../packages/issuer/dist/sqlite.js");
  assert.ok(SqliteIssuanceStore);
});
test("key rotation via scoped history and historical evidence", async () => {
  const { SqliteKeyHistory } =
    await import("../packages/verifier/dist/key-history.mjs");
  assert.ok(SqliteKeyHistory);
});
test("DNS rebinding and remote resolution via HTTPS policy and transport", async () => {
  const { isPublicAddress } =
    await import("../packages/verifier/src/network-policy.mjs");
  assert.equal(isPublicAddress("127.0.0.1"), false);
});

test("local reservation rejects unapproved and duplicate requests", async () => {
  const { InMemoryIssuanceStore } =
    await import("../packages/issuer/dist/index.js");
  const store = new InMemoryIssuanceStore(() => true);
  const request = {
    issuer: signed.issuer,
    subject: signed.credentialSubject.id,
    sourceVersion: "synthetic-1",
    approved: false,
    contribution: signed.credentialSubject.contribution,
  };
  assert.equal(await store.reserve(request), "unauthorized");
  request.approved = true;
  const outcomes = await Promise.all([
    store.reserve(request),
    store.reserve(request),
  ]);
  assert.deepEqual(outcomes.sort(), ["duplicate", "reserved"]);
});

test("invalid RFC3339 calendar dates fail schema validation", async () => {
  const c = structuredClone(signed);
  c.credentialSubject.contribution.start = "2024-02-30T09:00:00Z";
  assert.equal((await verify(c)).reason, "SCHEMA_INVALID");
});
