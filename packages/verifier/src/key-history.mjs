import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import * as multikey from "@digitalbazaar/ed25519-multikey";

const hash = (text) => createHash("sha256").update(text).digest("hex");
const digest = (key) =>
  hash(
    JSON.stringify([key.id, key.controller, key.type, key.publicKeyMultibase]),
  );
export const publicKeyDigest = digest;

function validIssuer(issuer) {
  if (typeof issuer !== "string" || issuer.length > 2048) return false;
  try {
    const url = new URL(issuer);
    return (
      url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.hash &&
      url.href === issuer
    );
  } catch {
    return false;
  }
}
/** Strict public Ed25519 Multikey validation; private key material is forbidden. */
export async function validatePublicMethod(issuer, key) {
  if (
    !validIssuer(issuer) ||
    !key ||
    typeof key !== "object" ||
    Array.isArray(key) ||
    Object.keys(key).some(
      (name) =>
        ![
          "@context",
          "id",
          "type",
          "controller",
          "publicKeyMultibase",
        ].includes(name),
    ) ||
    key["@context"] !== "https://w3id.org/security/multikey/v1" ||
    key.type !== "Multikey" ||
    key.controller !== issuer ||
    typeof key.id !== "string" ||
    key.id.length > 2048 ||
    typeof key.publicKeyMultibase !== "string" ||
    key.publicKeyMultibase.length > 128
  )
    throw new Error("VERIFICATION_METHOD_INVALID");
  let vm;
  try {
    vm = new URL(key.id);
  } catch {
    throw new Error("VERIFICATION_METHOD_INVALID");
  }
  if (
    vm.protocol !== "https:" ||
    key.id === issuer ||
    vm.username ||
    vm.password ||
    vm.origin !== new URL(issuer).origin ||
    vm.href !== key.id
  )
    throw new Error("VERIFICATION_METHOD_INVALID");
  try {
    const imported = await multikey.from(key);
    const raw = await imported.export({ publicKey: true, raw: true });
    const canonical = await imported.export({
      publicKey: true,
      includeContext: true,
    });
    if (
      raw.publicKey.length !== 32 ||
      canonical.publicKeyMultibase !== key.publicKeyMultibase
    )
      throw new Error("KEY_ENCODING_INVALID");
  } catch {
    throw new Error("VERIFICATION_METHOD_INVALID");
  }
  return structuredClone(key);
}

/** SQLite synthetic reference: append-only event history; externally retained checkpoints detect database rollback. */
export class SqliteKeyHistory {
  #db;
  constructor(path, { tenantId, issuer, authorize, checkpoint } = {}) {
    if (
      typeof tenantId !== "string" ||
      !tenantId ||
      tenantId.length > 256 ||
      !validIssuer(issuer) ||
      typeof authorize !== "function"
    )
      throw new Error("KEY_HISTORY_CONFIGURATION_INVALID");
    if (
      checkpoint &&
      (!Number.isSafeInteger(checkpoint.seq) ||
        checkpoint.seq < 0 ||
        typeof checkpoint.digest !== "string" ||
        !/^[a-f0-9]{64}$/.test(checkpoint.digest))
    )
      throw new Error("KEY_CHECKPOINT_INVALID");
    Object.defineProperties(this, {
      tenantId: { value: tenantId, enumerable: true },
      issuer: { value: issuer, enumerable: true },
      authorize: { value: authorize },
      checkpoint: {
        value: checkpoint ? Object.freeze({ ...checkpoint }) : undefined,
      },
    });
    this.pending = Promise.resolve();
    this.#db = new DatabaseSync(path);
    this.#db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS key_events(tenant TEXT NOT NULL, issuer TEXT NOT NULL, seq INTEGER NOT NULL, op_id TEXT NOT NULL, payload TEXT NOT NULL, prev TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(tenant,issuer,seq));
      CREATE TABLE IF NOT EXISTS key_operations(tenant TEXT NOT NULL, issuer TEXT NOT NULL, op_id TEXT NOT NULL, command TEXT NOT NULL, PRIMARY KEY(tenant,issuer,op_id));
      CREATE TRIGGER IF NOT EXISTS key_events_no_update BEFORE UPDATE ON key_events BEGIN SELECT RAISE(ABORT,'IMMUTABLE_HISTORY'); END;
      CREATE TRIGGER IF NOT EXISTS key_events_no_delete BEFORE DELETE ON key_events BEGIN SELECT RAISE(ABORT,'IMMUTABLE_HISTORY'); END;
      CREATE TRIGGER IF NOT EXISTS key_ops_no_update BEFORE UPDATE ON key_operations BEGIN SELECT RAISE(ABORT,'IMMUTABLE_HISTORY'); END;
      CREATE TRIGGER IF NOT EXISTS key_ops_no_delete BEFORE DELETE ON key_operations BEGIN SELECT RAISE(ABORT,'IMMUTABLE_HISTORY'); END;`);
    try {
      this.snapshot();
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }
  close() {
    this.#db.close();
  }
  snapshot() {
    const rows = this.#db
      .prepare(
        "SELECT seq,op_id,payload,prev,digest FROM key_events WHERE tenant=? AND issuer=? ORDER BY seq",
      )
      .all(this.tenantId, this.issuer);
    if (rows.length > 10000) throw new Error("HISTORY_LIMIT");
    let previous = "0".repeat(64);
    const keys = new Map();
    for (const [i, row] of rows.entries()) {
      const actual = hash(
        JSON.stringify([
          this.tenantId,
          this.issuer,
          row.seq,
          row.op_id,
          row.payload,
          previous,
        ]),
      );
      if (row.seq !== i + 1 || row.prev !== previous || row.digest !== actual)
        throw new Error("HISTORY_INTEGRITY_FAILURE");
      if (
        this.checkpoint &&
        row.seq === this.checkpoint.seq &&
        row.digest !== this.checkpoint.digest
      )
        throw new Error("HISTORY_EQUIVOCATION");
      const event = JSON.parse(row.payload);
      const current = keys.get(event.id);
      if (event.type === "register")
        keys.set(event.id, {
          key: event.key,
          state: "registered",
          authorizedFrom: null,
          authorizedUntil: null,
          compromisedFrom: null,
          compromiseUnknown: false,
          revokedFrom: null,
        });
      else if (event.type === "activate")
        Object.assign(current, { state: "active", authorizedFrom: event.at });
      else if (event.type === "retire")
        Object.assign(current, { state: "retired", authorizedUntil: event.at });
      else if (event.type === "revoke")
        Object.assign(current, {
          state: "revoked",
          revokedFrom: event.at,
          authorizedUntil: current.authorizedUntil ?? event.at,
        });
      else if (event.type === "compromise")
        Object.assign(current, {
          state: "compromised",
          compromisedFrom: event.at,
          compromiseUnknown: event.at === null,
          authorizedUntil: current.authorizedUntil ?? event.recordedAt,
        });
      else throw new Error("HISTORY_INTEGRITY_FAILURE");
      previous = actual;
    }
    if (
      this.checkpoint &&
      (rows.length < this.checkpoint.seq ||
        this.checkpoint.seq < 0 ||
        !/^[a-f0-9]{64}$/.test(this.checkpoint.digest))
    )
      throw new Error("HISTORY_ROLLBACK");
    if (this.checkpoint?.seq === 0 && this.checkpoint.digest !== "0".repeat(64))
      throw new Error("HISTORY_EQUIVOCATION");
    return { seq: rows.length, digest: previous, keys };
  }
  getKey(id) {
    const key = this.snapshot().keys.get(id);
    return key ? structuredClone(key) : undefined;
  }
  listKeys() {
    return [...this.snapshot().keys.values()].map((entry) =>
      structuredClone(entry.key),
    );
  }

  checkpointValue() {
    const { seq, digest: d } = this.snapshot();
    return { seq, digest: d };
  }
  assertActive(issuer, tenantId, id) {
    if (issuer !== this.issuer || (tenantId ?? "default") !== this.tenantId)
      throw new Error("UNAUTHORIZED");
    if (this.getKey(id)?.state !== "active") throw new Error("KEY_NOT_ACTIVE");
  }
  /** Hold the writer lock while a synchronous operation attests a currently active key. */
  withActive(issuer, tenantId, id, action) {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      this.assertActive(issuer, tenantId, id);
      const result = action(this.getKey(id));
      if (result && typeof result.then === "function")
        throw new Error("ASYNC_ACTION_UNSUPPORTED");
      this.#db.exec("COMMIT");
      return result;
    } catch (error) {
      this.#db.exec("ROLLBACK");
      throw error;
    }
  }
  /** Serialize local operations and hold the SQLite writer lock across signing and activation. */
  async withActiveAsync(issuer, tenantId, id, action) {
    const prior = this.pending;
    let release;
    this.pending = new Promise((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      this.#db.exec("BEGIN IMMEDIATE");
      try {
        this.assertActive(issuer, tenantId, id);
        const result = await action();
        this.assertActive(issuer, tenantId, id);
        this.#db.exec("COMMIT");
        return result;
      } catch (error) {
        this.#db.exec("ROLLBACK");
        throw error;
      }
    } finally {
      release();
    }
  }
  #mutate(actor, opId, events) {
    if (this.authorize(actor, this.tenantId, this.issuer) !== true)
      throw new Error("UNAUTHORIZED");
    if (typeof opId !== "string" || !opId || opId.length > 256)
      throw new Error("OPERATION_ID_INVALID");
    const command = JSON.stringify(
      events.map(({ type, id, key, at }) => ({
        type,
        id,
        ...(key ? { key } : {}),
        ...(type === "compromise" ? { at } : {}),
      })),
    );
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      if (this.authorize(actor, this.tenantId, this.issuer) !== true)
        throw new Error("UNAUTHORIZED");
      const snap = this.snapshot();
      const existing = this.#db
        .prepare(
          "SELECT command FROM key_operations WHERE tenant=? AND issuer=? AND op_id=?",
        )
        .get(this.tenantId, this.issuer, opId);
      if (existing) {
        if (existing.command !== command)
          throw new Error("IDEMPOTENCY_CONFLICT");
        this.#db.exec("COMMIT");
        return;
      }
      const emitted = events
        .map(
          (event) =>
            event.recordedAt ??
            (event.type !== "compromise" ? event.at : undefined),
        )
        .find(Boolean);
      if (emitted) {
        const prior = this.#db
          .prepare(
            "SELECT payload FROM key_events WHERE tenant=? AND issuer=? ORDER BY seq DESC",
          )
          .all(this.tenantId, this.issuer);
        for (const row of prior) {
          const event = JSON.parse(row.payload);
          const previousTime =
            event.recordedAt ??
            (event.type !== "compromise" ? event.at : undefined);
          if (previousTime) {
            if (Date.parse(emitted) < Date.parse(previousTime))
              throw new Error("CLOCK_ROLLBACK");
            break;
          }
        }
      }
      for (const event of events) {
        const current = snap.keys.get(event.id);
        if (event.type === "register") {
          if (current) throw new Error("KEY_EXISTS");
          if (
            [...snap.keys.values()].some(
              (entry) =>
                entry.key.publicKeyMultibase === event.key.publicKeyMultibase,
            )
          )
            throw new Error("KEY_MATERIAL_REUSED");
          snap.keys.set(event.id, { key: event.key, state: "registered" });
        } else if (event.type === "activate") {
          if (
            !current ||
            current.state !== "registered" ||
            [...snap.keys.values()].some((k) => k.state === "active")
          )
            throw new Error("INVALID_KEY_TRANSITION");
          current.state = "active";
        } else if (event.type === "retire") {
          if (current?.state !== "active")
            throw new Error("INVALID_KEY_TRANSITION");
          current.state = "retired";
        } else if (event.type === "revoke") {
          if (!current || !["active", "retired"].includes(current.state))
            throw new Error("INVALID_KEY_TRANSITION");
          current.state = "revoked";
        } else if (event.type === "compromise") {
          if (
            !current ||
            !["active", "retired", "revoked"].includes(current.state)
          )
            throw new Error("INVALID_KEY_TRANSITION");
          current.state = "compromised";
        } else throw new Error("INVALID_KEY_TRANSITION");
      }
      // All events in a rotation are committed in one transaction.
      let previous = snap.digest;
      let seq = snap.seq;
      for (let i = 0; i < events.length; i++) {
        const payload = JSON.stringify(events[i]);
        seq++;
        const eventOpId = opId;
        const record = hash(
          JSON.stringify([
            this.tenantId,
            this.issuer,
            seq,
            eventOpId,
            payload,
            previous,
          ]),
        );
        this.#db
          .prepare(
            "INSERT INTO key_events(tenant,issuer,seq,op_id,payload,prev,digest) VALUES(?,?,?,?,?,?,?)",
          )
          .run(
            this.tenantId,
            this.issuer,
            seq,
            eventOpId,
            payload,
            previous,
            record,
          );
        previous = record;
      }
      this.#db
        .prepare(
          "INSERT INTO key_operations(tenant,issuer,op_id,command) VALUES(?,?,?,?)",
        )
        .run(this.tenantId, this.issuer, opId, command);
      this.#db.exec("COMMIT");
    } catch (error) {
      this.#db.exec("ROLLBACK");
      throw error;
    }
  }
  async register(actor, opId, key) {
    const checked = await validatePublicMethod(this.issuer, key);
    this.#mutate(actor, opId, [
      { type: "register", id: checked.id, key: checked },
    ]);
  }
  activate(actor, opId, id) {
    this.#mutate(actor, opId, [
      { type: "activate", id, at: new Date().toISOString() },
    ]);
  }
  rotate(actor, opId, oldId, newId) {
    const at = new Date().toISOString();
    this.#mutate(actor, opId, [
      { type: "retire", id: oldId, at },
      { type: "activate", id: newId, at },
    ]);
  }
  retire(actor, opId, id) {
    this.#mutate(actor, opId, [
      { type: "retire", id, at: new Date().toISOString() },
    ]);
  }
  revoke(actor, opId, id) {
    this.#mutate(actor, opId, [
      { type: "revoke", id, at: new Date().toISOString() },
    ]);
  }
  compromise(actor, opId, id, at = null) {
    const recordedAt = new Date().toISOString();
    if (
      at !== null &&
      (!Number.isFinite(Date.parse(at)) ||
        new Date(Date.parse(at)).toISOString() !== at ||
        Date.parse(at) > Date.parse(recordedAt))
    )
      throw new Error("COMPROMISE_TIME_INVALID");
    this.#mutate(actor, opId, [{ type: "compromise", id, at, recordedAt }]);
  }
}

/** Validate a controller's assertion relationships against the exact resolved public key. */
export async function validateController(issuer, controller, method) {
  if (
    !validIssuer(issuer) ||
    !controller ||
    typeof controller !== "object" ||
    Array.isArray(controller) ||
    controller.id !== issuer ||
    !Array.isArray(controller.assertionMethod) ||
    controller.assertionMethod.length === 0 ||
    controller.assertionMethod.length > 100
  )
    throw new Error("CONTROLLER_INVALID");
  const contexts = Array.isArray(controller["@context"])
    ? controller["@context"]
    : [controller["@context"]];
  if (
    contexts[0] !== "https://www.w3.org/ns/did/v1" ||
    contexts.length > 2 ||
    new Set(contexts).size !== contexts.length ||
    contexts.some(
      (id) =>
        ![
          "https://www.w3.org/ns/did/v1",
          "https://w3id.org/security/multikey/v1",
        ].includes(id),
    )
  )
    throw new Error("CONTROLLER_INVALID");
  const declared = new Map();
  if (controller.verificationMethod !== undefined) {
    if (
      !Array.isArray(controller.verificationMethod) ||
      controller.verificationMethod.length > 100
    )
      throw new Error("CONTROLLER_INVALID");
    for (const entry of controller.verificationMethod) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry))
        throw new Error("CONTROLLER_INVALID");
      const checked = await validatePublicMethod(issuer, entry);
      if (declared.has(checked.id)) throw new Error("CONTROLLER_INVALID");
      declared.set(checked.id, publicKeyDigest(checked));
      if (
        checked.id === method.id &&
        publicKeyDigest(checked) !== publicKeyDigest(method)
      )
        throw new Error("VERIFICATION_METHOD_MISMATCH");
    }
  }
  for (const relationship of [
    "authentication",
    "capabilityInvocation",
    "capabilityDelegation",
    "keyAgreement",
  ]) {
    const entries = controller[relationship];
    if (entries === undefined) continue;
    if (!Array.isArray(entries) || entries.length > 100)
      throw new Error("CONTROLLER_INVALID");
    const related = new Set();
    for (const entry of entries) {
      const id = typeof entry === "string" ? entry : entry?.id;
      if (typeof id !== "string" || related.has(id))
        throw new Error("CONTROLLER_INVALID");
      related.add(id);
      if (id === method.id && typeof entry !== "string") {
        const checked = await validatePublicMethod(issuer, entry);
        if (publicKeyDigest(checked) !== publicKeyDigest(method))
          throw new Error("VERIFICATION_METHOD_MISMATCH");
      }
    }
  }
  const ids = new Set();
  let found = false;
  for (const entry of controller.assertionMethod) {
    const id = typeof entry === "string" ? entry : entry?.id;
    if (typeof id !== "string" || ids.has(id))
      throw new Error("CONTROLLER_INVALID");
    ids.add(id);
    let url;
    try {
      url = new URL(id);
    } catch {
      throw new Error("CONTROLLER_INVALID");
    }
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.origin !== new URL(issuer).origin ||
      url.href !== id
    )
      throw new Error("CONTROLLER_INVALID");
    if (typeof entry !== "string") {
      const checked = await validatePublicMethod(issuer, entry);
      if (
        id === method.id &&
        publicKeyDigest(checked) !== publicKeyDigest(method)
      )
        throw new Error("VERIFICATION_METHOD_MISMATCH");
    }
    if (id === method.id) {
      if (declared.has(id) && declared.get(id) !== publicKeyDigest(method))
        throw new Error("VERIFICATION_METHOD_MISMATCH");
      found = true;
    }
  }
  if (!found) throw new Error("KEY_NOT_AUTHORIZED");
}
