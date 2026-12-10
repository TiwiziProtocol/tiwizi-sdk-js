import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import type { IssuanceRequest } from "./index.js";
import type { KeyHistory } from "@volunteer-protocol/verifier";
import { createShapeValidator } from "@volunteer-protocol/core/schema";
import { validateSemantics } from "@volunteer-protocol/core";
import { verifyCredential } from "@volunteer-protocol/verifier/verify";
import { verifyStatus } from "@volunteer-protocol/verifier/status";
import { SqliteStatusStore } from "@volunteer-protocol/verifier/status-store";

export interface IssuanceSecurity {
  schema: object;
  tenantId?: string;
  keyHistory?: KeyHistory;
  historicalEvidence?: {
    getEvidence: (credential: unknown) => string | undefined;
    authority: { authorityId: string; publicKey: unknown; maxAgeMs?: number };
  };
  statusListCredential: string;
  maxAgeMs: number;
  documentLoader: (url: string) => Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }>;
}

function requestDigest(request: IssuanceRequest): string {
  const c = request.contribution;
  return createHash("sha256")
    .update(
      JSON.stringify([
        request.issuer,
        request.subject,
        request.sourceVersion,
        c.activityId,
        c.start,
        c.end,
        c.approvedMinutes,
        c.role,
        c.approvalMethod,
        ...(request.tenantId && request.tenantId !== "default"
          ? [request.tenantId]
          : []),
      ]),
    )
    .digest("hex");
}

/** Local synthetic reference. Authorization must be performed by the caller and rechecked here. */
/**
 * Bits in the status list the reference creates (`new BitstringStatusList({ length: 131072 })` in the API and
 * CLI runtimes). An index at or beyond it cannot be represented, so reservation is refused before any state
 * changes; previously the counter ran past the list and wedged the lifecycle queue.
 */
export const STATUS_LIST_CAPACITY = 131072;
export class SqliteIssuanceStore {
  #db: DatabaseSync;
  private statusStore?: SqliteStatusStore;
  constructor(
    path: string,
    private authorize: (request: IssuanceRequest) => boolean,
    private security?: IssuanceSecurity,
  ) {
    this.security = security
      ? { ...security, schema: structuredClone(security.schema) }
      : undefined;
    this.#db = new DatabaseSync(path);
    this.#db.exec(`PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS issuance(id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, source_version TEXT NOT NULL, request_digest TEXT NOT NULL, start_ms INTEGER NOT NULL, end_ms INTEGER NOT NULL, status_index INTEGER NOT NULL, credential_json TEXT, state TEXT NOT NULL CHECK(state IN ('reserved','active','correction_pending','revoked')), UNIQUE(issuer, source_version), UNIQUE(issuer,status_index));
  CREATE TABLE IF NOT EXISTS corrections(old_id TEXT PRIMARY KEY REFERENCES issuance(id), new_id TEXT NOT NULL UNIQUE REFERENCES issuance(id), state TEXT NOT NULL CHECK(state IN ('pending','published')));
  CREATE TABLE IF NOT EXISTS counters(issuer TEXT PRIMARY KEY, next_index INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS issuer_scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant TEXT NOT NULL, issuer TEXT NOT NULL, list_id TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS publication_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, old_id TEXT NOT NULL UNIQUE REFERENCES issuance(id), new_id TEXT REFERENCES issuance(id), base_digest TEXT, signed_json TEXT, state TEXT NOT NULL CHECK(state IN ('pending','published')));
  CREATE TABLE IF NOT EXISTS publication_versions(old_id TEXT NOT NULL REFERENCES publication_outbox(old_id), digest TEXT NOT NULL, PRIMARY KEY(old_id,digest));`);
    // Databases created before tenant scoping belong to the legacy default tenant.
    // Never bind existing records to whichever tenant happens to open them first.
    const scope = this.#db
      .prepare("SELECT tenant FROM issuer_scope WHERE singleton=1")
      .get();
    if (!scope) {
      const issuers = this.#db
        .prepare("SELECT DISTINCT issuer FROM issuance LIMIT 2")
        .all();
      if (issuers.length > 1) throw new Error("LEGACY_MIXED_ISSUERS");
      if (issuers.length === 1) {
        const sample = this.#db
          .prepare(
            "SELECT credential_json FROM issuance WHERE credential_json IS NOT NULL LIMIT 1",
          )
          .get();
        let listId = this.security?.statusListCredential ?? "";
        if (typeof sample?.credential_json === "string") {
          const storedList = JSON.parse(sample.credential_json)
            ?.credentialStatus?.statusListCredential;
          if (typeof storedList === "string") listId = storedList;
        }
        this.#db
          .prepare(
            "INSERT OR IGNORE INTO issuer_scope(singleton,tenant,issuer,list_id) VALUES(1,'default',?,?)",
          )
          .run(String(issuers[0]?.issuer), listId);
      }
    }
    this.#db.exec(
      "INSERT OR IGNORE INTO publication_outbox(old_id,new_id,state) SELECT old_id,new_id,'pending' FROM corrections WHERE state='pending'",
    );
    if (this.security) this.statusStore = new SqliteStatusStore(path);
  }
  close(): void {
    this.statusStore?.close();
    this.#db.close();
  }
  private transaction<T>(fn: () => T): T {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const value = fn();
      this.#db.exec("COMMIT");
      return value;
    } catch (e) {
      this.#db.exec("ROLLBACK");
      throw e;
    }
  }
  private checkScope(request: IssuanceRequest): void {
    const tenant = this.security?.tenantId ?? "default";
    if ((request.tenantId ?? "default") !== tenant)
      throw new Error("UNAUTHORIZED");
    const list = this.security?.statusListCredential ?? "";
    this.#db
      .prepare(
        "INSERT OR IGNORE INTO issuer_scope(singleton,tenant,issuer,list_id) VALUES(1,?,?,?)",
      )
      .run(tenant, request.issuer, list);
    const scope = this.#db
      .prepare(
        "SELECT tenant,issuer,list_id FROM issuer_scope WHERE singleton=1",
      )
      .get();
    if (
      scope?.tenant !== tenant ||
      scope?.issuer !== request.issuer ||
      scope?.list_id !== list
    )
      throw new Error("UNAUTHORIZED");
  }
  private authorized(request: IssuanceRequest): void {
    if (
      request.approved !== true ||
      this.authorize(request) !== true ||
      (request.tenantId ?? "default") !== (this.security?.tenantId ?? "default")
    )
      throw new Error("UNAUTHORIZED");
  }
  reserve(
    request: IssuanceRequest,
    id: string,
  ): {
    result: "reserved" | "duplicate";
    statusIndex: number;
    credentialId: string;
  } {
    if (request.approved !== true || this.authorize(request) !== true)
      throw new Error("UNAUTHORIZED");
    const { start, end, approvedMinutes } = request.contribution;
    const a = Date.parse(start),
      b = Date.parse(end);
    const digest = requestDigest(request);
    if (
      !Number.isFinite(a) ||
      !Number.isFinite(b) ||
      a >= b ||
      !Number.isSafeInteger(approvedMinutes) ||
      approvedMinutes <= 0 ||
      approvedMinutes * 60000 > b - a
    )
      throw new Error("INVALID_CONTRIBUTION");
    return this.transaction(() => {
      this.authorized(request);
      this.checkScope(request);
      const prior = this.#db
        .prepare(
          "SELECT id, status_index, request_digest FROM issuance WHERE issuer=? AND source_version=?",
        )
        .get(request.issuer, request.sourceVersion);
      if (prior) {
        if (prior.request_digest !== digest)
          throw new Error("IDEMPOTENCY_CONFLICT");
        return {
          result: "duplicate",
          statusIndex: Number(prior.status_index),
          credentialId: String(prior.id),
        };
      }
      const overlap = this.#db
        .prepare(
          "SELECT id FROM issuance WHERE issuer=? AND subject=? AND state!='revoked' AND start_ms<? AND end_ms>?",
        )
        .get(request.issuer, request.subject, b, a);
      if (overlap) throw new Error("OVERLAP");
      this.#db
        .prepare(
          "INSERT OR IGNORE INTO counters(issuer,next_index) VALUES(?,0)",
        )
        .run(request.issuer);
      const row = this.#db
        .prepare("SELECT next_index FROM counters WHERE issuer=?")
        .get(request.issuer);
      const index = Number(row?.next_index);
      if (index >= STATUS_LIST_CAPACITY) throw new Error("STATUS_LIST_FULL");
      this.#db
        .prepare("UPDATE counters SET next_index=next_index+1 WHERE issuer=?")
        .run(request.issuer);
      this.#db
        .prepare(
          "INSERT INTO issuance(id,issuer,subject,source_version,request_digest,start_ms,end_ms,status_index,state) VALUES(?,?,?,?,?,?,?,?,'reserved')",
        )
        .run(
          id,
          request.issuer,
          request.subject,
          request.sourceVersion,
          digest,
          a,
          b,
          index,
        );
      return { result: "reserved", statusIndex: index, credentialId: id };
    });
  }
  /** Atomically reserve one replacement and block both old export and new activation. */
  reserveCorrection(
    request: IssuanceRequest,
    oldId: string,
    newId: string,
  ): {
    credentialId: string;
    statusIndex: number;
  } {
    if (request.approved !== true || this.authorize(request) !== true)
      throw new Error("UNAUTHORIZED");
    const { start, end, approvedMinutes } = request.contribution;
    const a = Date.parse(start),
      b = Date.parse(end);
    if (
      !Number.isFinite(a) ||
      !Number.isFinite(b) ||
      a >= b ||
      !Number.isSafeInteger(approvedMinutes) ||
      approvedMinutes <= 0 ||
      approvedMinutes * 60000 > b - a
    )
      throw new Error("INVALID_CONTRIBUTION");
    const digest = requestDigest(request);
    return this.transaction(() => {
      if (request.approved !== true || this.authorize(request) !== true)
        throw new Error("UNAUTHORIZED");
      this.checkScope(request);
      const old = this.get(oldId);
      if (
        !old ||
        old.issuer !== request.issuer ||
        old.subject !== request.subject
      )
        throw new Error("NOT_FOUND");
      const previous = this.#db
        .prepare("SELECT new_id FROM corrections WHERE old_id=?")
        .get(oldId);
      if (previous) {
        const replacement = this.get(String(previous.new_id));
        if (!replacement || replacement.request_digest !== digest)
          throw new Error("CORRECTION_CONFLICT");
        return {
          credentialId: String(replacement.id),
          statusIndex: Number(replacement.status_index),
        };
      }
      if (old.state !== "active") throw new Error("INVALID_STATE");
      const prior = this.#db
        .prepare("SELECT id FROM issuance WHERE issuer=? AND source_version=?")
        .get(request.issuer, request.sourceVersion);
      if (prior) throw new Error("IDEMPOTENCY_CONFLICT");
      const overlap = this.#db
        .prepare(
          "SELECT id FROM issuance WHERE issuer=? AND subject=? AND id!=? AND state!='revoked' AND start_ms<? AND end_ms>?",
        )
        .get(request.issuer, request.subject, oldId, b, a);
      if (overlap) throw new Error("OVERLAP");
      this.#db
        .prepare(
          "INSERT OR IGNORE INTO counters(issuer,next_index) VALUES(?,0)",
        )
        .run(request.issuer);
      const counter = this.#db
        .prepare("SELECT next_index FROM counters WHERE issuer=?")
        .get(request.issuer);
      const index = Number(counter?.next_index);
      if (index >= STATUS_LIST_CAPACITY) throw new Error("STATUS_LIST_FULL");
      this.#db
        .prepare("UPDATE counters SET next_index=next_index+1 WHERE issuer=?")
        .run(request.issuer);
      this.#db
        .prepare(
          "INSERT INTO issuance(id,issuer,subject,source_version,request_digest,start_ms,end_ms,status_index,state) VALUES(?,?,?,?,?,?,?,?,'reserved')",
        )
        .run(
          newId,
          request.issuer,
          request.subject,
          request.sourceVersion,
          digest,
          a,
          b,
          index,
        );
      this.#db
        .prepare(
          "INSERT INTO corrections(old_id,new_id,state) VALUES(?,?,'pending')",
        )
        .run(oldId, newId);
      this.#db
        .prepare(
          "UPDATE issuance SET state='correction_pending' WHERE id=? AND state='active'",
        )
        .run(oldId);
      this.#db
        .prepare(
          "INSERT INTO publication_outbox(old_id,new_id,state) VALUES(?,?,'pending')",
        )
        .run(oldId, newId);
      return { credentialId: newId, statusIndex: index };
    });
  }
  /** Store an immutable draft. This reference does not activate or verify credentials. */
  storeSignedDraft(id: string, signedCredential: string): void {
    this.transaction(() => {
      const row = this.#db
        .prepare("SELECT credential_json,state FROM issuance WHERE id=?")
        .get(id);
      if (!row) throw new Error("NOT_FOUND");
      if (row.credential_json !== null) {
        if (row.credential_json !== signedCredential)
          throw new Error("IMMUTABLE");
        return;
      }
      if (row.state !== "reserved") throw new Error("INVALID_STATE");
      this.#db
        .prepare("UPDATE issuance SET credential_json=? WHERE id=?")
        .run(signedCredential, id);
    });
  }
  private credentialPolicy(credential: {
    proof?: { verificationMethod?: string };
  }): unknown {
    const history = this.security?.keyHistory;
    if (!history) throw new Error("KEY_HISTORY_REQUIRED");
    const tenantId = this.security?.tenantId ?? "default";
    const record = history.getKey(credential.proof?.verificationMethod ?? "");
    if (record?.state !== "active" && this.security?.historicalEvidence) {
      const configured = this.security.historicalEvidence;
      return {
        mode: "historical",
        tenantId,
        history,
        evidence: configured.getEvidence(credential),
        authority: configured.authority,
      };
    }
    return { mode: "current", tenantId, history };
  }
  /** Verify the immutable persisted bytes with operator-configured keys and status policy. */
  private async validateDraft(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
    observe = true,
  ): Promise<string> {
    if (!this.security) throw new Error("ISSUANCE_SECURITY_REQUIRED");
    if (!this.security.keyHistory) throw new Error("KEY_HISTORY_REQUIRED");
    this.authorized(request);
    const row = this.get(id);
    if (!row || row.request_digest !== requestDigest(request))
      throw new Error("RESERVATION_MISMATCH");
    if (typeof row.credential_json !== "string")
      throw new Error("DRAFT_UNAVAILABLE");
    const bytes = row.credential_json;
    if (Buffer.byteLength(bytes) > 65536) throw new Error("DOCUMENT_TOO_LARGE");
    let credential;
    try {
      credential = JSON.parse(bytes);
    } catch {
      throw new Error("CREDENTIAL_INVALID");
    }
    const contribution = credential?.credentialSubject?.contribution;
    const expected = request.contribution;
    if (
      credential?.id !== id ||
      credential?.issuer !== request.issuer ||
      credential?.credentialSubject?.id !== request.subject ||
      !contribution ||
      [
        "activityId",
        "start",
        "end",
        "approvedMinutes",
        "role",
        "approvalMethod",
      ].some((k) => contribution[k] !== expected[k as keyof typeof expected]) ||
      credential?.credentialStatus?.statusListCredential !==
        this.security.statusListCredential ||
      credential?.credentialStatus?.statusListIndex !==
        String(row.status_index) ||
      credential?.credentialStatus?.id !==
        `${this.security.statusListCredential}#${row.status_index}`
    )
      throw new Error("CREDENTIAL_MISMATCH");
    const result = await verifyCredential({
      credential,
      documentLoader: this.security.documentLoader,
      validateShape: createShapeValidator(this.security.schema),
      validateSemantics,
      statusDocument: evidence,
      authorizationPolicy: this.credentialPolicy(credential),
      statusPolicy: {
        maxAgeMs: this.security.maxAgeMs,
        rollbackStore: observe ? this.statusStore : undefined,
      },
    });
    if (
      result.proof !== "valid" ||
      result.issuerAuthorization !== "valid" ||
      result.status !== "active"
    )
      throw new Error("CREDENTIAL_VERIFICATION_FAILED");
    return bytes;
  }
  /** An active database state is internal only and says nothing about current external status. */
  async activate(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<void> {
    const snapshot = structuredClone(request);
    const bytes = await this.validateDraft(
      snapshot,
      id,
      structuredClone(evidence),
    );
    this.transaction(() => {
      if (snapshot.approved !== true || this.authorize(snapshot) !== true)
        throw new Error("UNAUTHORIZED");
      const row = this.get(id);
      if (
        !row ||
        row.credential_json !== bytes ||
        row.request_digest !== requestDigest(snapshot)
      )
        throw new Error("DRAFT_CHANGED");
      if (row.state === "active") return;
      if (row.state !== "reserved") throw new Error("INVALID_STATE");
      if (
        this.#db
          .prepare(
            "SELECT old_id FROM corrections WHERE new_id=? AND state='pending'",
          )
          .get(id)
      )
        throw new Error("CORRECTION_PENDING");
      this.#db
        .prepare(
          "UPDATE issuance SET state='active' WHERE id=? AND state='reserved'",
        )
        .run(id);
    });
  }
  /** Check fresh signed status again at export; drafts never leave through this method. */
  async exportCredential(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<string> {
    const snapshot = structuredClone(request);
    if (this.get(id)?.state !== "active") throw new Error("NOT_ACTIVE");
    const bytes = await this.validateDraft(
      snapshot,
      id,
      structuredClone(evidence),
    );
    if (this.get(id)?.state !== "active" || this.authorize(snapshot) !== true)
      throw new Error("NOT_ACTIVE");
    return bytes;
  }
  /** Standalone revocation uses the same outbox and publication confirmation as corrections. */
  requestRevocation(request: IssuanceRequest, id: string): void {
    this.authorized(request);
    this.transaction(() => {
      this.authorized(request);
      this.checkScope(request);
      const row = this.get(id);
      if (
        !row ||
        row.issuer !== request.issuer ||
        row.subject !== request.subject ||
        row.request_digest !== requestDigest(request)
      )
        throw new Error("NOT_FOUND");
      const prior = this.#db
        .prepare("SELECT new_id FROM publication_outbox WHERE old_id=?")
        .get(id);
      if (prior) {
        if (prior.new_id !== null) throw new Error("CORRECTION_CONFLICT");
        return;
      }
      if (row.state !== "active") throw new Error("INVALID_STATE");
      this.#db
        .prepare("UPDATE issuance SET state='correction_pending' WHERE id=?")
        .run(id);
      this.#db
        .prepare(
          "INSERT INTO publication_outbox(old_id,state) VALUES(?,'pending')",
        )
        .run(id);
    });
  }
  publication(request: IssuanceRequest, id: string): Record<string, unknown> {
    this.authorized(request);
    const row = this.get(id);
    if (
      !row ||
      row.issuer !== request.issuer ||
      row.subject !== request.subject
    )
      throw new Error("NOT_FOUND");
    const entry = this.#db
      .prepare("SELECT * FROM publication_outbox WHERE old_id=?")
      .get(id);
    if (!entry) throw new Error("NOT_FOUND");
    if (entry.new_id) {
      const replacement = this.get(String(entry.new_id));
      if (!replacement || replacement.request_digest !== requestDigest(request))
        throw new Error("NOT_FOUND");
    } else if (row.request_digest !== requestDigest(request))
      throw new Error("NOT_FOUND");
    if (entry.state === "pending") {
      const head = this.#db
        .prepare(
          "SELECT seq FROM publication_outbox WHERE state='pending' ORDER BY seq LIMIT 1",
        )
        .get();
      if (head?.seq !== entry.seq) throw new Error("PUBLICATION_QUEUE_BLOCKED");
    }
    return entry as Record<string, unknown>;
  }
  savePublication(
    request: IssuanceRequest,
    id: string,
    baseDigest: string,
    signedJson: string,
  ): Record<string, unknown> {
    this.publication(request, id);
    return this.transaction(() => {
      const entry = this.publication(request, id);
      if (entry.state !== "pending") return entry;
      if (entry.signed_json === null) {
        this.#db
          .prepare(
            "UPDATE publication_outbox SET base_digest=?,signed_json=? WHERE old_id=? AND signed_json IS NULL",
          )
          .run(baseDigest, signedJson, id);
        this.rememberPublication(id, baseDigest, signedJson);
      }
      return this.publication(request, id);
    });
  }
  revokedIndices(request: IssuanceRequest, id: string): number[] {
    this.publication(request, id);
    return this.#db
      .prepare(
        "SELECT status_index FROM issuance WHERE issuer=? AND state='revoked'",
      )
      .all(request.issuer)
      .map((row) => Number(row.status_index));
  }
  async validatePublicationCandidate(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<void> {
    const entry = this.publication(request, id);
    if (!this.security) throw new Error("ISSUANCE_SECURITY_REQUIRED");
    const old = this.get(id);
    if (!old || typeof old.credential_json !== "string")
      throw new Error("NOT_FOUND");
    const credential = JSON.parse(old.credential_json);
    const result = await verifyCredential({
      credential,
      authorizationPolicy: this.credentialPolicy(credential),
      documentLoader: this.security.documentLoader,
      validateShape: createShapeValidator(this.security.schema),
      validateSemantics,
      statusDocument: structuredClone(evidence),
      statusPolicy: {
        maxAgeMs: this.security.maxAgeMs,
        keyHistory: this.security.keyHistory,
        tenantId: this.security.tenantId ?? "default",
      },
    });
    if (
      result.proof !== "valid" ||
      result.issuerAuthorization !== "valid" ||
      result.status !== "revoked"
    )
      throw new Error("PUBLICATION_CANDIDATE_INVALID");
    if (entry.new_id)
      await this.validateDraft(
        request,
        String(entry.new_id),
        structuredClone(evidence),
        false,
      );
  }
  private rememberPublication(
    id: string,
    baseDigest: string,
    signedJson: string,
  ): void {
    const digest = createHash("sha256").update(signedJson).digest("hex");
    const stmt = this.#db.prepare(
      "INSERT OR IGNORE INTO publication_versions(old_id,digest) VALUES(?,?)",
    );
    stmt.run(id, baseDigest);
    stmt.run(id, digest);
  }
  knownPublication(
    request: IssuanceRequest,
    id: string,
    digest: string,
  ): boolean {
    this.publication(request, id);
    if (
      this.#db
        .prepare(
          "SELECT digest FROM publication_versions WHERE old_id=? AND digest=?",
        )
        .get(id, digest)
    )
      return true;
    return (
      this.statusStore?.hasObserved(
        this.security?.statusListCredential ?? "",
        digest,
      ) === true
    );
  }
  replacePublication(
    request: IssuanceRequest,
    id: string,
    previous: string,
    baseDigest: string,
    signedJson: string,
  ): Record<string, unknown> {
    return this.transaction(() => {
      const entry = this.publication(request, id);
      if (entry.state !== "pending" || entry.signed_json !== previous)
        return entry;
      if (!this.knownPublication(request, id, baseDigest))
        throw new Error("PUBLICATION_CONFLICT");
      this.#db
        .prepare(
          "UPDATE publication_outbox SET base_digest=?,signed_json=? WHERE old_id=?",
        )
        .run(baseDigest, signedJson, id);
      this.rememberPublication(id, baseDigest, signedJson);
      return this.publication(request, id);
    });
  }
  /** A known, previously signed version can be used only to construct fresh evidence, never to confirm publication. */
  async verifyPublicationHistory(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<void> {
    const digest = createHash("sha256")
      .update(JSON.stringify(evidence))
      .digest("hex");
    if (!this.knownPublication(request, id, digest) || !this.security)
      throw new Error("PUBLICATION_CONFLICT");
    const old = this.get(id);
    if (!old || typeof old.credential_json !== "string")
      throw new Error("NOT_FOUND");
    const credential = JSON.parse(old.credential_json);
    const doc = evidence as { validFrom?: string };
    const validFrom = Date.parse(doc?.validFrom ?? "");
    if (!Number.isFinite(validFrom) || validFrom > Date.now())
      throw new Error("PUBLICATION_BASE_INVALID");
    const proof = await verifyCredential({
      credential,
      authorizationPolicy: this.credentialPolicy(credential),
      documentLoader: this.security.documentLoader,
      validateShape: createShapeValidator(this.security.schema),
      validateSemantics,
      statusDocument: null,
      statusPolicy: {
        maxAgeMs: this.security.maxAgeMs,
        keyHistory: this.security.keyHistory,
        tenantId: this.security.tenantId ?? "default",
      },
    });
    if (proof.proof !== "valid" || proof.issuerAuthorization !== "valid")
      throw new Error("PUBLICATION_BASE_INVALID");
    const result = await verifyStatus({
      credential,
      statusDocument: evidence,
      documentLoader: this.security.documentLoader,
      now: new Date(validFrom),
      maxAgeMs: this.security.maxAgeMs,
      rollbackStore: this.statusStore,
      keyHistory: this.security.keyHistory,
      tenantId: this.security.tenantId ?? "default",
    });
    if (result.status !== "active" && result.status !== "revoked")
      throw new Error("PUBLICATION_BASE_INVALID");
  }
  async verifyPublicationBase(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<void> {
    this.publication(request, id);
    if (!this.security) throw new Error("ISSUANCE_SECURITY_REQUIRED");
    const old = this.get(id);
    if (!old || typeof old.credential_json !== "string")
      throw new Error("NOT_FOUND");
    const credential = JSON.parse(old.credential_json);
    const result = await verifyCredential({
      credential,
      authorizationPolicy: this.credentialPolicy(credential),
      documentLoader: this.security.documentLoader,
      validateShape: createShapeValidator(this.security.schema),
      validateSemantics,
      statusDocument: structuredClone(evidence),
      statusPolicy: {
        maxAgeMs: this.security.maxAgeMs,
        rollbackStore: this.statusStore,
        keyHistory: this.security.keyHistory,
        tenantId: this.security.tenantId ?? "default",
      },
    });
    if (
      result.proof !== "valid" ||
      result.issuerAuthorization !== "valid" ||
      result.status !== "active"
    )
      throw new Error("PUBLICATION_BASE_INVALID");
  }
  async confirmPublication(
    request: IssuanceRequest,
    id: string,
    evidence: unknown,
  ): Promise<void> {
    const snapshot = structuredClone(request);
    const entry = this.publication(snapshot, id);
    if (entry.state === "published") return;
    if (
      typeof entry.signed_json !== "string" ||
      JSON.stringify(evidence) !== entry.signed_json
    )
      throw new Error("PUBLICATION_READBACK_MISMATCH");
    if (!this.security) throw new Error("ISSUANCE_SECURITY_REQUIRED");
    const old = this.get(id);
    if (!old || typeof old.credential_json !== "string")
      throw new Error("NOT_FOUND");
    const credential = JSON.parse(old.credential_json);
    const outcome = await verifyCredential({
      credential,
      authorizationPolicy: this.credentialPolicy(credential),
      documentLoader: this.security.documentLoader,
      validateShape: createShapeValidator(this.security.schema),
      validateSemantics,
      statusDocument: structuredClone(evidence),
      statusPolicy: {
        maxAgeMs: this.security.maxAgeMs,
        rollbackStore: this.statusStore,
        keyHistory: this.security.keyHistory,
        tenantId: this.security.tenantId ?? "default",
      },
    });
    if (
      outcome.proof !== "valid" ||
      outcome.issuerAuthorization !== "valid" ||
      outcome.status !== "revoked"
    )
      throw new Error("REVOCATION_EVIDENCE_INVALID");
    let replacementBytes: string | undefined;
    if (entry.new_id)
      replacementBytes = await this.validateDraft(
        snapshot,
        String(entry.new_id),
        structuredClone(evidence),
      );
    this.transaction(() => {
      this.authorized(snapshot);
      const current = this.publication(snapshot, id);
      if (current.state === "published") return;
      if (
        current.signed_json !== entry.signed_json ||
        this.get(id)?.credential_json !== old.credential_json ||
        this.get(id)?.state !== "correction_pending"
      )
        throw new Error("PUBLICATION_CHANGED");
      if (entry.new_id) {
        const replacement = this.get(String(entry.new_id));
        if (
          !replacement ||
          replacement.state !== "reserved" ||
          replacement.credential_json !== replacementBytes
        )
          throw new Error("DRAFT_CHANGED");
        this.#db
          .prepare("UPDATE issuance SET state='active' WHERE id=?")
          .run(String(entry.new_id));
        this.#db
          .prepare("UPDATE corrections SET state='published' WHERE old_id=?")
          .run(id);
      }
      this.#db
        .prepare("UPDATE issuance SET state='revoked' WHERE id=?")
        .run(id);
      this.#db
        .prepare(
          "UPDATE publication_outbox SET state='published' WHERE old_id=?",
        )
        .run(id);
    });
  }
  get(id: string): Record<string, unknown> | undefined {
    return this.#db.prepare("SELECT * FROM issuance WHERE id=?").get(id) as
      | Record<string, unknown>
      | undefined;
  }
}
