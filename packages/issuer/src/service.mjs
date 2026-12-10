import { randomUUID, createHash } from "node:crypto";
import { issue as signCredential } from "@digitalbazaar/vc";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  decodeList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import { createShapeValidator } from "@volunteer-protocol/core/schema";
import { validateSemantics } from "@volunteer-protocol/core";

/** Trusted operator configures signer, store, and pinned verification policy; request inputs are untrusted. */
export class CredentialIssuer {
  #store;
  #signer;
  #security;
  #validate;
  #publisher;
  constructor({ store, signer, security, publisher }) {
    if (
      !store ||
      !signer ||
      !security ||
      !security.schema ||
      !security.statusListCredential ||
      !security.keyHistory ||
      typeof security.keyHistory.withActiveAsync !== "function"
    )
      throw new Error("ISSUER_CONFIGURATION_REQUIRED");
    this.#store = store;
    this.#signer = signer;
    this.#publisher = publisher;
    this.#security = { ...security, schema: structuredClone(security.schema) };
    this.#validate = createShapeValidator(this.#security.schema);
  }
  async issue(input, statusDocument) {
    return this.#prepare(input, statusDocument);
  }
  async requestCorrection(input, oldId) {
    if (typeof oldId !== "string" || oldId.length === 0)
      throw new Error("INVALID_CREDENTIAL_ID");
    return this.#prepare(input, undefined, oldId);
  }
  async #prepare(input, statusDocument, oldId) {
    const request = structuredClone(input);
    if (request?.approved !== true) throw new Error("UNAUTHORIZED");
    const id = `urn:uuid:${randomUUID()}`;
    const validFrom = new Date().toISOString();
    const unsigned = {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "urn:volunteer-protocol:v0.1:context",
      ],
      id,
      type: ["VerifiableCredential", "VolunteerContributionCredential"],
      issuer: request.issuer,
      validFrom,
      credentialSubject: {
        id: request.subject,
        contribution: request.contribution,
      },
      credentialStatus: {
        id: `${this.#security.statusListCredential}#0`,
        type: "BitstringStatusListEntry",
        statusPurpose: "revocation",
        statusListIndex: "0",
        statusListCredential: this.#security.statusListCredential,
      },
    };
    const shaped = {
      ...unsigned,
      proof: {
        type: "DataIntegrityProof",
        cryptosuite: "eddsa-rdfc-2022",
        proofPurpose: "assertionMethod",
        verificationMethod: this.#signer.id,
        proofValue: "z",
      },
    };
    if (this.#validate(shaped).length || validateSemantics(shaped).length)
      throw new Error("INVALID_CONTRIBUTION");
    return this.#withActive(request, async () => {
      const reserved =
        oldId === undefined
          ? this.#store.reserve(request, id)
          : this.#store.reserveCorrection(request, oldId, id);
      const credentialId = reserved.credentialId;
      const existing = this.#store.get(credentialId);
      if (!existing) throw new Error("RESERVATION_MISSING");
      if (existing.state === "active") {
        if (oldId !== undefined)
          return {
            credentialId,
            statusIndex: reserved.statusIndex,
            state: "published",
          };
        await this.#store.exportCredential(
          request,
          credentialId,
          statusDocument,
        );
        return {
          credentialId,
          statusIndex: reserved.statusIndex,
          state: "active",
        };
      }
      if (existing.credential_json === null) {
        unsigned.id = credentialId;
        unsigned.credentialStatus.statusListIndex = String(
          reserved.statusIndex,
        );
        unsigned.credentialStatus.id = `${this.#security.statusListCredential}#${reserved.statusIndex}`;
        const signed = await signCredential({
          credential: unsigned,
          suite: new DataIntegrityProof({ signer: this.#signer, cryptosuite }),
          documentLoader: this.#security.documentLoader,
        });
        try {
          this.#store.storeSignedDraft(credentialId, JSON.stringify(signed));
        } catch (error) {
          if (!(error instanceof Error) || error.message !== "IMMUTABLE")
            throw error;
        }
      }
      if (oldId !== undefined)
        return {
          credentialId,
          statusIndex: reserved.statusIndex,
          state: "pending",
        };
      await this.#store.activate(request, credentialId, statusDocument);
      return {
        credentialId,
        statusIndex: reserved.statusIndex,
        state: "active",
      };
    });
  }
  #withActive(request, action) {
    const history = this.#security.keyHistory;
    if (!history || typeof history.withActiveAsync !== "function")
      throw new Error("KEY_HISTORY_CONFIGURATION_INVALID");
    return history.withActiveAsync(
      request.issuer,
      request.tenantId,
      this.#signer.id,
      action,
    );
  }
  requestRevocation(request, credentialId) {
    this.#store.requestRevocation(structuredClone(request), credentialId);
  }
  /** Publisher must implement atomic compareAndSwap and read from the published source. */
  async publishRevocation(input, oldId) {
    const request = structuredClone(input);
    const publisher = this.#publisher;
    if (
      !publisher ||
      typeof publisher.read !== "function" ||
      typeof publisher.compareAndSwap !== "function"
    )
      throw new Error("PUBLISHER_REQUIRED");
    let entry = this.#store.publication(request, oldId);
    if (entry.state === "published") return { state: "published" };
    if (entry.signed_json === null) {
      const base = await publisher.read(this.#security.statusListCredential);
      try {
        await this.#store.verifyPublicationBase(request, oldId, base);
      } catch (error) {
        const digest = createHash("sha256")
          .update(JSON.stringify(base ?? null))
          .digest("hex");
        if (!this.#store.knownPublication(request, oldId, digest)) throw error;
        await this.#store.verifyPublicationHistory(request, oldId, base);
      }
      const signed = await this.#signStatus(request, oldId, base);
      await this.#store.validatePublicationCandidate(request, oldId, signed);
      const baseDigest = createHash("sha256")
        .update(JSON.stringify(base))
        .digest("hex");
      entry = this.#store.savePublication(
        request,
        oldId,
        baseDigest,
        JSON.stringify(signed),
      );
    }
    if (entry.state === "published") return { state: "published" };
    let document = JSON.parse(entry.signed_json);
    const current = await publisher.read(this.#security.statusListCredential);
    const currentDigest = createHash("sha256")
      .update(JSON.stringify(current))
      .digest("hex");
    const documentDigest = createHash("sha256")
      .update(entry.signed_json)
      .digest("hex");
    const expired =
      Date.now() >=
      Math.min(
        Date.parse(document.validUntil),
        Date.parse(document.validFrom) + this.#security.maxAgeMs,
      );
    if (
      expired ||
      (currentDigest !== entry.base_digest && currentDigest !== documentDigest)
    ) {
      await this.#store.verifyPublicationHistory(request, oldId, current);
      const refreshed = await this.#signStatus(request, oldId, current);
      await this.#store.validatePublicationCandidate(request, oldId, refreshed);
      entry = this.#store.replacePublication(
        request,
        oldId,
        entry.signed_json,
        currentDigest,
        JSON.stringify(refreshed),
      );
      if (entry.state === "published") return { state: "published" };
      document = JSON.parse(entry.signed_json);
    }
    await publisher.compareAndSwap(
      this.#security.statusListCredential,
      entry.base_digest,
      document,
    );
    const readback = await publisher.read(this.#security.statusListCredential);
    await this.#store.confirmPublication(request, oldId, readback);
    return { state: "published" };
  }
  async #signStatus(request, oldId, base) {
    const list = await decodeList({
      encodedList: base.credentialSubject.encodedList,
    });
    for (const index of this.#store.revokedIndices(request, oldId))
      if (!list.getStatus(index)) throw new Error("PUBLICATION_ROLLBACK");
    const old = this.#store.get(oldId);
    list.setStatus(Number(old.status_index), true);
    const unsigned = await createCredential({
      id: this.#security.statusListCredential,
      list,
      statusPurpose: "revocation",
    });
    const now = Date.now();
    if (Date.parse(base.validFrom) >= now)
      throw new Error("PUBLICATION_TIME_NOT_READY");
    Object.assign(unsigned, {
      issuer: request.issuer,
      validFrom: new Date(now).toISOString(),
      validUntil: new Date(now + this.#security.maxAgeMs).toISOString(),
    });
    return this.#withActive(request, () =>
      signCredential({
        credential: unsigned,
        suite: new DataIntegrityProof({ signer: this.#signer, cryptosuite }),
        documentLoader: this.#security.documentLoader,
      }),
    );
  }
  exportCredential(request, credentialId, statusDocument) {
    return this.#store.exportCredential(
      structuredClone(request),
      credentialId,
      statusDocument,
    );
  }
}
