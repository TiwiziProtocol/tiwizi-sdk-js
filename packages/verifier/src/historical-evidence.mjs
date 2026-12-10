import { createHash, sign, verify, createPublicKey } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import jsigs from "jsonld-signatures";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import * as multikey from "@digitalbazaar/ed25519-multikey";
import { publicKeyDigest, validateController } from "./key-history.mjs";

/** Digest of the exact JSON serialization submitted to the authority. */
export function credentialDigest(credential) {
  const bytes = JSON.stringify(credential);
  if (typeof bytes !== "string" || Buffer.byteLength(bytes) > 65536)
    throw new Error("CREDENTIAL_INVALID");
  return createHash("sha256").update(bytes).digest("hex");
}
const encode = (value) =>
  Buffer.from(JSON.stringify(value)).toString("base64url");

/** Synthetic local evidence authority; its signing key is separate from the issuer key. */
export class LocalEvidenceAuthority {
  #db;
  constructor({
    path,
    authorityId,
    privateKey,
    history,
    documentLoader,
    maxAgeMs = 86400000,
  }) {
    if (
      typeof authorityId !== "string" ||
      !authorityId ||
      authorityId.length > 2048 ||
      authorityId === history?.issuer ||
      privateKey?.type !== "private" ||
      privateKey.asymmetricKeyType !== "ed25519" ||
      !history ||
      typeof documentLoader !== "function" ||
      !Number.isSafeInteger(maxAgeMs) ||
      maxAgeMs < 1
    )
      throw new Error("EVIDENCE_AUTHORITY_CONFIGURATION_INVALID");
    this.authorityId = authorityId;
    this.privateKey = privateKey;
    this.history = history;
    this.documentLoader = documentLoader;
    this.maxAgeMs = maxAgeMs;
    this.#db = new DatabaseSync(path);
    this.#db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS historical_evidence(tenant TEXT NOT NULL, issuer TEXT NOT NULL, credential_digest TEXT NOT NULL, method TEXT NOT NULL, token TEXT NOT NULL, PRIMARY KEY(tenant,issuer,credential_digest,method));
      CREATE TRIGGER IF NOT EXISTS historical_evidence_no_update BEFORE UPDATE ON historical_evidence BEGIN SELECT RAISE(ABORT,'IMMUTABLE_EVIDENCE'); END;
      CREATE TRIGGER IF NOT EXISTS historical_evidence_no_delete BEFORE DELETE ON historical_evidence BEGIN SELECT RAISE(ABORT,'IMMUTABLE_EVIDENCE'); END;`);
  }
  close() {
    this.#db.close();
  }
  getEvidence(credential) {
    if (
      credential?.issuer !== this.history.issuer ||
      typeof credential?.proof?.verificationMethod !== "string"
    )
      throw new Error("CREDENTIAL_INVALID");
    const row = this.#db
      .prepare(
        "SELECT token FROM historical_evidence WHERE tenant=? AND issuer=? AND credential_digest=? AND method=?",
      )
      .get(
        this.history.tenantId,
        this.history.issuer,
        credentialDigest(credential),
        credential.proof.verificationMethod,
      );
    return row ? String(row.token) : undefined;
  }
  async attest(input) {
    const credential = structuredClone(input);
    const issuer = this.history.issuer,
      tenantId = this.history.tenantId;
    const method = credential?.proof?.verificationMethod;
    if (
      credential?.issuer !== issuer ||
      typeof method !== "string" ||
      credential?.proof?.type !== "DataIntegrityProof" ||
      credential.proof.cryptosuite !== "eddsa-rdfc-2022" ||
      credential.proof.proofPurpose !== "assertionMethod"
    )
      throw new Error("CREDENTIAL_INVALID");
    const record = this.history.getKey(method);
    if (!record || record.state !== "active") throw new Error("KEY_NOT_ACTIVE");
    const authorityPublic = createPublicKey(this.privateKey);
    const anchorMethod = await multikey.fromJwk({
      jwk: authorityPublic.export({ format: "jwk" }),
    });
    const anchorBytes = (
      await anchorMethod.export({ publicKey: true, includeContext: true })
    ).publicKeyMultibase;
    for (const method of this.history.listKeys())
      if (!(await isIndependentEvidenceAnchor(authorityPublic, method)))
        throw new Error("EVIDENCE_KEY_NOT_INDEPENDENT");
    if (this.documentLoader.assertContexts)
      this.documentLoader.assertContexts(credential);
    const controller = (await this.documentLoader(issuer)).document;
    if (this.documentLoader.assertContexts)
      this.documentLoader.assertContexts(controller);
    await validateController(issuer, controller, record.key);
    const digest = credentialDigest(credential);
    const loader = async (url) =>
      url === method
        ? { document: record.key, documentUrl: url, contextUrl: null }
        : this.documentLoader(url);
    const result = await jsigs.verify(credential, {
      suite: new DataIntegrityProof({ cryptosuite }),
      purpose: new jsigs.purposes.ProofPurpose({ term: "assertionMethod" }),
      documentLoader: loader,
    });
    if (!result.verified) throw new Error("CREDENTIAL_PROOF_INVALID");
    return this.history.withActive(issuer, tenantId, method, (current) => {
      if (
        this.history
          .listKeys()
          .some((key) => key.publicKeyMultibase === anchorBytes)
      )
        throw new Error("EVIDENCE_KEY_NOT_INDEPENDENT");
      if (publicKeyDigest(current.key) !== publicKeyDigest(record.key))
        throw new Error("KEY_CHANGED");
      const existing = this.#db
        .prepare(
          "SELECT token FROM historical_evidence WHERE tenant=? AND issuer=? AND credential_digest=? AND method=?",
        )
        .get(tenantId, issuer, digest, method);
      if (existing) return String(existing.token);
      const now = Date.now();
      if (now < Date.parse(current.authorizedFrom))
        throw new Error("CLOCK_ROLLBACK");
      const claims = {
        iss: this.authorityId,
        tenant: tenantId,
        issuer,
        verificationMethod: method,
        keyDigest: publicKeyDigest(record.key),
        purpose: "assertionMethod",
        authorizedFrom: current.authorizedFrom,
        authorizedUntil: null,
        credentialDigest: digest,
        independentlyObservedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + this.maxAgeMs).toISOString(),
      };
      const header = {
        alg: "EdDSA",
        typ: "openvolunteer-evidence+jwt",
        kid: this.authorityId,
      };
      const message = `${encode(header)}.${encode(claims)}`;
      const token = `${message}.${sign(null, Buffer.from(message), this.privateKey).toString("base64url")}`;
      this.#db
        .prepare(
          "INSERT INTO historical_evidence(tenant,issuer,credential_digest,method,token) VALUES(?,?,?,?,?)",
        )
        .run(tenantId, issuer, digest, method, token);
      return token;
    });
  }
}

/** Validate compact JWS against an independently configured authority trust anchor. */
export function authenticateHistoricalEvidence(
  token,
  { authorityId, publicKey, now = new Date(), maxAgeMs = 86400000 } = {},
) {
  try {
    const trustedKey =
      publicKey?.type === "public" ? publicKey : createPublicKey(publicKey);
    if (
      trustedKey.asymmetricKeyType !== "ed25519" ||
      typeof authorityId !== "string" ||
      !Number.isSafeInteger(maxAgeMs) ||
      maxAgeMs < 1 ||
      typeof token !== "string" ||
      token.length > 16384
    )
      return undefined;
    const parts = token.split(".");
    if (parts.length !== 3 || parts.some((x) => !/^[-_A-Za-z0-9]+$/.test(x)))
      return undefined;
    const [headerPart, payloadPart, signature] = parts;
    const signatureBytes = Buffer.from(signature, "base64url");
    if (
      signatureBytes.length !== 64 ||
      signatureBytes.toString("base64url") !== signature
    )
      return undefined;
    const header = JSON.parse(
      Buffer.from(headerPart, "base64url").toString("utf8"),
    );
    const claims = JSON.parse(
      Buffer.from(payloadPart, "base64url").toString("utf8"),
    );
    if (
      encode(header) !== headerPart ||
      encode(claims) !== payloadPart ||
      JSON.stringify(header) !==
        JSON.stringify({
          alg: "EdDSA",
          typ: "openvolunteer-evidence+jwt",
          kid: authorityId,
        }) ||
      claims.iss !== authorityId ||
      !verify(
        null,
        Buffer.from(`${headerPart}.${payloadPart}`),
        trustedKey,
        signatureBytes,
      )
    )
      return undefined;
    const observed = Date.parse(claims.independentlyObservedAt),
      expires = Date.parse(claims.expiresAt),
      current = now.getTime();
    if (
      !Number.isFinite(observed) ||
      !Number.isFinite(expires) ||
      !Number.isFinite(current) ||
      observed > current ||
      expires <= observed ||
      current >= expires ||
      current - observed > maxAgeMs
    )
      return undefined;
    return claims;
  } catch {
    return undefined;
  }
}

/** A trust anchor must not be the issuer verification key it is attesting. */
export async function isIndependentEvidenceAnchor(publicKey, issuerMethod) {
  try {
    const trusted =
      publicKey?.type === "public" ? publicKey : createPublicKey(publicKey);
    if (trusted.asymmetricKeyType !== "ed25519") return false;
    const raw = await (
      await multikey.from(issuerMethod)
    ).export({ publicKey: true, raw: true });
    return !Buffer.from(raw.publicKey).equals(
      Buffer.from(trusted.export({ format: "jwk" }).x, "base64url"),
    );
  } catch {
    return false;
  }
}
