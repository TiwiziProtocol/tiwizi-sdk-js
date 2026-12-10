import { gunzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { checkStatus } from "@digitalbazaar/vc-bitstring-status-list";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  validatePublicMethod,
  validateController,
  publicKeyDigest,
} from "./key-history.mjs";

/** Verifies a locally obtained list. Unknown means no usable determination, never active. */
export async function verifyStatus({
  credential,
  statusDocument,
  documentLoader,
  now = new Date(),
  maxAgeMs,
  rollbackStore,
  keyHistory = /** @type {any} */ (undefined),
  tenantId = /** @type {any} */ (undefined),
}) {
  try {
    if (documentLoader?.assertContexts) {
      documentLoader.assertContexts(credential);
      documentLoader.assertContexts(statusDocument);
    }
    if (documentLoader?.requiresRollbackProtection && !rollbackStore)
      throw new Error("ROLLBACK_STORE_REQUIRED");
    if (!Number.isFinite(maxAgeMs) || maxAgeMs <= 0)
      throw new Error("POLICY_REQUIRED");
    const entry = credential?.credentialStatus;
    if (
      !entry ||
      entry.type !== "BitstringStatusListEntry" ||
      entry.statusPurpose !== "revocation" ||
      !/^(0|[1-9][0-9]*)$/.test(entry.statusListIndex) ||
      !Number.isSafeInteger(Number(entry.statusListIndex))
    )
      throw new Error("ENTRY_INVALID");
    if (
      !statusDocument ||
      statusDocument.id !== entry.statusListCredential ||
      statusDocument.issuer !== credential.issuer
    )
      throw new Error("LIST_UNAVAILABLE_OR_MISMATCHED");
    if (
      statusDocument.proof?.type !== "DataIntegrityProof" ||
      statusDocument.proof?.cryptosuite !== "eddsa-rdfc-2022" ||
      statusDocument.proof?.proofPurpose !== "assertionMethod"
    )
      throw new Error("PROOF_UNSUPPORTED");
    const validFrom = Date.parse(statusDocument.validFrom),
      validUntil = Date.parse(statusDocument.validUntil);
    if (
      !Number.isFinite(validFrom) ||
      !Number.isFinite(validUntil) ||
      validUntil <= validFrom ||
      now.getTime() < validFrom ||
      now.getTime() >= validUntil ||
      now.getTime() - validFrom > maxAgeMs
    )
      throw new Error("STATUS_STALE");
    const encoded = statusDocument.credentialSubject?.encodedList;
    if (
      typeof encoded !== "string" ||
      encoded.length > 1_400_000 ||
      !/^u[A-Za-z0-9_-]+$/.test(encoded)
    )
      throw new Error("ENCODING_INVALID");
    const compressed = Buffer.from(encoded.slice(1), "base64url");
    const uncompressed = gunzipSync(compressed, { maxOutputLength: 1_048_576 });
    if (
      uncompressed.length < 16_384 ||
      Number(entry.statusListIndex) >= uncompressed.length * 8
    )
      throw new Error("INDEX_OR_SIZE_INVALID");
    let statusMethod, controller, historyVersion;
    const methodId = statusDocument.proof.verificationMethod;
    if (keyHistory) {
      if (
        keyHistory.issuer !== credential.issuer ||
        keyHistory.tenantId !== tenantId
      )
        throw new Error("STATUS_KEY_POLICY_INVALID");
      historyVersion = keyHistory.checkpointValue();
      const record = keyHistory.getKey(methodId);
      if (!record || record.state !== "active")
        throw new Error("STATUS_KEY_NOT_ACTIVE");
      statusMethod = await validatePublicMethod(
        credential.issuer,
        (await documentLoader(methodId)).document,
      );
      if (
        statusMethod.id !== methodId ||
        publicKeyDigest(statusMethod) !== publicKeyDigest(record.key)
      )
        throw new Error("STATUS_KEY_MISMATCH");
      controller = (await documentLoader(credential.issuer)).document;
      await validateController(credential.issuer, controller, statusMethod);
    }
    const loader = async (url) =>
      url === entry.statusListCredential
        ? { document: statusDocument, documentUrl: url, contextUrl: null }
        : statusMethod && url === methodId
          ? { document: statusMethod, documentUrl: url, contextUrl: null }
          : controller && url === credential.issuer
            ? { document: controller, documentUrl: url, contextUrl: null }
            : documentLoader(url);
    const result = await checkStatus({
      credential,
      documentLoader: loader,
      suite: new DataIntegrityProof({ cryptosuite }),
    });
    if (!result.verified || result.results?.length !== 1)
      throw new Error("STATUS_PROOF_INVALID");
    if (
      keyHistory &&
      JSON.stringify(keyHistory.checkpointValue()) !==
        JSON.stringify(historyVersion)
    )
      throw new Error("STATUS_HISTORY_CHANGED");
    if (rollbackStore) {
      // The adapter must compare and persist atomically, including equal-time equivocation.
      const digest = createHash("sha256")
        .update(JSON.stringify(statusDocument))
        .digest("hex");
      if (
        !(await rollbackStore.observe(entry.statusListCredential, {
          validFrom,
          digest,
          document: statusDocument,
          expiresAt: Math.min(validUntil, validFrom + maxAgeMs),
        }))
      )
        throw new Error("STATUS_ROLLBACK");
    }
    if (
      keyHistory &&
      JSON.stringify(keyHistory.checkpointValue()) !==
        JSON.stringify(historyVersion)
    )
      throw new Error("STATUS_HISTORY_CHANGED");
    return {
      status: result.results[0].status ? "revoked" : "active",
      reason: "CHECKED",
    };
  } catch (error) {
    return {
      status: "unknown",
      reason: error instanceof Error ? error.message : "STATUS_ERROR",
    };
  }
}
