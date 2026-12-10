import jsigs from "jsonld-signatures";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import { verifyStatus } from "./status.mjs";
import { evaluateHistoricalAuthorization } from "./key-policy.mjs";
import {
  validatePublicMethod,
  validateController,
  publicKeyDigest,
} from "./key-history.mjs";
import {
  authenticateHistoricalEvidence,
  credentialDigest,
  isIndependentEvidenceAnchor,
} from "./historical-evidence.mjs";

/** Proof plus status validation; trust, holder identity and claim accuracy are never inferred. */
export async function verifyCredential({
  credential,
  documentLoader,
  validateShape,
  validateSemantics,
  statusDocument,
  statusPolicy,
  resolveStatus = false,
  historicalPolicy = /** @type {any} */ (undefined),
  authorizationPolicy = /** @type {any} */ (undefined),
  now = new Date(),
}) {
  const outcome = {
    proof: "not_checked",
    issuerAuthorization: "not_checked",
    status: "unknown",
    issuerTrust: "not_checked",
    presenterIdentity: "not_checked",
    claimAccuracy: "not_checked",
    issues: [],
  };
  let policyHistoryVersion;
  try {
    if (authorizationPolicy !== undefined) {
      if (
        historicalPolicy !== undefined ||
        !["current", "historical"].includes(authorizationPolicy?.mode)
      ) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("AUTHORIZATION_POLICY_INVALID");
        return outcome;
      }
      if (authorizationPolicy.mode === "historical")
        historicalPolicy = authorizationPolicy;
    }
    if (documentLoader?.assertContexts)
      documentLoader.assertContexts(credential);
    const bytes = Buffer.byteLength(JSON.stringify(credential));
    if (bytes > 65536) throw new Error("DOCUMENT_TOO_LARGE");
    if (
      validateShape(credential).length ||
      validateSemantics(credential, now).length
    )
      throw new Error("CREDENTIAL_INVALID");
    if (
      credential.proof?.type !== "DataIntegrityProof" ||
      credential.proof?.cryptosuite !== "eddsa-rdfc-2022" ||
      credential.proof?.proofPurpose !== "assertionMethod"
    )
      throw new Error("PROOF_UNSUPPORTED");
    if (historicalPolicy !== undefined) {
      if (
        historicalPolicy.mode !== "historical" ||
        !historicalPolicy.history ||
        historicalPolicy.history.issuer !== credential.issuer ||
        historicalPolicy.history.tenantId !== historicalPolicy.tenantId
      ) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORICAL_POLICY_INVALID");
        return outcome;
      }
      const method = credential.proof.verificationMethod;
      let record = historicalPolicy.history.getKey(method);
      if (!record) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORICAL_KEY_UNAVAILABLE");
        return outcome;
      }
      const key = await validatePublicMethod(credential.issuer, record.key);
      if (key.id !== method) throw new Error("VERIFICATION_METHOD_MISMATCH");
      const loader = async (url) =>
        url === method
          ? { document: key, documentUrl: url, contextUrl: null }
          : documentLoader(url);
      const proof = await jsigs.verify(credential, {
        suite: new DataIntegrityProof({ cryptosuite }),
        purpose: new jsigs.purposes.ProofPurpose({ term: "assertionMethod" }),
        documentLoader: loader,
      });
      if (!proof.verified) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("PROOF_INVALID");
        return outcome;
      }
      outcome.proof = "valid";
      const historyVersion = historicalPolicy.history.checkpointValue();
      policyHistoryVersion = historyVersion;
      record = historicalPolicy.history.getKey(method);
      if (!record || publicKeyDigest(record.key) !== publicKeyDigest(key)) {
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORY_CHANGED");
        return outcome;
      }
      const claims = authenticateHistoricalEvidence(historicalPolicy.evidence, {
        ...historicalPolicy.authority,
        now,
      });
      let independent = true;
      for (const issuerMethod of historicalPolicy.history.listKeys()) {
        if (
          !(await isIndependentEvidenceAnchor(
            historicalPolicy.authority?.publicKey,
            issuerMethod,
          ))
        )
          independent = false;
      }
      if (
        !claims ||
        !independent ||
        historicalPolicy.authority?.authorityId === credential.issuer ||
        historicalPolicy.authority?.authorityId === method
      ) {
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("EVIDENCE_UNAUTHENTICATED_OR_STALE");
      } else if (
        claims.issuer !== credential.issuer ||
        claims.tenant !== historicalPolicy.tenantId ||
        claims.verificationMethod !== method ||
        claims.keyDigest !== publicKeyDigest(key) ||
        claims.credentialDigest !== credentialDigest(credential) ||
        claims.purpose !== "assertionMethod" ||
        claims.authorizedFrom !== record.authorizedFrom ||
        claims.authorizedUntil !== null
      ) {
        outcome.issuerAuthorization = "invalid";
        outcome.issues.push("EVIDENCE_BINDING_MISMATCH");
      } else if (record.compromiseUnknown) {
        outcome.issuerAuthorization = "invalid";
        outcome.issues.push("COMPROMISE_TIME_UNKNOWN");
      } else {
        const evidence = {
          ...claims,
          authorizedUntil: record.authorizedUntil,
          compromisedFrom: record.compromisedFrom ?? record.revokedFrom,
        };
        const decision = await evaluateHistoricalAuthorization({
          issuer: credential.issuer,
          verificationMethod: method,
          evidence,
          authenticateEvidence: async () =>
            Boolean(
              authenticateHistoricalEvidence(historicalPolicy.evidence, {
                ...historicalPolicy.authority,
                now,
              }),
            ),
          policy: "historical",
          now,
        });
        outcome.issuerAuthorization = decision.authorization;
        if (decision.authorization !== "valid")
          outcome.issues.push(decision.reason);
      }
      if (
        JSON.stringify(historicalPolicy.history.checkpointValue()) !==
        JSON.stringify(historyVersion)
      ) {
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORY_CHANGED");
      }
    } else {
      let method;
      const methodId = credential.proof.verificationMethod;
      try {
        const resolved = (await documentLoader(methodId)).document;
        method = await validatePublicMethod(credential.issuer, resolved);
        if (method.id !== methodId)
          throw new Error("VERIFICATION_METHOD_MISMATCH");
      } catch (error) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push(
          error instanceof Error
            ? error.message
            : "VERIFICATION_METHOD_UNAVAILABLE",
        );
        return outcome;
      }
      const pinnedLoader = async (url) =>
        url === methodId
          ? { document: method, documentUrl: url, contextUrl: null }
          : documentLoader(url);
      const result = await jsigs.verify(credential, {
        suite: new DataIntegrityProof({ cryptosuite }),
        purpose: new jsigs.purposes.ProofPurpose({ term: "assertionMethod" }),
        documentLoader: pinnedLoader,
      });
      if (!result.verified) {
        outcome.proof = "unknown";
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("PROOF_INVALID");
        return outcome;
      }
      outcome.proof = "valid";
      try {
        const controller = (await documentLoader(credential.issuer)).document;
        await validateController(credential.issuer, controller, method);
        outcome.issuerAuthorization = "valid";
      } catch (error) {
        const reason =
          error instanceof Error ? error.message : "CONTROLLER_UNAVAILABLE";
        outcome.issuerAuthorization = [
          "KEY_NOT_AUTHORIZED",
          "CONTROLLER_INVALID",
          "VERIFICATION_METHOD_MISMATCH",
          "VERIFICATION_METHOD_INVALID",
        ].includes(reason)
          ? "invalid"
          : "unknown";
        outcome.issues.push(reason);
      }
      if (
        outcome.issuerAuthorization === "valid" &&
        authorizationPolicy?.mode === "current" &&
        !authorizationPolicy.history
      ) {
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORY_REQUIRED");
      } else if (
        outcome.issuerAuthorization === "valid" &&
        authorizationPolicy?.mode === "current" &&
        authorizationPolicy.history
      ) {
        const history = authorizationPolicy.history;
        if (
          history.issuer !== credential.issuer ||
          history.tenantId !== authorizationPolicy.tenantId
        ) {
          outcome.issuerAuthorization = "unknown";
          outcome.issues.push("AUTHORIZATION_POLICY_INVALID");
        } else {
          try {
            policyHistoryVersion = history.checkpointValue();
            const record = history.getKey(methodId);
            if (
              !record ||
              record.state !== "active" ||
              publicKeyDigest(record.key) !== publicKeyDigest(method)
            ) {
              outcome.issuerAuthorization = "invalid";
              outcome.issues.push("KEY_NOT_ACTIVE");
            }
          } catch {
            outcome.issuerAuthorization = "unknown";
            outcome.issues.push("HISTORY_UNAVAILABLE");
          }
        }
      }
    }
    if (statusDocument === undefined && resolveStatus === true) {
      try {
        statusDocument = (
          await documentLoader(credential.credentialStatus.statusListCredential)
        ).document;
      } catch {
        outcome.issues.push("STATUS_RESOLUTION_FAILED");
      }
    }
    if (statusDocument && documentLoader?.assertContexts)
      documentLoader.assertContexts(statusDocument);
    const lifecyclePolicy = historicalPolicy ?? authorizationPolicy;
    const status = await verifyStatus({
      ...statusPolicy,
      keyHistory: lifecyclePolicy?.history ?? statusPolicy?.keyHistory,
      tenantId: lifecyclePolicy?.tenantId ?? statusPolicy?.tenantId,
      credential,
      statusDocument,
      documentLoader,
      now,
    });
    outcome.status = status.status;
    if (status.status === "unknown") outcome.issues.push(status.reason);
    if (policyHistoryVersion) {
      try {
        if (
          JSON.stringify(lifecyclePolicy.history.checkpointValue()) !==
          JSON.stringify(policyHistoryVersion)
        ) {
          outcome.issuerAuthorization = "unknown";
          outcome.issues.push("HISTORY_CHANGED");
        }
      } catch {
        outcome.issuerAuthorization = "unknown";
        outcome.issues.push("HISTORY_UNAVAILABLE");
      }
    }
  } catch (error) {
    if (historicalPolicy && outcome.issuerAuthorization === "not_checked")
      outcome.issuerAuthorization = "unknown";
    if (historicalPolicy && outcome.proof === "not_checked")
      outcome.proof = "unknown";
    outcome.issues.push(
      error instanceof Error ? error.message : "VERIFICATION_ERROR",
    );
  }
  return outcome;
}
