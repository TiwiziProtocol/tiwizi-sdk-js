/** Evaluate separately supplied, authenticated authorization evidence; never use proof.created as evidence. */
export async function evaluateHistoricalAuthorization({
  issuer,
  verificationMethod,
  evidence,
  authenticateEvidence,
  policy = "current",
  now = new Date(),
}) {
  if (
    !["current", "historical"].includes(policy) ||
    typeof authenticateEvidence !== "function"
  )
    return { authorization: "unknown", reason: "POLICY_INVALID" };
  try {
    if (!evidence || (await authenticateEvidence(evidence)) !== true)
      return { authorization: "unknown", reason: "EVIDENCE_UNAUTHENTICATED" };
    if (
      evidence.issuer !== issuer ||
      evidence.verificationMethod !== verificationMethod ||
      evidence.purpose !== "assertionMethod"
    )
      return { authorization: "invalid", reason: "AUTHORIZATION_MISMATCH" };
    const current = now.getTime(),
      start = Date.parse(evidence.authorizedFrom),
      end =
        evidence.authorizedUntil == null
          ? Infinity
          : Date.parse(evidence.authorizedUntil),
      compromised =
        evidence.compromisedFrom == null
          ? Infinity
          : Date.parse(evidence.compromisedFrom);
    if (
      !Number.isFinite(current) ||
      !Number.isFinite(start) ||
      Number.isNaN(end) ||
      Number.isNaN(compromised) ||
      end <= start
    )
      return { authorization: "unknown", reason: "EVIDENCE_INVALID" };
    const when =
      policy === "historical"
        ? Date.parse(evidence.independentlyObservedAt)
        : current;
    if (!Number.isFinite(when) || when > current)
      return { authorization: "unknown", reason: "TRUSTED_TIME_UNAVAILABLE" };
    if (when < start || when >= end || when >= compromised)
      return { authorization: "invalid", reason: "KEY_NOT_AUTHORIZED" };
    return { authorization: "valid", reason: "EVIDENCE_ACCEPTED" };
  } catch {
    return { authorization: "unknown", reason: "EVIDENCE_UNAVAILABLE" };
  }
}
