export type ApprovalMethod = "manual_review" | "reviewed_attendance";
export interface Contribution {
  activityId: string;
  start: string;
  end: string;
  approvedMinutes: number;
  role: string;
  approvalMethod: ApprovalMethod;
}
export interface Credential {
  "@context": string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil?: string;
  credentialSubject: { id: string; contribution: Contribution };
  credentialStatus: {
    id: string;
    type: "BitstringStatusListEntry";
    statusPurpose: "revocation";
    statusListIndex: string;
    statusListCredential: string;
  };
  proof: {
    type: string;
    cryptosuite: string;
    proofPurpose: string;
    verificationMethod: string;
    proofValue: string;
    created?: string;
  };
}
export type ErrorCode =
  | "SCHEMA_INVALID"
  | "INTERVAL_INVALID"
  | "MINUTES_INVALID"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "PROOF_INVALID"
  | "KEY_UNAUTHORIZED"
  | "STATUS_UNKNOWN"
  | "DOCUMENT_TOO_LARGE";
export interface ValidationIssue {
  code: ErrorCode;
  message: string;
}
export type Outcome = "valid" | "invalid" | "unknown" | "not_checked";
export interface VerificationResult {
  proof: Outcome;
  issuerAuthorization: Outcome;
  status: "active" | "revoked" | "unknown";
  issuerTrust: Outcome;
  presenterIdentity: Outcome;
  claimAccuracy: Outcome;
  issues: ValidationIssue[];
}
export { isRfc3986Uri } from "./uri.js";
const timestamp =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/;
/**
 * Profile timestamp check (SPEC-009): RFC 3339 date-time with a mandatory offset, upper-case `T` and `Z`,
 * and a calendar-valid date and time of day. `Date.parse` alone is not enough: it rolls 30 February and
 * 31 April over to March and May, and accepts hour 24. Leap seconds (second 60) are not accepted: the
 * interval arithmetic cannot represent them, so they fail closed (an existing restriction, kept).
 */
export function isRfc3339Timestamp(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const m = timestamp.exec(value);
  if (!m) return false;
  const [year, month, day, hour, minute, second] = m
    .slice(1, 7)
    .map(Number) as [number, number, number, number, number, number];
  const daysInMonth = [
    31,
    year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28,
    31,
    30,
    31,
    30,
    31,
    31,
    30,
    31,
    30,
    31,
  ];
  if (month < 1 || month > 12 || day < 1 || day > (daysInMonth[month - 1] ?? 0))
    return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  if (m[7] !== undefined && (Number(m[7]) > 23 || Number(m[8]) > 59))
    return false;
  return Number.isFinite(Date.parse(value));
}
/**
 * The full RFC 3339 `date-time` grammar (section 5.6), used by the schema's `date-time` format so that it is
 * neither looser nor stricter than the RFC: case-insensitive `T` and `Z`, a leap second only as 23:59:60 UTC,
 * calendar-valid dates, a numeric offset with a colon. This is wider than `isRfc3339Timestamp`, which is the
 * profile's stricter semantic rule (no leap seconds, upper-case designators) applied to contribution times.
 */
const dateTime =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;
export function isRfc3339DateTime(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const m = dateTime.exec(value);
  if (!m) return false;
  const [year, month, day, hour, minute, second] = m
    .slice(1, 7)
    .map(Number) as [number, number, number, number, number, number];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (month < 1 || month > 12 || day < 1 || day > (days[month - 1] ?? 0))
    return false;
  if (hour > 23 || minute > 59 || second > 60) return false;
  let offset = 0;
  if (m[7] !== undefined) {
    const oh = Number(m[8]);
    const om = Number(m[9]);
    if (oh > 23 || om > 59) return false;
    offset = (m[7] === "-" ? -1 : 1) * (oh * 60 + om);
  }
  if (second === 60) {
    const utcMinutes = (((hour * 60 + minute - offset) % 1440) + 1440) % 1440;
    if (utcMinutes !== 23 * 60 + 59) return false;
  }
  return true;
}
export function validateSemantics(
  credential: Credential,
  now = new Date(),
): ValidationIssue[] {
  const c = credential.credentialSubject.contribution;
  const issues: ValidationIssue[] = [];
  const start = Date.parse(c.start);
  const end = Date.parse(c.end);
  const from = Date.parse(credential.validFrom);
  const until =
    credential.validUntil === undefined
      ? undefined
      : Date.parse(credential.validUntil);
  if (
    ![
      c.start,
      c.end,
      credential.validFrom,
      ...(credential.validUntil ? [credential.validUntil] : []),
    ].every(isRfc3339Timestamp) ||
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    end <= start ||
    (until !== undefined && (!Number.isFinite(until) || until <= from))
  )
    issues.push({
      code: "INTERVAL_INVALID",
      message: "Invalid contribution or credential interval",
    });
  if (
    !Number.isSafeInteger(c.approvedMinutes) ||
    c.approvedMinutes <= 0 ||
    c.approvedMinutes * 60000 > end - start
  )
    issues.push({
      code: "MINUTES_INVALID",
      message:
        "Approved minutes must be positive whole minutes within the interval",
    });
  if (Number.isFinite(from) && from > now.getTime())
    issues.push({
      code: "NOT_YET_VALID",
      message: "Credential is not yet valid",
    });
  if (until !== undefined && Number.isFinite(until) && until <= now.getTime())
    issues.push({ code: "EXPIRED", message: "Credential has expired" });
  return issues;
}
export interface StatusResolver {
  resolve(credential: Credential): Promise<"active" | "revoked" | "unknown">;
}
export interface ContributionAdapter {
  submitApproved(input: {
    issuer: string;
    subjectPseudonym: string;
    sourceVersion: string;
    contribution: Contribution;
    approval: { authorized: true };
  }): Promise<{ credentialId: string }>;
}

/** Schema checking is separate from semantics, proofs, status, and trust. */
export interface ShapeValidator {
  (document: unknown): ValidationIssue[];
}
/** Reject requests without explicit authorization before invoking persistence. */
export function validateApproval(approved: boolean): ValidationIssue[] {
  return approved
    ? []
    : [{ code: "SCHEMA_INVALID", message: "Contribution is not approved" }];
}
