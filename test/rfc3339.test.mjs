import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { validateSemantics } from "../packages/core/dist/index.js";
import { createShapeValidator } from "../packages/core/dist/schema.js";

const schema = JSON.parse(
  await readFile(
    new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
  ),
);
const validateShape = createShapeValidator(schema);
const vectors = JSON.parse(
  await readFile(new URL("./vectors/vectors.json", import.meta.url)),
);

test("RFC 3339 valid edge cases via validateSemantics", () => {
  for (const dt of vectors.rfc3339.valid) {
    const cred = {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "urn:volunteer-protocol:v0.1:context",
      ],
      id: "urn:uuid:1",
      type: ["VerifiableCredential", "VolunteerContributionCredential"],
      issuer: "https://issuer.example.org/org",
      validFrom: dt,
      credentialSubject: {
        id: "urn:uuid:subject",
        contribution: {
          activityId: "urn:uuid:act",
          start: dt,
          end: "2026-01-02T00:00:00Z",
          approvedMinutes: 60,
          role: "Volunteer",
          approvalMethod: "manual_review",
        },
      },
      credentialStatus: {
        id: "https://issuer.example.org/status#0",
        type: "BitstringStatusListEntry",
        statusPurpose: "revocation",
        statusListIndex: "0",
        statusListCredential: "https://issuer.example.org/status",
      },
      proof: {
        type: "DataIntegrityProof",
        cryptosuite: "eddsa-rdfc-2022",
        proofPurpose: "assertionMethod",
        verificationMethod: "https://issuer.example.org/key#1",
        proofValue: "z1",
      },
    };
    const issues = validateSemantics(cred);
    assert.equal(
      issues.filter((i) => i.code === "INTERVAL_INVALID").length,
      0,
      `should not be INTERVAL_INVALID for ${dt}`,
    );
  }
});

test("RFC 3339 invalid edge cases via shape validator", async () => {
  for (const dt of vectors.rfc3339.invalid) {
    const cred = {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "urn:volunteer-protocol:v0.1:context",
      ],
      id: "urn:uuid:1",
      type: ["VerifiableCredential", "VolunteerContributionCredential"],
      issuer: "https://issuer.example.org/org",
      validFrom: dt,
      credentialSubject: {
        id: "urn:uuid:subject",
        contribution: {
          activityId: "urn:uuid:act",
          start: dt,
          end: "2025-01-02T00:00:00Z",
          approvedMinutes: 60,
          role: "Volunteer",
          approvalMethod: "manual_review",
        },
      },
      credentialStatus: {
        id: "https://issuer.example.org/status#0",
        type: "BitstringStatusListEntry",
        statusPurpose: "revocation",
        statusListIndex: "0",
        statusListCredential: "https://issuer.example.org/status",
      },
      proof: {
        type: "DataIntegrityProof",
        cryptosuite: "eddsa-rdfc-2022",
        proofPurpose: "assertionMethod",
        verificationMethod: "https://issuer.example.org/key#1",
        proofValue: "z1",
      },
    };
    const shapeIssues = validateShape(cred);
    const semIssues = validateSemantics(cred);
    const hasInvalid =
      shapeIssues.length > 0 ||
      semIssues.some((i) => i.code === "INTERVAL_INVALID");
    assert.ok(hasInvalid, `should be invalid for ${dt}`);
  }
});

test("RFC 3339 leap and timezone edge cases", () => {
  const leapValid = "2024-02-29T12:00:00Z"; // 2024 is leap
  const leapInvalid = "2023-02-29T12:00:00Z"; // 2023 not leap
  const credValid = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:1",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer: "https://issuer.example.org/org",
    validFrom: leapValid,
    credentialSubject: {
      id: "urn:uuid:subject",
      contribution: {
        activityId: "urn:uuid:act",
        start: leapValid,
        end: "2024-03-01T12:00:00Z",
        approvedMinutes: 60,
        role: "Volunteer",
        approvalMethod: "manual_review",
      },
    },
    credentialStatus: {
      id: "https://issuer.example.org/status#0",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: "https://issuer.example.org/status",
    },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-rdfc-2022",
      proofPurpose: "assertionMethod",
      verificationMethod: "https://issuer.example.org/key#1",
      proofValue: "z1",
    },
  };
  assert.equal(
    validateSemantics(credValid).filter((i) => i.code === "INTERVAL_INVALID")
      .length,
    0,
  );
  const credInvalid = {
    ...credValid,
    credentialSubject: {
      ...credValid.credentialSubject,
      contribution: {
        ...credValid.credentialSubject.contribution,
        start: leapInvalid,
      },
    },
  };
  // shape may accept 2023-02-29 as date-time (ajv-formats allows), but semantic interval will be invalid due to Date.parse
  const semInvalid = validateSemantics(credInvalid);
  // We check that at least one validation fails (shape or semantic) for invalid leap
  assert.ok(validateShape(credInvalid).length > 0 || semInvalid.length > 0);
});
