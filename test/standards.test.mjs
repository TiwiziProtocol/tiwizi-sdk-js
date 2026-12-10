import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { createShapeValidator } from "../packages/core/dist/schema.js";
import { validateSemantics } from "../packages/core/dist/index.js";

// Pinned official vectors — synthetic subset, not full W3C compliance
const schema = JSON.parse(
  await readFile(
    new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
  ),
);
const vectors = JSON.parse(
  await readFile(new URL("./vectors/vectors.json", import.meta.url)),
);
const validateShape = createShapeValidator(schema);

test("W3C VC Data Model 2.0 minimal vector via shape validator (internal vs W3C)", () => {
  const w3cVec = vectors.vectors.find((v) => v.id === "w3c-vc-2.0-minimal");
  assert.ok(w3cVec);
  // Our schema requires VolunteerContributionCredential, so minimal W3C vector alone is insufficient — we test that our schema correctly rejects it (distinguishes internal vs W3C)
  const minimalW3C = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: "urn:uuid:1",
    type: ["VerifiableCredential"],
    issuer: w3cVec.issuer,
    validFrom: w3cVec.validFrom,
    credentialSubject: w3cVec.credentialSubject,
    credentialStatus: {
      id: "https://example.org/status#0",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: "https://example.org/status",
    },
    proof: w3cVec.proof,
  };
  const issues = validateShape(minimalW3C);
  // Should fail because missing VolunteerContributionCredential and other required fields — proves we distinguish
  assert.ok(issues.length > 0);
});

test("W3C Bitstring Status List entry vector via schema", () => {
  const vec = vectors.vectors.find((v) => v.id === "w3c-bitstring-entry");
  assert.ok(vec);
  const cred = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:1",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer: "https://issuer.example.org/org",
    validFrom: "2025-01-01T00:00:00Z",
    credentialSubject: {
      id: "urn:uuid:s",
      contribution: {
        activityId: "urn:uuid:a",
        start: "2025-01-01T00:00:00Z",
        end: "2025-01-02T00:00:00Z",
        approvedMinutes: 60,
        role: "Volunteer",
        approvalMethod: "manual_review",
      },
    },
    credentialStatus: {
      id: "https://example.org/status#0",
      type: vec.type,
      statusPurpose: vec.statusPurpose,
      statusListIndex: vec.statusListIndex,
      statusListCredential: vec.statusListCredential,
    },
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-rdfc-2022",
      proofPurpose: "assertionMethod",
      verificationMethod: "https://issuer.example.org/key#1",
      proofValue: "z1",
    },
  };
  assert.equal(validateShape(cred).length, 0);
});

test("W3C EdDSA cryptosuite vector via proof check", () => {
  const vec = vectors.vectors.find((v) => v.id === "w3c-eddsa-proof");
  assert.ok(vec);
  const cred = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:1",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer: "https://issuer.example.org/org",
    validFrom: "2025-01-01T00:00:00Z",
    credentialSubject: {
      id: "urn:uuid:s",
      contribution: {
        activityId: "urn:uuid:a",
        start: "2025-01-01T00:00:00Z",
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
      cryptosuite: vec.cryptosuite,
      proofPurpose: vec.proofPurpose,
      verificationMethod: vec.verificationMethod,
      proofValue: "z1",
    },
  };
  assert.equal(validateShape(cred).length, 0);
  assert.equal(
    validateSemantics(cred).filter((i) => i.code === "INTERVAL_INVALID").length,
    0,
  );
});

test("Internal protocol vs W3C distinction is documented", async () => {
  const readme = await readFile(
    new URL("./vectors/README.md", import.meta.url),
    "utf8",
  );
  assert.ok(readme.includes("Distinguish internal protocol tests"));
  assert.ok(
    vectors.w3c &&
      vectors.w3c["vc-data-model-2.0"] &&
      vectors.w3c["vc-data-model-2.0"].includes("2025"),
  );
});
