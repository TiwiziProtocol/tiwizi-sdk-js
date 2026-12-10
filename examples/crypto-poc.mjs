import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { createShapeValidator } from "../packages/core/dist/schema.js";
import { validateSemantics } from "../packages/core/dist/index.js";
const context = JSON.parse(
  await readFile(
    new URL("../spec/v0.1/contexts/contribution.jsonld", import.meta.url),
  ),
);
const schema = JSON.parse(
  await readFile(
    new URL("../spec/v0.1/schemas/credential.schema.json", import.meta.url),
  ),
);
const validate = createShapeValidator(schema);
const issuer = "https://issuer.example.org/organization";
export async function setup() {
  const key = await keys.generate({ controller: issuer });
  const publicKey = await key.export({ publicKey: true, includeContext: true });
  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: issuer,
    assertionMethod: [publicKey],
  };
  const docs = new Map([
    ["urn:volunteer-protocol:v0.1:context", context],
    [publicKey.id, publicKey],
    [issuer, controller],
  ]);
  const documentLoader = async (url) =>
    docs.has(url)
      ? { contextUrl: null, documentUrl: url, document: docs.get(url) }
      : vc.defaultDocumentLoader(url);
  const credential = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "urn:volunteer-protocol:v0.1:context",
    ],
    id: "urn:uuid:9c03a810-249e-4de7-bf5d-ec9eb2b9f001",
    type: ["VerifiableCredential", "VolunteerContributionCredential"],
    issuer,
    validFrom: "2025-01-01T00:00:00Z",
    credentialSubject: {
      id: "urn:uuid:4fc72905-707a-4ce3-943f-91e141d18888",
      contribution: {
        activityId: "urn:uuid:2642061a-7319-450d-bf2c-061455c50001",
        start: "2024-12-30T09:00:00Z",
        end: "2024-12-30T12:00:00Z",
        approvedMinutes: 150,
        role: "Community support",
        approvalMethod: "manual_review",
      },
    },
    credentialStatus: {
      id: "https://issuer.example.org/status/1#42",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "42",
      statusListCredential: "https://issuer.example.org/status/1",
    },
  };
  const signed = await vc.issue({
    credential,
    suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
    documentLoader,
  });
  async function verify(input) {
    if (Buffer.byteLength(JSON.stringify(input)) > 65536)
      return { verified: false, reason: "DOCUMENT_TOO_LARGE" };
    const errors = validate(input);
    if (errors.length)
      return { verified: false, reason: "SCHEMA_INVALID", errors };
    if (validateSemantics(input).length)
      return { verified: false, reason: "SEMANTICS_INVALID" };
    const result = await vc.verifyCredential({
      credential: input,
      suite: new DataIntegrityProof({ cryptosuite }),
      documentLoader,
      checkStatus: async () => ({ verified: true }),
    });
    return {
      verified: result.verified,
      reason: result.verified ? "PROOF_ONLY" : "PROOF_INVALID",
    };
  }
  return { signed, verify, controller, publicKey };
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const { signed, verify } = await setup();
  console.log(
    JSON.stringify(
      {
        credential: signed,
        verification: await verify(signed),
        warning:
          "Proof and key authorization only; status, trust, identity and accuracy are not checked.",
      },
      null,
      2,
    ),
  );
}
