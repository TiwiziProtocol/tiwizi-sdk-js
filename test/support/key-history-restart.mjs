import { readFile } from "node:fs/promises";
import { createPrivateKey, createPublicKey } from "node:crypto";
import * as vc from "@digitalbazaar/vc";
import { SqliteKeyHistory } from "../../packages/verifier/dist/key-history.mjs";
import { LocalEvidenceAuthority } from "../../packages/verifier/dist/historical-evidence.mjs";
import { verifyCredential } from "../../packages/verifier/dist/verify.mjs";
import { createShapeValidator } from "../../packages/core/dist/schema.js";
import { validateSemantics } from "../../packages/core/dist/index.js";

const data = JSON.parse(await readFile(process.argv[2], "utf8"));
const schema = JSON.parse(
  await readFile(
    new URL("../../spec/v0.1/schemas/credential.schema.json", import.meta.url),
  ),
);
const context = JSON.parse(
  await readFile(
    new URL("../../spec/v0.1/contexts/contribution.jsonld", import.meta.url),
  ),
);
const docs = new Map([
  [data.issuer, data.controller],
  [data.publicKey.id, data.publicKey],
  ["urn:volunteer-protocol:v0.1:context", context],
]);
const documentLoader = async (url) =>
  docs.has(url)
    ? { document: docs.get(url), documentUrl: url, contextUrl: null }
    : vc.defaultDocumentLoader(url);
const history = new SqliteKeyHistory(data.historyPath, {
  tenantId: "default",
  issuer: data.issuer,
  authorize: (actor) => actor === "admin",
  checkpoint: data.checkpoint,
});
const authority = new LocalEvidenceAuthority({
  path: data.evidencePath,
  authorityId: "urn:synthetic:authority",
  privateKey: createPrivateKey(data.authorityPrivate),
  history,
  documentLoader,
});
try {
  const evidence = authority.getEvidence(data.credential);
  const result = await verifyCredential({
    credential: data.credential,
    documentLoader,
    validateShape: createShapeValidator(schema),
    validateSemantics,
    statusDocument: data.status,
    statusPolicy: { maxAgeMs: 3600000 },
    authorizationPolicy: {
      mode: "historical",
      tenantId: "default",
      history,
      evidence,
      authority: {
        authorityId: "urn:synthetic:authority",
        publicKey: createPublicKey(data.authorityPublic),
      },
    },
  });
  process.stdout.write(
    JSON.stringify({
      proof: result.proof,
      authorization: result.issuerAuthorization,
      status: result.status,
      evidenceRecovered: evidence === data.evidence,
    }),
  );
} finally {
  authority.close();
  history.close();
}
