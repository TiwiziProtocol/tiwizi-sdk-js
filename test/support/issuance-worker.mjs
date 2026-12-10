import { readFile } from "node:fs/promises";
import * as vc from "@digitalbazaar/vc";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { SqliteIssuanceStore } from "../../packages/issuer/dist/sqlite.js";
import { SqliteKeyHistory } from "../../packages/verifier/dist/key-history.mjs";
import { CredentialIssuer } from "../../packages/issuer/dist/service.mjs";
const data = JSON.parse(await readFile(process.argv[3], "utf8"));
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
const key = await keys.from(data.key);
const docs = new Map([
  [data.publicKey.id, data.publicKey],
  [data.request.issuer, data.controller],
  ["urn:volunteer-protocol:v0.1:context", context],
]);
const documentLoader = async (url) =>
  docs.has(url)
    ? { contextUrl: null, documentUrl: url, document: docs.get(url) }
    : vc.defaultDocumentLoader(url);
const security = {
  schema,
  statusListCredential: data.listId,
  maxAgeMs: 3600000,
  documentLoader,
};
const history = new SqliteKeyHistory(`${process.argv[2]}.keys`, {
  tenantId: data.request.tenantId ?? "default",
  issuer: data.request.issuer,
  authorize: (actor) => actor === "fixture",
});
await history.register("fixture", "register", data.publicKey);
history.activate("fixture", "activate", data.publicKey.id);
security.keyHistory = history;
const authorize = (r) =>
  r.issuer === data.request.issuer && r.subject === data.request.subject;
const store = new SqliteIssuanceStore(process.argv[2], authorize, security);
try {
  const api = new CredentialIssuer({ store, signer: key.signer(), security });
  const result = data.oldId
    ? await api.requestCorrection(data.request, data.oldId)
    : await api.issue(data.request, data.evidence);
  process.stdout.write(JSON.stringify(result));
} finally {
  store.close();
  history.close();
}
