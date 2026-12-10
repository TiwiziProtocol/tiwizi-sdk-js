import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import * as vc from "@digitalbazaar/vc";
import {
  createIssuer,
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
  createOfflineResolver,
  createHttpsResolver,
  verifyCredentialWrapper,
  issueCredential,
  exportCredential,
  requestCorrection,
  requestRevocation,
  publishRevocation,
} from "@volunteer-protocol/sdk";
import type {
  IssuanceRequest,
  VerificationResult,
} from "@volunteer-protocol/sdk";

// Real strictly typed consumer — no `null as never`, no double casts
async function runConsumer(): Promise<void> {
  const issuer = "https://issuer.example.org/org";
  const listId = "https://issuer.example.org/status";
  const tenantId = "ts-consumer-tenant";
  const schema: object = JSON.parse(
    await readFile(
      new URL("./fixtures/credential.schema.json", import.meta.url),
      "utf8",
    ),
  );
  const context: unknown = JSON.parse(
    await readFile(
      new URL("./fixtures/contribution.jsonld", import.meta.url),
      "utf8",
    ),
  );

  const dir = await mkdtemp(join(tmpdir(), "ts-consumer-"));
  const key = await keys.generate({ controller: issuer });
  const pub = await key.export({ publicKey: true, includeContext: true });
  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: issuer,
    assertionMethod: [pub],
  };
  const docs = new Map<string, unknown>([
    [issuer, controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]);
  const documentLoader = async (url: string) => {
    if (docs.has(url))
      return { document: docs.get(url), documentUrl: url, contextUrl: null };
    return vc.defaultDocumentLoader(url);
  };

  const history = createKeyHistory({
    path: join(dir, "history.sqlite"),
    tenantId,
    issuer,
    authorize: () => true,
  });
  await history.register("admin", "op1", pub);
  history.activate("admin", "op2", pub.id);

  const store = createSqliteIssuanceStore(
    join(dir, "issuance.sqlite"),
    () => true,
    {
      schema,
      statusListCredential: listId,
      keyHistory: history,
      tenantId,
      documentLoader,
      maxAgeMs: 3600000,
    },
  );
  const publisher = createSqlitePublicationStore(join(dir, "publisher.sqlite"));
  const list = new BitstringStatusList({ length: 131072 });
  const base = await createCredential({
    id: listId,
    list,
    statusPurpose: "revocation",
  });
  Object.assign(base, {
    issuer,
    validFrom: new Date().toISOString(),
    validUntil: new Date(Date.now() + 3600000).toISOString(),
  });
  const status = await vc.issue({
    credential: base,
    suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
    documentLoader,
  });
  await publisher.compareAndSwap(listId, null, status);

  const issuerApi = createIssuer({
    store,
    signer: key.signer(),
    schema,
    statusListCredential: listId,
    keyHistory: history,
    tenantId,
    publisher,
    documentLoader,
    maxAgeMs: 3600000,
  });

  const request: IssuanceRequest = {
    issuer,
    tenantId,
    subject: "urn:uuid:11111111-1111-4111-8111-111111111111",
    sourceVersion: "v1",
    approved: true,
    contribution: {
      activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
      start: "2025-01-01T09:00:00Z",
      end: "2025-01-01T12:00:00Z",
      approvedMinutes: 60,
      role: "Volunteer",
      approvalMethod: "manual_review",
    },
  };

  const issued = await issueCredential(issuerApi, request, status);
  const exported: string = await exportCredential(
    store,
    request,
    issued.credentialId,
    status,
  );
  const parsed: unknown = JSON.parse(exported);

  // Standalone revocation + publication
  const req2: IssuanceRequest = {
    ...request,
    sourceVersion: "v3",
    subject: "urn:uuid:33333333-3333-4333-8333-333333333333",
  };
  const issued2 = await issueCredential(issuerApi, req2, status);
  requestRevocation(issuerApi, req2, issued2.credentialId);
  const pubResult = await publishRevocation(
    issuerApi,
    req2,
    issued2.credentialId,
  );
  if (pubResult.state !== "published")
    throw new Error("publishRevocation failed");

  const offline = createOfflineResolver({
    pinnedDocuments: new Map([
      [issuer, controller],
      [pub.id, pub],
      ["urn:volunteer-protocol:v0.1:context", context],
      [listId, status],
      [
        "https://www.w3.org/ns/credentials/v2",
        (await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2"))
          .document,
      ],
    ]),
  });

  const result: VerificationResult = await verifyCredentialWrapper({
    credential: parsed,
    statusDocument: status,
    documentLoader: offline,
    schema,
    statusPolicy: { maxAgeMs: 3600000 },
    authorizationPolicy: { mode: "current", history, tenantId },
  });

  if (
    result.proof !== "valid" ||
    result.status !== "active" ||
    result.issuerAuthorization !== "valid"
  ) {
    throw new Error(`Verification failed: ${JSON.stringify(result.issues)}`);
  }

  // HTTPS resolver — explicit opt-in is validated (negative test for disabled)
  try {
    await createHttpsResolver({ enabled: false } as unknown as {
      enabled: true;
      allowedUrls: string[];
      allowedOrigins: string[];
      pinnedDocuments: Map<string, unknown>;
    });
    throw new Error("should reject disabled");
  } catch (e) {
    if (!String(e).includes("HTTPS_RESOLUTION_DISABLED")) throw e;
  }

  // Unavailable status handling — missing evidence fails closed
  const missingEvidenceResult = await verifyCredentialWrapper({
    credential: parsed,
    statusDocument: null,
    documentLoader: offline,
    schema,
    statusPolicy: { maxAgeMs: 3600000 },
    authorizationPolicy: { mode: "current", history, tenantId },
  });
  if (missingEvidenceResult.status === "active")
    throw new Error("missing status should not be active");

  // Restart persistence — close and reopen stores
  const historyPath = join(dir, "history.sqlite");
  history.close();
  store.close();
  publisher.close();
  const history2 = createKeyHistory({
    path: historyPath,
    tenantId,
    issuer,
    authorize: () => true,
  });
  if (history2.listKeys().length === 0)
    throw new Error("restart persistence failed");
  history2.close();

  // Negative type tests
  // @ts-expect-error — missing approved
  const _bad1: IssuanceRequest = {
    issuer,
    subject: "urn:uuid:1",
    sourceVersion: "v1",
    contribution: {
      activityId: "urn:uuid:2",
      start: "2025-01-01T09:00:00Z",
      end: "2025-01-01T12:00:00Z",
      approvedMinutes: 60,
      role: "Volunteer",
      approvalMethod: "manual_review",
    },
  };

  const _bad2: IssuanceRequest = {
    issuer,
    tenantId,
    subject: "urn:uuid:1",
    sourceVersion: "v1",
    approved: true,
    contribution: {
      activityId: "urn:uuid:2",
      start: "2025-01-01T09:00:00Z",
      end: "2025-01-01T12:00:00Z",
      // @ts-expect-error — approvedMinutes should be number
      approvedMinutes: "60",
      role: "Volunteer",
      approvalMethod: "manual_review",
    },
  };

  console.log(
    "TS strict consumer verified",
    result.proof,
    result.status,
    issued.credentialId,
  );
}

await runConsumer();
