# Verifier Quickstart — @volunteer-protocol/sdk

```ts
import {
  verifyCredentialWrapper,
  createOfflineResolver,
  createHttpsResolver,
} from "@volunteer-protocol/sdk";
import { createShapeValidator } from "@volunteer-protocol/core/schema";
import { validateSemantics } from "@volunteer-protocol/core";

const schema = JSON.parse(
  await readFile("spec/v0.1/schemas/credential.schema.json"),
);
const context = JSON.parse(
  await readFile("spec/v0.1/contexts/contribution.jsonld"),
);

// Offline (default) — only pinned documents
const offline = createOfflineResolver({
  pinnedDocuments: new Map([
    ["https://issuer.example.org/org", controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
    [listId, statusDocument],
  ]),
});
const result = await verifyCredentialWrapper({
  credential: JSON.parse(exported),
  statusDocument, // null → unknown (fail-closed)
  documentLoader: offline,
  schema,
  statusPolicy: { maxAgeMs: 3600000 },
  // For historical key (retired/compromised), supply explicit policy:
  // authorizationPolicy: { mode: "historical", history, tenantId, evidence, trustAnchor: "urn:synthetic:evidence-authority", maxAgeMs: 3600000 }
});
console.log(result);
// { proof: "valid"|"invalid"|"unknown"|"not_checked",
//   issuerAuthorization: "valid"|"invalid"|"unknown"|"not_checked",
//   status: "active"|"revoked"|"unknown", // unknown !== active
//   issuerTrust: "not_checked", presenterIdentity: "not_checked", claimAccuracy: "not_checked",
//   issues: ValidationIssue[] }

// HTTPS — explicitly enabled, exact allowlists
const httpsResolver = await createHttpsResolver({
  enabled: true,
  allowedUrls: [
    "https://issuer.example.org/org",
    "https://issuer.example.org/status",
  ],
  allowedOrigins: ["https://issuer.example.org"],
  pinnedDocuments: new Map([
    [issuer, controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
  ]),
});
// Throws SdkError("HTTPS_RESOLUTION_DISABLED") if enabled !== true
// Throws RESOLUTION_DENIED for non-allowlisted URLs, private IPs, redirects, gzip, etc.
```

- No `verified` boolean; check each outcome.
- `status: "unknown"` on stale/tampered/unavailable/rollback — never treat as `"active"`.
- `issuerTrust`/`presenterIdentity`/`claimAccuracy` are always `"not_checked"` (separation).
- Missing `evidence` in historical mode → `issuerAuthorization: "unknown"` (fail-closed).
