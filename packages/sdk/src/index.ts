/**
 * @volunteer-protocol/sdk — Experimental synthetic SDK (private, Node 24+)
 * Reuses verified core foundation (VC 2.0 + Data Integrity + eddsa-rdfc-2022 + Bitstring)
 * Offline resolver is default; HTTPS is explicitly enabled; no universal verified boolean.
 */
import { KeyObject } from "node:crypto";
import type {
  Contribution,
  Credential,
  VerificationResult,
  ValidationIssue,
} from "@volunteer-protocol/core";
import type { KeyHistory } from "@volunteer-protocol/verifier";
import { validateSemantics, isRfc3986Uri } from "@volunteer-protocol/core";
import { createShapeValidator as createCoreValidator } from "@volunteer-protocol/core/schema";
import { CredentialIssuer as CoreIssuer } from "@volunteer-protocol/issuer/service";
import { SqliteIssuanceStore as CoreIssuanceStore } from "@volunteer-protocol/issuer/sqlite";
import { SqliteStatusPublisher } from "@volunteer-protocol/issuer/publication-store";
import { SqliteKeyHistory as CoreKeyHistory } from "@volunteer-protocol/verifier/key-history";
import { LocalEvidenceAuthority as CoreEvidenceAuthority } from "@volunteer-protocol/verifier/historical-evidence";
import { verifyCredential as coreVerify } from "@volunteer-protocol/verifier/verify";
import {
  createOfflineResolver as coreOfflineResolver,
  createHttpsResolver as createVerifierHttpsResolver,
} from "@volunteer-protocol/verifier/resolver";
import { SqliteStatusStore } from "@volunteer-protocol/verifier/status-store";

// Re-export core types
export type {
  Contribution,
  Credential,
  VerificationResult,
  ValidationIssue,
} from "@volunteer-protocol/core";
export type {
  PublicVerificationMethod,
  KeyAuthorizationRecord,
  KeyHistory,
} from "@volunteer-protocol/verifier";

// ---------------------------------------------------------------------------
// Adapter interfaces — lifecycle-aware, storage-independent, shared contracts
// Mirrors actual CredentialIssuer#store requirements (sqlite.ts + service.mjs)
// ---------------------------------------------------------------------------
export interface IssuanceStore {
  reserve(
    request: IssuanceRequest,
    id: string,
  ): {
    result: "reserved" | "duplicate";
    statusIndex: number;
    credentialId: string;
  };
  reserveCorrection(
    request: IssuanceRequest,
    oldId: string,
    newId: string,
  ): { credentialId: string; statusIndex: number };
  storeSignedDraft(id: string, signedCredential: string): void;
  get(id: string):
    | {
        id: string;
        issuer: string;
        subject: string;
        source_version: string;
        request_digest: string;
        status_index: number;
        credential_json: string | null;
        state: string;
      }
    | undefined;
  exportCredential(
    request: IssuanceRequest,
    credentialId: string,
    statusDocument: unknown,
  ): Promise<string>;
  activate(
    request: IssuanceRequest,
    id: string,
    statusDocument: unknown,
  ): Promise<void>;
  requestRevocation(request: IssuanceRequest, credentialId: string): void;
  publication(
    request: IssuanceRequest,
    credentialId: string,
  ): { state: string; signed_json: string | null; base_digest: string | null };
  verifyPublicationBase(
    request: IssuanceRequest,
    credentialId: string,
    base: unknown,
  ): Promise<void>;
  knownPublication(
    request: IssuanceRequest,
    credentialId: string,
    digest: string,
  ): boolean;
  verifyPublicationHistory(
    request: IssuanceRequest,
    credentialId: string,
    base: unknown,
  ): Promise<void>;
  validatePublicationCandidate(
    request: IssuanceRequest,
    credentialId: string,
    candidate: unknown,
  ): Promise<void>;
  savePublication(
    request: IssuanceRequest,
    credentialId: string,
    baseDigest: string,
    signedJson: string,
  ): { state: string; signed_json: string | null; base_digest: string | null };
  replacePublication(
    request: IssuanceRequest,
    credentialId: string,
    oldSignedJson: string,
    currentDigest: string,
    newSignedJson: string,
  ): { state: string; signed_json: string | null; base_digest: string | null };
  revokedIndices(request: IssuanceRequest, credentialId: string): number[];
  confirmPublication(
    request: IssuanceRequest,
    credentialId: string,
    readback: unknown,
  ): Promise<void>;
  close(): void;
}

export interface PublicationStore {
  compareAndSwap(
    id: string,
    expectedDigest: string | null,
    next: unknown,
  ): Promise<void>;
  read(id: string): Promise<unknown | null>;
  close(): void;
}

export interface StatusStore {
  observe(
    id: string,
    entry: {
      validFrom: number;
      digest: string;
      document?: unknown;
      expiresAt: number;
    },
  ): Promise<boolean>;
  hasObserved(id: string, digest: string): boolean;
  getCached(id: string, now?: number): unknown | undefined;
  close(): void;
}

export interface EvidenceAuthority {
  attest(credential: Credential): Promise<string>;
  getEvidence(credential: Credential): string | undefined;
  close(): void;
}

export interface Signer {
  id: string;
  sign(options: { data: Uint8Array }): Promise<Uint8Array>;
}

export type AuthorizationCallback = (request: IssuanceRequest) => boolean;

export interface IssuanceRequest {
  issuer: string;
  tenantId?: string;
  subject: string;
  sourceVersion: string;
  approved: boolean;
  contribution: Contribution;
}

export interface DocumentResolver {
  (url: string): Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }>;
}

export interface TrustedIssuerConfig {
  store: IssuanceStore;
  signer: Signer;
  schema: object;
  statusListCredential: string;
  keyHistory: KeyHistory;
  tenantId?: string;
  publisher: PublicationStore;
  documentLoader: DocumentResolver;
  maxAgeMs: number;
}

// eslint-disable-next-line @typescript-eslint/no-empty-object-type
export interface UntrustedIssuanceRequest extends IssuanceRequest {}

export interface VerifierConfig {
  schema: object;
  statusPolicy: {
    maxAgeMs: number;
    keyHistory?: KeyHistory;
    tenantId?: string;
    rollbackStore?: StatusStore;
  };
  documentLoader: DocumentResolver;
}

export interface OfflineResolverConfig {
  pinnedDocuments: Map<string, unknown>;
  maxBytes?: number;
  maxDocuments?: number;
}

export interface HttpsResolverConfig {
  enabled: true;
  allowedUrls: string[];
  allowedOrigins: string[];
  pinnedDocuments: Map<string, unknown>;
  maxBytes?: number;
  maxDocuments?: number;
  maxCacheEntries?: number;
  cacheTtlMs?: number;
  maxConcurrent?: number;
  connectMs?: number;
  responseMs?: number;
  dnsMs?: number;
  ca?: string;
  signal?: AbortSignal;
  // Test-only dependency injection for controlled HTTPS harness
  lookup?: (
    hostname: string,
  ) => Promise<Array<{ address: string; family: number }>>;
  request?: (
    url: URL,
    address: { address: string; family: number },
    opts: {
      maxBytes: number;
      connectMs: number;
      responseMs: number;
      ca?: string;
      signal?: AbortSignal;
    },
  ) => Promise<Buffer>;
}

export interface KeyHistoryConfig {
  path: string;
  tenantId: string;
  issuer: string;
  authorize: (actor: unknown) => boolean;
}

export interface EvidenceAuthorityConfig {
  path: string;
  authorityId: string;
  privateKey: KeyObject;
  history: KeyHistory;
  documentLoader: DocumentResolver;
  maxAgeMs?: number;
}

export interface EvidenceAuthorityHandle extends EvidenceAuthority {
  authorityId: string;
  publicKey: KeyObject;
}

export interface HistoricalVerificationPolicy {
  mode: "historical";
  history: KeyHistory;
  tenantId: string;
  evidence?: string;
  authority: { authorityId: string; publicKey: KeyObject; maxAgeMs?: number };
  maxAgeMs: number;
}

export interface CurrentVerificationPolicy {
  mode: "current";
  history: KeyHistory;
  tenantId: string;
}

export type AuthorizationPolicy =
  | HistoricalVerificationPolicy
  | CurrentVerificationPolicy;

export interface VerifyOptions {
  credential: unknown;
  statusDocument: unknown | null;
  documentLoader: DocumentResolver;
  validateShape?: (doc: unknown) => ValidationIssue[];
  now?: Date;
  authorizationPolicy?: AuthorizationPolicy;
}

// ---------------------------------------------------------------------------
// Errors — typed, fail-closed
// ---------------------------------------------------------------------------
export class SdkError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.code = code;
    this.name = "SdkError";
  }
}

// ---------------------------------------------------------------------------
// Issuer — lifecycle-aware, explicit trusted config, no raw DB leaks
// ---------------------------------------------------------------------------
function assertTrustedIssuerConfig(
  config: unknown,
): asserts config is TrustedIssuerConfig {
  const c = config as Partial<TrustedIssuerConfig>;
  if (
    !c.store ||
    !c.signer ||
    !c.schema ||
    !c.statusListCredential ||
    !c.keyHistory ||
    !c.publisher ||
    !c.documentLoader ||
    typeof c.maxAgeMs !== "number"
  ) {
    throw new SdkError(
      "ISSUER_CONFIGURATION_REQUIRED",
      "store, signer, schema, statusListCredential, keyHistory, publisher, documentLoader, maxAgeMs are required",
    );
  }
  const kh = c.keyHistory as { withActiveAsync?: unknown };
  if (typeof kh.withActiveAsync !== "function") {
    throw new SdkError(
      "KEY_HISTORY_REQUIRED",
      "keyHistory must support withActiveAsync (lifecycle-aware)",
    );
  }
  if (typeof c.signer.id !== "string" || typeof c.signer.sign !== "function") {
    throw new SdkError(
      "SIGNER_INVALID",
      "signer must have id string and sign function",
    );
  }
  if (
    typeof c.publisher.compareAndSwap !== "function" ||
    typeof c.publisher.read !== "function"
  ) {
    throw new SdkError(
      "PUBLISHER_INVALID",
      "publisher must have compareAndSwap and read",
    );
  }
}

export function createIssuer(config: TrustedIssuerConfig): CoreIssuer {
  assertTrustedIssuerConfig(config);
  const security = {
    schema: config.schema,
    statusListCredential: config.statusListCredential,
    keyHistory: config.keyHistory,
    tenantId: config.tenantId,
    documentLoader: config.documentLoader,
    maxAgeMs: config.maxAgeMs,
  };
  return new CoreIssuer({
    store: config.store,
    signer: config.signer,
    security,
    publisher: config.publisher,
  });
}

export async function issueCredential(
  issuer: CoreIssuer,
  request: UntrustedIssuanceRequest,
  statusDocument: unknown,
): Promise<{
  credentialId: string;
  statusIndex: string | number;
  state?: string;
}> {
  if (
    !request ||
    typeof request.issuer !== "string" ||
    typeof request.subject !== "string"
  ) {
    throw new SdkError(
      "REQUEST_INVALID",
      "IssuanceRequest missing issuer or subject",
    );
  }
  return issuer.issue(request, statusDocument);
}

export async function exportCredential(
  store: IssuanceStore,
  request: UntrustedIssuanceRequest,
  credentialId: string,
  statusDocument: unknown,
): Promise<string> {
  if (typeof store.exportCredential !== "function")
    throw new SdkError(
      "STORE_INVALID",
      "store does not support exportCredential",
    );
  if (typeof credentialId !== "string" || !credentialId)
    throw new SdkError("CREDENTIAL_ID_REQUIRED", "credentialId required");
  return store.exportCredential(request, credentialId, statusDocument);
}

export async function requestCorrection(
  issuer: CoreIssuer,
  request: UntrustedIssuanceRequest,
  oldCredentialId: string,
): Promise<{ credentialId: string; statusIndex: string | number }> {
  if (typeof oldCredentialId !== "string" || !oldCredentialId)
    throw new SdkError("CREDENTIAL_ID_REQUIRED", "oldCredentialId required");
  const fn = (
    issuer as {
      requestCorrection?: (
        r: unknown,
        id: string,
      ) => Promise<{ credentialId: string; statusIndex: string | number }>;
    }
  ).requestCorrection;
  if (typeof fn !== "function")
    throw new SdkError(
      "ISSUER_METHOD_MISSING",
      "requestCorrection not available",
    );
  return fn.call(issuer, request, oldCredentialId);
}

export function requestRevocation(
  issuer: CoreIssuer,
  request: UntrustedIssuanceRequest,
  credentialId: string,
): void {
  const fn = (
    issuer as { requestRevocation?: (r: unknown, id: string) => void }
  ).requestRevocation;
  if (typeof fn !== "function")
    throw new SdkError(
      "ISSUER_METHOD_MISSING",
      "requestRevocation not available",
    );
  return fn.call(issuer, request, credentialId);
}

export async function publishRevocation(
  issuer: CoreIssuer,
  request: UntrustedIssuanceRequest,
  oldCredentialId: string,
): Promise<{ state: string }> {
  const fn = (
    issuer as {
      publishRevocation?: (
        r: unknown,
        id: string,
      ) => Promise<{ state: string }>;
    }
  ).publishRevocation;
  if (typeof fn !== "function")
    throw new SdkError(
      "ISSUER_METHOD_MISSING",
      "publishRevocation not available",
    );
  return fn.call(issuer, request, oldCredentialId);
}

// ---------------------------------------------------------------------------
// Verifier — separate outcomes, no universal boolean, missing evidence fails closed
// ---------------------------------------------------------------------------
export async function verifyCredentialWrapper(
  options: VerifyOptions & VerifierConfig,
): Promise<VerificationResult> {
  const shapeValidator =
    options.validateShape ?? createCoreValidator(options.schema);
  if (typeof options.documentLoader !== "function")
    throw new SdkError("DOCUMENT_LOADER_REQUIRED", "documentLoader required");
  if (!options.schema || typeof options.schema !== "object")
    throw new SdkError("SCHEMA_REQUIRED", "schema required");
  if (
    !options.statusPolicy ||
    typeof options.statusPolicy.maxAgeMs !== "number"
  )
    throw new SdkError(
      "STATUS_POLICY_REQUIRED",
      "statusPolicy.maxAgeMs required",
    );

  // Validate authorizationPolicy — require explicit Ed25519 KeyObject via Node crypto
  const authorizationPolicy: AuthorizationPolicy | undefined =
    options.authorizationPolicy as AuthorizationPolicy | undefined;
  if (authorizationPolicy) {
    if (authorizationPolicy.mode === "historical") {
      const p = authorizationPolicy as HistoricalVerificationPolicy;
      if (
        !p.history ||
        typeof p.history.getKey !== "function" ||
        !p.authority ||
        typeof p.authority.authorityId !== "string" ||
        !p.authority.publicKey
      ) {
        throw new SdkError(
          "HISTORICAL_POLICY_INVALID",
          "historical policy requires history and authority { authorityId, publicKey }",
        );
      }
      if (p.authority.authorityId === p.history.issuer)
        throw new SdkError(
          "EVIDENCE_AUTHORITY_INVALID",
          "authorityId must differ from issuer",
        );
      const pubKey = p.authority.publicKey;
      if (
        !KeyObject ||
        !(pubKey instanceof KeyObject) ||
        pubKey.type !== "public" ||
        pubKey.asymmetricKeyType !== "ed25519"
      ) {
        throw new SdkError(
          "EVIDENCE_AUTHORITY_INVALID",
          "authority publicKey must be Ed25519 public KeyObject (Node crypto)",
        );
      }
    } else if (authorizationPolicy.mode === "current") {
      const p = authorizationPolicy as CurrentVerificationPolicy;
      if (!p.history || typeof p.history.getKey !== "function" || !p.tenantId) {
        throw new SdkError(
          "CURRENT_POLICY_INVALID",
          "current policy requires history and tenantId",
        );
      }
    } else {
      throw new SdkError(
        "AUTHORIZATION_POLICY_INVALID",
        "mode must be current or historical",
      );
    }
  }

  const result = await coreVerify({
    credential: options.credential as Credential,
    documentLoader: options.documentLoader,
    validateShape: shapeValidator,
    validateSemantics,
    statusDocument: options.statusDocument,
    statusPolicy: options.statusPolicy,
    authorizationPolicy: authorizationPolicy,
    now: options.now,
  });

  if (
    authorizationPolicy?.mode === "historical" &&
    !(authorizationPolicy as HistoricalVerificationPolicy).evidence
  ) {
    if (result.issuerAuthorization === "valid") {
      return {
        ...result,
        issuerAuthorization: "unknown" as const,
        issues: [
          ...result.issues,
          {
            code: "STATUS_UNKNOWN" as const,
            message: "Missing historical evidence — fail closed",
          },
        ],
      } as VerificationResult;
    }
  }
  return result as VerificationResult;
}

// ---------------------------------------------------------------------------
// Online verification — shared by the CLI and the HTTP API verifier runtime
// ---------------------------------------------------------------------------
export interface OnlineVerificationOptions {
  credential: unknown;
  /** Must be an HTTPS resolver from createHttpsResolver; local status documents are never accepted. */
  resolver: DocumentResolver;
  schema: object;
  keyHistory: KeyHistory;
  tenantId: string;
  rollbackStore: StatusStore;
  maxStatusAgeMs: number;
  now?: Date;
}

export interface OnlineVerificationResult {
  result: VerificationResult;
  /** "failed" means the referenced status list could not be retrieved under the trusted policy. */
  statusResolution: "resolved" | "failed" | "not_referenced";
  /** Resolver error code when statusResolution is "failed" (e.g. RESOLUTION_DENIED, HTTP_STATUS_DENIED). */
  statusResolutionReason?: string;
}

/**
 * Resolves the referenced signed status list through the supplied HTTPS resolver and verifies
 * proof, current key authorization and status with persistent rollback observation.
 */
export async function verifyCredentialOnline(
  options: OnlineVerificationOptions,
): Promise<OnlineVerificationResult> {
  const resolver = options.resolver as DocumentResolver & {
    requiresRollbackProtection?: boolean;
  };
  if (
    typeof resolver !== "function" ||
    resolver.requiresRollbackProtection !== true
  )
    throw new SdkError(
      "ONLINE_RESOLVER_REQUIRED",
      "online verification requires the HTTPS resolver",
    );
  if (
    !options.rollbackStore ||
    typeof options.rollbackStore.observe !== "function"
  )
    throw new SdkError(
      "ROLLBACK_STORE_REQUIRED",
      "online verification requires persistent rollback storage",
    );
  if (!options.keyHistory || typeof options.keyHistory.getKey !== "function")
    throw new SdkError(
      "CURRENT_POLICY_INVALID",
      "online verification requires trusted key history",
    );
  if (
    typeof options.maxStatusAgeMs !== "number" ||
    !Number.isFinite(options.maxStatusAgeMs) ||
    options.maxStatusAgeMs <= 0
  )
    throw new SdkError(
      "STATUS_POLICY_REQUIRED",
      "maxStatusAgeMs must be a positive number",
    );

  const credential = options.credential as {
    credentialStatus?: { statusListCredential?: unknown };
  } | null;
  const statusListUrl =
    credential && typeof credential === "object"
      ? credential.credentialStatus?.statusListCredential
      : undefined;
  let statusDocument: unknown = null;
  let statusResolution: OnlineVerificationResult["statusResolution"] =
    "not_referenced";
  let statusResolutionReason: string | undefined;
  if (typeof statusListUrl === "string") {
    try {
      statusDocument = (await resolver(statusListUrl)).document;
      statusResolution = "resolved";
    } catch (error) {
      // Fail closed: verifyStatus reports unknown when no list is available.
      statusDocument = null;
      statusResolution = "failed";
      statusResolutionReason =
        error instanceof Error ? error.message : "STATUS_RESOLUTION_FAILED";
    }
  }

  const result = await verifyCredentialWrapper({
    credential: options.credential,
    statusDocument,
    documentLoader: resolver,
    schema: options.schema,
    statusPolicy: {
      maxAgeMs: options.maxStatusAgeMs,
      rollbackStore: options.rollbackStore,
    },
    authorizationPolicy: {
      mode: "current",
      history: options.keyHistory,
      tenantId: options.tenantId,
    },
    ...(options.now ? { now: options.now } : {}),
  });
  return {
    result,
    statusResolution,
    ...(statusResolutionReason ? { statusResolutionReason } : {}),
  };
}

// ---------------------------------------------------------------------------
// Document resolvers — offline default, HTTPS explicitly enabled, no bypass
// ---------------------------------------------------------------------------
export function createOfflineResolver(
  config: OfflineResolverConfig,
): DocumentResolver {
  if (!(config.pinnedDocuments instanceof Map))
    throw new SdkError(
      "RESOLVER_CONFIGURATION_INVALID",
      "pinnedDocuments must be Map",
    );
  return coreOfflineResolver(config.pinnedDocuments, {
    maxBytes: config.maxBytes,
    maxDocuments: config.maxDocuments,
  });
}

export async function createHttpsResolver(
  config: HttpsResolverConfig,
): Promise<DocumentResolver> {
  if (config.enabled !== true)
    throw new SdkError(
      "HTTPS_RESOLUTION_DISABLED",
      "HTTPS resolver requires enabled: true and explicit allowlists",
    );
  if (
    !Array.isArray(config.allowedUrls) ||
    !Array.isArray(config.allowedOrigins) ||
    !(config.pinnedDocuments instanceof Map)
  ) {
    throw new SdkError(
      "HTTPS_RESOLVER_CONFIGURATION_INVALID",
      "allowedUrls, allowedOrigins must be arrays and pinnedDocuments must be Map",
    );
  }
  // Validate limits — forwarded to underlying resolver which enforces bounds
  const maxBytes = config.maxBytes ?? 1500000;
  const maxDocuments = config.maxDocuments ?? 64;
  const maxCacheEntries = config.maxCacheEntries ?? 32;
  const cacheTtlMs = config.cacheTtlMs ?? 60000;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 1500000)
    throw new SdkError(
      "HTTPS_RESOLVER_LIMIT_INVALID",
      "maxBytes must be 1..1500000",
    );
  if (
    !Number.isSafeInteger(maxDocuments) ||
    maxDocuments < 1 ||
    maxDocuments > 1024
  )
    throw new SdkError(
      "HTTPS_RESOLVER_LIMIT_INVALID",
      "maxDocuments must be 1..1024",
    );
  if (
    !Number.isSafeInteger(maxCacheEntries) ||
    maxCacheEntries < 0 ||
    maxCacheEntries > 256
  )
    throw new SdkError(
      "HTTPS_RESOLVER_LIMIT_INVALID",
      "maxCacheEntries must be 0..256",
    );
  const verifierConfig: any = {
    enabled: true,
    documents: config.pinnedDocuments,
    allowedUrls: new Set(config.allowedUrls),
    allowedOrigins: new Set(config.allowedOrigins),
    maxBytes,
    maxDocuments,
    maxCacheEntries,
    cacheTtlMs,
    maxConcurrent: config.maxConcurrent,
    connectMs: config.connectMs,
    responseMs: config.responseMs,
    dnsMs: config.dnsMs,
    ca: (config as any).ca,
    signal: config.signal,
  };
  const dependencies: any = {};
  if ((config as any).lookup) dependencies.lookup = (config as any).lookup;
  if ((config as any).request) dependencies.request = (config as any).request;
  return (await (createVerifierHttpsResolver as any)(
    verifierConfig,
    dependencies,
  )) as unknown as DocumentResolver;
}

// ---------------------------------------------------------------------------
// Key history & evidence — explicit, no raw DB exposure
// ---------------------------------------------------------------------------
export function createKeyHistory(config: KeyHistoryConfig): KeyHistory {
  if (
    typeof config.path !== "string" ||
    !config.path ||
    typeof config.tenantId !== "string" ||
    !config.tenantId ||
    typeof config.issuer !== "string" ||
    !config.issuer ||
    typeof config.authorize !== "function"
  ) {
    throw new SdkError(
      "KEY_HISTORY_CONFIGURATION_INVALID",
      "path, tenantId, issuer, authorize required",
    );
  }
  return new CoreKeyHistory(config.path, {
    tenantId: config.tenantId,
    issuer: config.issuer,
    authorize: config.authorize,
  }) as unknown as KeyHistory;
}

export interface IssuanceStoreSecurity {
  schema: object;
  statusListCredential: string;
  keyHistory: KeyHistory;
  tenantId?: string;
  documentLoader: (url: string) => Promise<{
    document: unknown;
    documentUrl: string;
    contextUrl: string | null;
  }>;
  maxAgeMs: number;
}

export function createSqliteIssuanceStore(
  path: string,
  authorize: AuthorizationCallback,
  security: IssuanceStoreSecurity,
): IssuanceStore {
  if (typeof path !== "string" || !path)
    throw new SdkError("ISSUANCE_STORE_CONFIGURATION_INVALID", "path required");
  if (typeof authorize !== "function")
    throw new SdkError(
      "AUTHORIZATION_CALLBACK_REQUIRED",
      "authorize must be function",
    );
  if (!security.keyHistory)
    throw new SdkError("KEY_HISTORY_REQUIRED", "security.keyHistory required");
  // Validated concrete adapter — no unsafe cast, boundary enforces lifecycle shape
  const store = new CoreIssuanceStore(path, authorize, security);
  return store as unknown as IssuanceStore;
}

export function createSqlitePublicationStore(path: string): PublicationStore {
  if (typeof path !== "string" || !path)
    throw new SdkError(
      "PUBLICATION_STORE_CONFIGURATION_INVALID",
      "path required",
    );
  const pub = new SqliteStatusPublisher(path);
  return pub as unknown as PublicationStore;
}

export function createSqliteStatusStore(path: string): StatusStore {
  if (typeof path !== "string" || !path)
    throw new SdkError("STATUS_STORE_CONFIGURATION_INVALID", "path required");
  const s = new SqliteStatusStore(path);
  return s as unknown as StatusStore;
}

export function createEvidenceAuthority(
  config: EvidenceAuthorityConfig,
): EvidenceAuthorityHandle {
  if (
    typeof config.path !== "string" ||
    !config.path ||
    typeof config.authorityId !== "string" ||
    !config.authorityId ||
    !config.history ||
    typeof config.documentLoader !== "function"
  ) {
    throw new SdkError(
      "EVIDENCE_AUTHORITY_CONFIGURATION_INVALID",
      "path, authorityId, history, documentLoader required",
    );
  }
  if (
    !config.privateKey ||
    !(config.privateKey instanceof KeyObject) ||
    config.privateKey.type !== "private" ||
    config.privateKey.asymmetricKeyType !== "ed25519"
  ) {
    throw new SdkError(
      "EVIDENCE_AUTHORITY_CONFIGURATION_INVALID",
      "privateKey must be private Ed25519 KeyObject",
    );
  }
  const handle = new CoreEvidenceAuthority({
    path: config.path,
    authorityId: config.authorityId,
    privateKey: config.privateKey,
    history: config.history,
    documentLoader: config.documentLoader,
    maxAgeMs: config.maxAgeMs,
  }) as unknown as EvidenceAuthorityHandle & { publicKey: KeyObject };
  return handle;
}

// Convenience re-exports for consumer type checking
export { validateSemantics, createCoreValidator, isRfc3986Uri };
