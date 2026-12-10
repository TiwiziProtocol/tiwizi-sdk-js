import type { VerificationResult } from "@volunteer-protocol/core";
/** Implementations must distinguish unavailable status from an active status. */
export interface Verifier {
  verify(document: unknown): Promise<VerificationResult>;
}

/** Trusted storage-independent lifecycle interface; adapters must serialize writes and signing leases. */
export interface PublicVerificationMethod {
  "@context": "https://w3id.org/security/multikey/v1";
  id: string;
  type: "Multikey";
  controller: string;
  publicKeyMultibase: string;
}
export interface KeyAuthorizationRecord {
  key: PublicVerificationMethod;
  state: "registered" | "active" | "retired" | "revoked" | "compromised";
  authorizedFrom: string | null;
  authorizedUntil: string | null;
  compromisedFrom: string | null;
  compromiseUnknown: boolean;
  revokedFrom: string | null;
}
export interface KeyHistory {
  readonly issuer: string;
  readonly tenantId: string;
  getKey(id: string): KeyAuthorizationRecord | undefined;
  listKeys(): PublicVerificationMethod[];
  checkpointValue(): { seq: number; digest: string };
  withActive<T>(
    issuer: string,
    tenantId: string,
    id: string,
    action: (record: KeyAuthorizationRecord) => T,
  ): T;
  withActiveAsync<T>(
    issuer: string,
    tenantId: string | undefined,
    id: string,
    action: () => Promise<T>,
  ): Promise<T>;
  register(
    actor: unknown,
    operationId: string,
    key: PublicVerificationMethod,
  ): Promise<void>;
  activate(actor: unknown, operationId: string, id: string): void;
  rotate(
    actor: unknown,
    operationId: string,
    oldId: string,
    newId: string,
  ): void;
  retire(actor: unknown, operationId: string, id: string): void;
  revoke(actor: unknown, operationId: string, id: string): void;
  compromise(
    actor: unknown,
    operationId: string,
    id: string,
    compromisedAt?: string | null,
  ): void;
  close(): void;
}
