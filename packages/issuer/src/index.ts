import type { Contribution } from "@volunteer-protocol/core";
export interface IssuanceRequest {
  issuer: string;
  tenantId?: string;
  subject: string;
  sourceVersion: string;
  approved: boolean;
  contribution: Contribution;
}
/** Implementations must atomically check authorization, uniqueness and persist issuance intent. */
export interface IssuanceStore {
  reserve(
    request: IssuanceRequest,
  ): Promise<"reserved" | "duplicate" | "unauthorized">;
}
export interface Issuer {
  issue(request: IssuanceRequest): Promise<unknown>;
}

/** Process-local demonstration only; not durable or safe for multi-process issuance. */
export class InMemoryIssuanceStore implements IssuanceStore {
  private readonly reservations = new Set<string>();
  constructor(
    private readonly authorize: (request: IssuanceRequest) => boolean,
  ) {}
  async reserve(
    request: IssuanceRequest,
  ): Promise<"reserved" | "duplicate" | "unauthorized"> {
    if (!request.approved || !this.authorize(request)) return "unauthorized";
    const key = JSON.stringify([request.issuer, request.sourceVersion]);
    if (this.reservations.has(key)) return "duplicate";
    this.reservations.add(key);
    return "reserved";
  }
}
