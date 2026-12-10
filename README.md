# Tiwizi Protocol — JavaScript SDK

Open standards and infrastructure for verifiable volunteering and human contributions. ⵜⵉⵡⵉⵣⵉ — Founded in Morocco. Built for the world.

> **Status: v0.1.0-alpha.1 — Public Developer Preview (experimental).** Not suitable for production
> credentials, real personal data, regulated deployments or operational reliance. No independent security
> audit, legal production approval or independent interoperability verification has been completed. Use
> synthetic data and keys only.
>
> **Licence:** Apache-2.0. Copyright 2026 Jawad Benhammou. Path-level SPDX identifiers are in `REUSE.toml`;
> third-party material keeps its own licence (`THIRD_PARTY_NOTICES.md`). The licences grant no rights in
> the Tiwizi Protocol names or logos.

**Where this fits.** Consumes the frozen specification from tiwizi-spec. Its packed tarballs are the verified artifacts that tiwizi-cli, tiwizi-server and tiwizi-conformance install instead of an npm registry. Repository directory: [TiwiziProtocol](https://github.com/TiwiziProtocol).

A coordinated TypeScript workspace for Node 24:

| Package                        | Path                | Role                                                                        |
| ------------------------------ | ------------------- | --------------------------------------------------------------------------- |
| `@volunteer-protocol/core`     | `packages/core`     | Profile model, JSON Schema shape validation, semantic checks                |
| `@volunteer-protocol/verifier` | `packages/verifier` | Proof, issuer-authorization and status verification; resolvers; key history |
| `@volunteer-protocol/issuer`   | `packages/issuer`   | Issuance, correction, revocation, status publication (SQLite reference)     |
| `@volunteer-protocol/sdk`      | `packages/sdk`      | Typed facade with separate verification outcomes (no universal `verified`)  |

The package namespace `@volunteer-protocol/*` is a frozen v0.1 identifier and is not renamed for branding.
**Nothing is published to npm.** Use a clone, or the verified tarballs described below.

## Build and test

```bash
npm ci --ignore-scripts
npm run build
npm test                 # 76 unit tests (test/*.test.mjs)
npm run test:consumer    # 17 consumer tests against packed tarballs, in an isolated directory
npm run lint && npm run typecheck && npm run format:check
npm run demo:lifecycle   # synthetic end-to-end lifecycle demo (also: poc, demo:issuance, demo:correction, ...)
npm run check:spec       # vendored spec artifacts match the pinned tiwizi-spec commit
npm audit --audit-level=high
```

Guides: [`docs/`](docs/) (installation, issuer and verifier quickstarts, API, storage adapters, security
configuration, limitations).

## Specification dependency

Tests and examples read the frozen JSON-LD context and JSON Schema from `spec/v0.1/`. These are
byte-for-byte copies from `TiwiziProtocol/tiwizi-spec`, pinned by commit and SHA-256 in
[`spec/SPEC_PIN.json`](spec/SPEC_PIN.json) and checked by `npm run check:spec`. They are never edited here.

## Verified artifacts for other repositories

`tiwizi-cli`, `tiwizi-server` and `tiwizi-conformance` consume this SDK as **verified package artifacts**
instead of a registry:

```bash
npm run artifacts        # npm pack of the four packages + artifacts/PROVENANCE.json
```

`PROVENANCE.json` records the source commit and tree, the toolchain, each tarball's SHA-256 and npm
integrity, and a content digest (every file path and SHA-256 inside the tarball). Consumers vendor the
tarballs under `vendor/tiwizi-sdk-js/`, check them against `PROVENANCE.json` before installing, and the
coordinated release manifest pins the SDK commit they were built from. Rebuilding at that commit reproduces
the same content digests.

## Evidence

Test counts and their place in the system-wide total: [`EVIDENCE.md`](EVIDENCE.md).

## Provenance

Migrated as a clean snapshot (no development history) from the private Tiwizi development repository at
the accepted commit `d174bb56089ff102783b912cf54e697c0190cf6a`. `packages/core`, `packages/issuer`,
`packages/verifier` and `packages/sdk` are byte-identical to that commit.

## Known limitations

- Not published to npm; install from a clone or the verified tarballs.
- Single reference implementation of the cryptography stack (Digital Bazaar libraries); no independent audit.
- The SQLite issuer store is a reference adapter (single writer), not a production database layer.
- Package names use the frozen `@volunteer-protocol/*` scope until a namespace migration is approved.

The project-wide list is in [KNOWN_LIMITATIONS.md](https://github.com/TiwiziProtocol/governance/blob/main/KNOWN_LIMITATIONS.md).

## Contributing

Contributions to software are made under the Developer Certificate of Origin 1.1 (`git commit -s`). External
pull requests are not accepted yet, until a Code of Conduct contact is designated and the specification patent
commitment is approved; issues and discussions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [governance repository](https://github.com/TiwiziProtocol/governance).

## Security

Report vulnerabilities privately through GitHub private vulnerability reporting (the repository's
**Security** tab), never in a public issue. See [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0. Copyright 2026 Jawad Benhammou. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE)
and [`REUSE.toml`](REUSE.toml) for path-level SPDX identifiers. Third-party material keeps its own licence:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Names and logos are covered by the
[trademark policy](https://github.com/TiwiziProtocol/governance/blob/main/policies/TRADEMARK_POLICY.md), not by these licences.
