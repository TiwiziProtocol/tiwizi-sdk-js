# Installation and Local Testing — SDK

## Prerequisites

Node 24 (`.nvmrc` 24, `engines >=24 <25`), npm, `node:sqlite` (Node 24+) for SQLite adapters.

## Install

```bash
npm ci --ignore-scripts
npm run build   # tsc -b (package-local dist)
```

## Test

```bash
npm test                          # 76 unit tests (test/*.test.mjs; counts in EVIDENCE.md)
npm run demo:lifecycle            # 16-stage integrated lifecycle (synthetic)
npm run test:consumer             # 17 SDK consumer tests via packed tarballs (isolated; the API consumer test is in tiwizi-server)
npm run lint && npm run typecheck && npm run format:check
npm run license:check             # license-report, production dependencies
npm audit --audit-level=high      # 0 high/critical
```

## Pack validation

```bash
npm run pack:check                # npm pack --dry-run for core/issuer/verifier/sdk
node --input-type=module -e "import '@volunteer-protocol/sdk'; console.log('exports ok')"
ls -lh packages/*/dist
```

## Consumer (isolated)

See `scripts/consumer-test.sh`, which packs the workspaces to a temporary directory and runs the committed `consumer/consumer.test.mjs` (17 tests) and `consumer/consumer.test.ts` (strict TypeScript compilation with `module NodeNext`). Packages are installed from the private source repository or local tarballs; none is published to npm.

## Deno cross-suite

The Deno cross-suite check (`interop/herculas.ts`) moved to the `tiwizi-conformance` repository with the
other interoperability harnesses.
