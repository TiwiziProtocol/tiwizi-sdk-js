#!/usr/bin/env bash
set -euo pipefail
# Reproducible isolated consumer test — no /tmp fallback, no reduced coverage
if [ ! -f "consumer/consumer.test.mjs" ]; then
  echo "ERROR: consumer/consumer.test.mjs missing — commit all fixtures" >&2
  exit 1
fi
if [ ! -f "consumer/consumer.test.ts" ]; then
  echo "ERROR: consumer/consumer.test.ts missing" >&2
  exit 1
fi
if [ ! -f "consumer/fixtures/credential.schema.json" ] || [ ! -f "consumer/fixtures/contribution.jsonld" ]; then
  echo "ERROR: consumer/fixtures missing" >&2
  exit 1
fi
if [ ! -f "consumer/package.json" ] || [ ! -f "consumer/tsconfig.json" ]; then
  echo "ERROR: consumer/package.json or tsconfig.json missing" >&2
  exit 1
fi
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
echo "Packing to $DIR"
npm pack --workspace=@volunteer-protocol/core --pack-destination="$DIR" >/dev/null
npm pack --workspace=@volunteer-protocol/issuer --pack-destination="$DIR" >/dev/null
npm pack --workspace=@volunteer-protocol/verifier --pack-destination="$DIR" >/dev/null
npm pack --workspace=@volunteer-protocol/sdk --pack-destination="$DIR" >/dev/null
mkdir -p "$DIR/consumer"
# Copy committed consumer fixtures — ensure imports resolve from tarballs, not workspace
cp -r consumer/fixtures "$DIR/consumer/"
cp consumer/consumer.test.mjs "$DIR/consumer/"
cp consumer/consumer.test.ts "$DIR/consumer/"
cp consumer/tsconfig.json "$DIR/consumer/"
cp consumer/global.d.ts "$DIR/consumer/"
cp consumer/package.json "$DIR/consumer/package.json.tmp"
# Pin dependencies to file:../*.tgz for isolated install
cat > "$DIR/consumer/package.json" <<JSON
{
  "name": "@volunteer-protocol/consumer-test",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "dependencies": {
    "@volunteer-protocol/core": "file:../volunteer-protocol-core-0.1.0.tgz",
    "@volunteer-protocol/issuer": "file:../volunteer-protocol-issuer-0.1.0.tgz",
    "@volunteer-protocol/verifier": "file:../volunteer-protocol-verifier-0.1.0.tgz",
    "@volunteer-protocol/sdk": "file:../volunteer-protocol-sdk-0.1.0.tgz",
    "@digitalbazaar/ed25519-multikey": "1.3.1",
    "@digitalbazaar/vc": "7.3.0",
    "@digitalbazaar/data-integrity": "2.5.0",
    "@digitalbazaar/eddsa-rdfc-2022-cryptosuite": "1.3.0",
    "@digitalbazaar/vc-bitstring-status-list": "2.0.1"
  },
  "devDependencies": {
    "@types/node": "22.20.5",
    "typescript": "5.9.3"
  }
}
JSON
cd "$DIR/consumer"
echo "Installing consumer dependencies from tarballs (isolated, no workspace) — deterministic via committed lockfile"
if [ ! -f "$OLDPWD/consumer/package-lock.json" ]; then
  echo "ERROR: consumer/package-lock.json missing — commit deterministic lockfile" >&2
  exit 1
fi
cp "$OLDPWD/consumer/package-lock.json" ./package-lock.json
# Enforce deterministic install — never regenerate lockfile
npm ci --ignore-scripts
# Verify lockfile was not silently rewritten
if ! cmp -s "$OLDPWD/consumer/package-lock.json" ./package-lock.json; then
  echo "ERROR: lockfile was rewritten during install — not deterministic" >&2
  diff -u "$OLDPWD/consumer/package-lock.json" ./package-lock.json | head -n 20 >&2 || true
  exit 1
fi
echo "Running TypeScript compilation (strict) in isolated consumer"
npx tsc --noEmit
echo "Executing TypeScript consumer (strict, tarball imports, 14 steps)"
npx tsc --outDir ./dist-consumer --module NodeNext --moduleResolution NodeNext --target ES2022 --skipLibCheck false consumer.test.ts
cp -r fixtures ./dist-consumer/fixtures
node ./dist-consumer/consumer.test.js
# The isolated API runtime import and OpenAPI test moved with the HTTP API to tiwizi-server
# (consumer/api-consumer.test.mjs there); it is counted once, in that repository.
echo "Running runtime consumer tests (17 lifecycle steps, tarball imports)"
node --test consumer.test.mjs
