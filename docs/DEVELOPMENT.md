# Local development

Use Node 24 LTS. Install the pinned lockfile with `npm ci --ignore-scripts`; run `npm run build`, `npm run lint`, `npm run typecheck`, `npm run format:check`, `npm test`, and `npm run poc`. The PoC generates a fresh non-production key in memory. The JSON output is synthetic and suitable only for local experiments. No external services or live integrations are used. The reference issuer, verifier and CLI applications are intentionally deferred; current interfaces are not deployable applications.

Run `npm run demo:issuance` for a synthetic 120-minute issuance, signed status check, export and verification after a new process reopens the SQLite store. This uses ephemeral synthetic keys and temporary files. Applications must keep the signer and document loader under operator control, enforce real authorization outside the demo, and use the issuer export method rather than exposing the low-level store or its draft records.
