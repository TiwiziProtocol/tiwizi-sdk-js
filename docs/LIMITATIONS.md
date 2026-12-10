# SDK Limitations — Synthetic-Only

- Private, experimental, no production issuance; Gates F/G/H/I BLOCKED (release gates in the `governance` repository).
- In-memory ephemeral keys (`@digitalbazaar/ed25519-multikey` `generate`), no HSM; `LocalEvidenceAuthority` local clock, not public timestamp.
- Exact `JSON.stringify` evidence digests — property reordering invalidates.
- First-observation rollback blind spot; backup+checkpoint restore both undetectable.
- Evidence expiry (`maxAgeMs`, default 86400000) — no renewal after key retirement.
- Legacy verification without `authorizationPolicy` uses current controller only, cannot know compromise.
- Vocabulary URNs `urn:volunteer-protocol:v0.1:*` provisional; `https://www.w3.org/ns/credentials/v2` pinned, unknown contexts `CONTEXT_NOT_PINNED`.
- `dist` `.mjs` declarations are `any`-typed `.d.mts` where JSDoc missing (incrementally converting to TS).
- `node:sqlite` requires Node 24; no browser `IndexedDB` adapter yet (do not claim).
- No holder binding, selective disclosure, W3C full conformance, or `verified: boolean` (outcomes separate).
- Licenses: `npm run license:check` (license-report, production dependencies) is an inventory, not legal review (Gate G is BLOCKED); `npm audit --audit-level=high` is run in CI.
- Not published: packages are private (`private: true`); install only from the private source repository or local tarballs.
- Current test counts: see [`EVIDENCE.md`](../EVIDENCE.md).
