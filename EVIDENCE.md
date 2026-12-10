# Engineering evidence — tiwizi-sdk-js

The accepted source commit (`d174bb5`) recorded **507** internal engineering test executions across the
whole system. After the migration each execution runs in exactly one repository. This repository runs:

| Suite                   | Command                 | Executions | Origin in the monorepo                                                                                                              |
| ----------------------- | ----------------------- | ---------: | ----------------------------------------------------------------------------------------------------------------------------------- |
| Unit tests              | `npm test`              |         76 | `conformance/*.test.mjs` (issuance-lifecycle 23, issuance 4, key-policy 7, proof 18, resolver 10, rfc3339 3, standards 4, status 7) |
| SDK consumer (tarballs) | `npm run test:consumer` |         17 | `consumer/consumer.test.mjs`                                                                                                        |
| **Total here**          |                         |     **93** |                                                                                                                                     |

Redistribution recorded in the migration report: of the monorepo's 103 `conformance/*.test.mjs`
executions, 76 run here, `cli-reporting` (2) runs in `tiwizi-cli`, and `interface-adapter` (4),
`review-bundle` (2), `profile-validation` (14) and `rdfc-profile` (5) run in `tiwizi-conformance` with the
vectors and the adapter they test. The isolated API consumer test (1) runs in `tiwizi-server`. No test was
removed, replaced by a mock, or weakened.

Not counted in the 507 (as before the migration): the TypeScript consumer compile and execution step, the
demos, pack checks, licence report and dependency audit, which CI also runs.

Limits: synthetic data and keys only; Node 24 only; no W3C conformance claim; no independent security audit.
