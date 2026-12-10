# Generic adapter boundary

An adopter independently authorizes activity-scoped approvals and maps minimized approved contributions to the generic `ContributionAdapter` contract. The issuer must independently verify delegation and atomically persist source/version uniqueness, status allocation and audit; the current contract does not implement these controls. No private implementation or live integration is included.
