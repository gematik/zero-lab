---
id: TASK-558
title: 'jwz: the ML-DSA entries cite RFC 9964 and match its names and key type'
status: To Do
assignee: []
created_date: '2027-01-01T08:26:00Z'
labels:
  - jwz
  - spec
dependencies: []
references:
  - https://www.rfc-editor.org/rfc/rfc9964
  - rust/jwz/src/jwa/names.rs
  - rust/jwz/src/jwa/registry.rs
  - rust/jwz/docs/adr/0001-jwz.md
priority: low
ordinal: 555000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
jwz registers ML-DSA-44, ML-DSA-65 and ML-DSA-87 with kty AKP as reserved (rust/jwz/src/jwa/registry.rs, src/jwa/names.rs). The comment in names.rs cites draft-ietf-cose-dilithium. The IETF datatracker lists that draft as published as RFC 9964, ML-DSA for JOSE and COSE (Proposed Standard); the RFC text has not been read against jwz yet. The task is to read it and bring the citation, the algorithm names, the key type and the ADR (rust/jwz/docs/adr/0001-jwz.md) in line with it. Implementing ML-DSA is not part of this task: it needs a new dependency (RustCrypto ml-dsa, 0.1.3 on 2027-01-01) and the maintainer's decision.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 the names and the key type jwz reserves for ML-DSA are the ones RFC 9964 registers, checked against the RFC text
- [ ] #2 names.rs, the registry and ADR 0001 cite RFC 9964, not the draft, and the traceability table is regenerated
- [ ] #3 a token or JWK that names an ML-DSA algorithm is still refused as unsupported, with a test named after RFC 9964
<!-- AC:END -->
