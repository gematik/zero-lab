---
id: TASK-546
title: >-
  oidf: a relying party's keys change with an overlap: the next and the last key
  beside the one in use
status: To Do
assignee: []
created_date: '2026-12-17T09:30:00Z'
labels:
  - go
  - oidf
  - keys
dependencies: []
priority: medium
ordinal: 543000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in zeta-authserver TASK-371 (2026-12-17). oidf.Keys has one key for each purpose, and publishedKeys names one of each, so a relying party changes its keys all at once. gemSpec asks for more: the next key of the entity statement is in its jwks at least 24 hours before it signs (gemSpec_IDP_FedMaster V1.4.3 A_28859); an ID token key decrypts until the exp of the last statement that named it (gemSpec_IDP_FD V2.2.0 A_28209); every key of a relying party is exchanged after 398 days at most (A_23185-01). decryptIDToken refuses a token whose kid is not DecryptKID, which a token encrypted to the key of before has. The client certificate: an IDP takes the one of a certificate in the jwks it has cached (A_23183, RFC 8705 section 2.2), so the next one has to be shown before it is used as well.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Keys takes the public keys shown beside the signing key and further client certificates, and publishedKeys names them with their kids
- [ ] #2 An ID token is decrypted by the key its kid names, among the one in use and the ones of before; which key new statements offer to IDPs is said
- [ ] #3 oidftest shows a login across a change of each key, with an IDP that still has the statement of before
<!-- AC:END -->
