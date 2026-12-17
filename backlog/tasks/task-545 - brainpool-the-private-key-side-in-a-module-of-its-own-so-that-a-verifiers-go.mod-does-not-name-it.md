---
id: TASK-545
title: >-
  bpx509: a small module for certificates on Brainpool curves, and brainpool as
  in v1.4.2
status: In Progress
assignee: []
created_date: '2026-12-17T08:00:00Z'
updated_date: '2026-12-17T08:43:00Z'
labels:
  - go
  - brainpool
  - tipki
  - security
dependencies:
  - TASK-537
references:
  - go/brainpool/README.md
  - docs/conventions/dependencies.md
priority: medium
type: enhancement
ordinal: 542000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The reason for the split of TASK-537 is the criticism of home-made cryptography and the audit: the critical servers (zeta-authserver, zeta-pep-proxy, zeta-policy-engine) only verify with Brainpool, through tipki. The split into packages of brainpool v1.5.0 was too confusing, and their go.mod and SBOM still name the module that holds the signing core. Decided by the maintainer on 2026-12-17: start small. A module go/bpx509, named after crypto/x509, has what public data needs, on the standard library alone and with all three curves (P256r1, P384r1, P512r1). Everything else stays in go/brainpool, which imports bpx509, is as compatible with v1.4.2 as can be and retracts v1.5.0.

Not now: further modules (bpecdsa, bpjose) for what stays in brainpool.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 go/bpx509 requires no module and holds no operation on a private key; a test or mod-check proves it
- [ ] #2 go.mod and go.sum of go/tipki do not name go/brainpool; a test or mod-check proves it
- [x] #3 go/bpx509 accepts and refuses the same certificates as brainpool v1.4.2, shown by a differential fuzz run and the corpus of tipki
- [x] #4 The API of go/brainpool is that of v1.4.2, its tests of v1.4.2 pass unchanged, and internal/bp256 is unchanged
- [x] #5 go/brainpool retracts v1.5.0, and the release notes say how to move from v1.4.2 and from v1.5.0
- [ ] #6 The maintainer saw the code before it is committed and before anything is tagged
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. New module go/bpx509: P256r1, P384r1, P512r1, ParseCertificate, ValidatePublicKey. Standard library only; the walk to the public key with encoding/asn1 in place of cryptobyte, compared with the old one by a fuzz test.
2. go/brainpool as in v1.4.2: the operations on private keys back in the root, brainpool/private gone. The curves and the certificate parser come from bpx509, so there is one P256r1 and one copy of the code. go.mod retracts v1.5.0.
3. go/tipki imports bpx509 and no longer names brainpool. go/idpd back to the names of brainpool v1.4.2.
4. Justfile lists, go.work, AGENTS.md, READMEs, release notes.
5. Order of release: bpx509, brainpool, tipki, idpd.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-17: built on refactor/bpx509, not committed. bpx509 is curves.go and x509.go, 317 lines, standard library only. Its constants were compared with the text of RFC 5639; its tests take RFC 7027, Wycheproof on three curves, seven certificates of the BSI Smart Metering PKI, three of gematik, and TR-03111 §3.2.1 and §6. A fuzz run against brainpool v1.4.2 found no difference in 21 million inputs (two minutes; not in the repository, since bpx509 requires no module). The API of brainpool (go doc) and internal/bp256 are those of v1.4.2.
mod-check fails for brainpool, tipki and idpd until bpx509 is tagged: the workspace looks the pinned version up, so the requirement cannot be there before the tag. Criteria 1 and 2 are checked by mod-check from then on; tried in a copy with replace.
<!-- SECTION:NOTES:END -->
