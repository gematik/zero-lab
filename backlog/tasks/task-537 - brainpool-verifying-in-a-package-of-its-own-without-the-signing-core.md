---
id: TASK-537
title: >-
  brainpool: operations on private keys in a package of their own, the root
  verifies only
status: Done
assignee: []
created_date: '2026-12-13T19:58:00Z'
updated_date: '2026-12-17T07:48:00Z'
labels:
  - go
  - brainpool
  - tipki
  - security
dependencies: []
references:
  - go/brainpool/README.md
  - docs/conventions/dependencies.md
priority: medium
type: enhancement
ordinal: 535000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
tipki needs two functions of go/brainpool, ParseCertificate and P256r1, and works on public data alone. They are in the root package, which imports internal/bp256 for signing, ECDH and key derivation, so every program that verifies also builds the constant-time core and the 3154 generated lines of its two fiat fields. The four ZETA Guard programs (zeta-authserver, zeta-pep-proxy, zeta-policy-engine, zeta-admin-tools) get brainpool through tipki only and never sign with it. ZETA Guard is to carry as few lines as possible; the signing part is to stay auditable as it is. Asked for by the maintainer on 2026-12-13.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The root package brainpool holds curves, certificate parsing and public keys, and imports nothing of the signing side; a test proves it
- [x] #2 brainpool/private holds every operation on a private key, under the names the root had
- [x] #3 go/tipki builds neither brainpool/private nor internal/bp256; a test proves it, and the lines a consumer vendors are counted before and after
- [x] #4 internal/bp256 with its fiat fields, provenance and tests is unchanged, byte for byte
- [x] #5 README.md and doc.go say what an auditor of a verifier reads and what one of a signer, with the lines counted
- [x] #6 The release notes name the break of the root's API and how to move
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Decided by the maintainer on 2026-12-13, the other way round than first proposed (a package verify beside an unchanged root): verifying stays in the root, so tipki and the ZETA programs change no import. SignFunc, SignFuncPrivateKey, ECDH, GenerateKey and the parsers of private keys move to brainpool/private in the same module; no wrappers stay in the root, as they would import the core again. That breaks the root's API: idpd, josebp and, outside this repository, zeta-authserver's conformance tests and its OCSP mock follow.

Counted with go mod vendor on 2026-12-13, all .go files, comments included: each of the four ZETA programs carries 5515 lines of brainpool, 4686 of them internal/bp256. In zeta-authserver the OCSP mock of e2e/ signs with brainpool and is in the main module, so its vendor directory keeps the core until the mock is a module of its own, as conformance/ is.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Seven names moved to brainpool/private: SignFunc, SignFuncPrivateKey, ECDH, GenerateKey, ParsePrivateKeyPEM, ParsePKCS8PrivateKey, ParseECPrivateKey. New in the root is CurveFromOID alone, which private needs so as not to repeat the curve table.
Counted with go mod vendor, comments included: a verifier carries 547 lines of brainpool instead of 5515 (355 of code instead of 4302).
Verified: internal/bp256 is unchanged; no test is lost; both guard tests fail when the root imports the core; tests of brainpool and tipki with -race, idpd, epa, pep and pdp; the OpenSSL cross tests; five fuzz targets for 15 s each; just check-changed. just check runs before the merge.
Copies of zeta-pep-proxy, zeta-policy-engine and zeta-admin-tools build against it unchanged. zeta-authserver has to follow: e2e/ocspmock and conformance/ use names that moved.
Open for the release: the version, as the root's API breaks at v1 (v1.5.0 with a notice, or v2 with a new import path), and the release notes (criterion 6).

2026-12-16: rebased onto main; release notes drafted for brainpool v1.5.0, idpd v0.5.0 and tipki v0.38.2. Full check: every step passed but vuln (go-jose v3 in zaddy, TASK-522) and mod-check, which fails for idpd until brainpool v1.5.0 is tagged and pinned; api-lint was skipped without its ruleset.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/brainpool verifies in its root and has everything that takes a private key in go/brainpool/private; a program that only verifies vendors 547 lines of the module instead of 5515, and guard tests in brainpool and tipki keep it so. The root breaks within v1 (v1.5.0, with a notice), so that those who only verify keep their import path.

Released as brainpool v1.5.0, tipki v0.38.2 and idpd v0.5.0. Verified: the steps of just check in go/ but for the known go-jose v3 findings in zaddy (TASK-522), and the three gated idpd suites against the reference environment on 2026-12-17.

Open elsewhere: zeta-authserver follows in e2e/ocspmock and conformance/ when it takes brainpool v1.5.0.
<!-- SECTION:FINAL_SUMMARY:END -->
