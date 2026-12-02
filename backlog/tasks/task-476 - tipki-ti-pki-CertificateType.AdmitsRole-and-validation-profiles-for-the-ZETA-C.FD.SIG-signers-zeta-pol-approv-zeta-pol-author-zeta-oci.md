---
id: TASK-476
title: >-
  tipki, ti-pki: CertificateType.AdmitsRole and validation profiles for the ZETA
  C.FD.SIG signers (zeta-pol-approv, zeta-pol-author, zeta-oci)
status: Done
assignee: []
created_date: '2026-12-02 19:36'
updated_date: '2026-12-02 20:02'
labels:
  - go
  - ti-pki
  - spec
dependencies: []
priority: medium
type: feature
ordinal: 476000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ehca (the eHealthCA client) is getting creation profiles for the ZETA signers and cross-checks every creation profile against tipki's baseline by equality, including the role. C.FD.SIG's baseline carries no RoleOIDs (Fachdienst types are discriminated per profile), so the cross-check needs a question tipki can answer: is this role admitted on this type? Answer: a baseline role, or gemSpec_OID's admission table (GS-A_4446, oid.Info.CertificateTypes).

Validation also lacks profiles for ZETA policy signing (gemSpec_ZETA A_28832: release signer oid_zeta-pol-approv and author oid_zeta-pol-author, from two different certificates) and for OCI image signing (oid_zeta-oci).

Reference certificates on the test CA (eHealthCA prod instance) under GEM.KOMP-CA61 TEST-ONLY, all ECDSA P-256, policies oid_fd_sig + oid_policy_gem_or_cp, KU digitalSignature, AIA http://ehca.gematik.de/nist-ocsp: gematik-zeta-policy-freigeber (.330), gematik-zeta-policy-autor (.329), gematik-zeta-oci (.326, with rfc822 SAN; its professionItem reads 'ZETA OCI Container Image' where gemSpec_OID says 'OCI container image für ZETA').
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 CertificateType.AdmitsRole(x509.OID) bool in go/tipki: true for a baseline role or a gemSpec_OID admission of the type; tests cover a card type, a Fachdienst type and a role admitted on a different type
- [x] #2 ProfileZetaPolApprov, ProfileZetaPolAuthor and ProfileZetaOCI (AcceptsTypes C.FD.SIG, RequiredRoleOIDs the role, RevocationHardFail) in Profiles(), each description citing its requirement
- [x] #3 ti-pki (rust/ti-pki/src/profile.rs) has the same three profiles and the same admission check; spec/pki-profiles corpus.json holds both languages to them
- [x] #4 go/tipki README profile table, Go and Rust ReleaseNotes; just check-changed green in go/ and rust/
- [x] #5 go/tipki tagged (next minor after v0.36.0) and in-repo pins synced
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-02: built in 5536cccf (AdmitsRole, ProfileZetaPolApprovSig, ProfileZetaPolAuthorSig, ProfileZetaOCISig; ti-pki admits_role and ZETA_POL_APPROV_SIG, ZETA_POL_AUTHOR_SIG, ZETA_OCI_SIG; PROF-021; corpus admitted_roles). Names end in -sig after the repository's role-plus-usage rule (idpd-sig, zeta-guard-aut), not the ProfileZetaPolApprov of the criteria. The OCI requirement is A_29739. professionItem: gemSpec_OID's wording kept in the tables, matching is by OID. gematik-zeta-policy-autor is not public; the author role is covered by test-PKI fixtures. Tagged go/tipki/v0.37.0 (with titls' review fixes of 2a92780f, noted in the release notes), pins synced in 'sync: pin go/tipki v0.37.0'. Rust ti-pki not released; its Unreleased block holds the change.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
tipki v0.37.0: CertificateType.AdmitsRole and validation profiles for ZETA's policy release signer, policy author and OCI image signer, the same in ti-pki, both held to the corpus; in-repo pins synced.
<!-- SECTION:FINAL_SUMMARY:END -->
