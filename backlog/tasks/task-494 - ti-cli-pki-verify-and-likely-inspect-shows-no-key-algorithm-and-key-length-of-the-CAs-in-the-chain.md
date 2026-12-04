---
id: TASK-494
title: >-
  ti-cli: pki verify (and likely inspect) shows no key algorithm and key length
  of the CAs in the chain
status: Done
assignee: []
created_date: '2026-12-04 13:39'
updated_date: '2026-12-04 15:07'
labels:
  - ti-cli
dependencies: []
ordinal: 493000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-04: in `ti pki verify` the CA certificates of the chain show neither their key algorithm nor its size (curve or RSA bits); probably the same in `ti pki inspect`. The end entity's key is judged by VALID-002, but a reader cannot see what the CAs and the root use, e.g. a brainpool CA under a NIST client (--nist-only) or an RSA root.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 ti pki verify shows each certificate of the chain with its key algorithm and size (curve or RSA bits), in text and in JSON (schema extended)
- [x] #2 ti pki inspect shows the same for every certificate it lists, CAs included; checked and fixed if missing
- [x] #3 Tests cover a brainpool and a NIST CA and an RSA root
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: the key in words (ti_pki::key::classify_key: curve, or RSA with the modulus' bits) goes into the shared chain tree (ti-cli commands::chain_tree), so ti pki verify, verify --connect and inspect show it for every certificate, and into ti-client's ChainEntry as key (schema: required). ti pki inspect already showed each certificate's key in its own section. Test task_494_the_chain_shows_every_certificates_key over a brainpool CA, a P-256 CA and an RSA 3072 root.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
