---
id: TASK-505
title: 'pki-validation: TLSV-045 (398-day cap of the web profile) removed'
status: Done
assignee: []
created_date: '2026-12-05 14:55'
updated_date: '2026-12-05 15:14'
labels:
  - pki-validation
  - egress
dependencies: []
ordinal: 503000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The maintainer drops TLSV-045: no gematik requirement asks for it, it only catches a certificate a public CA mis-issued, and the CA/Browser Forum's cap keeps shrinking. Removed from the spec, the corpus (web-long), go/egress, rust/ti-tls and the ti-cli schema.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 spec/pki-validation has no TLSV-045 and no validity_too_long; the web-long case and its files are gone
- [x] #2 go/egress and rust/ti-tls no longer cap the validity period; traceability regenerated
- [x] #3 ti-cli's pki-verify-tls-server schema has no validity_too_long
- [x] #4 just check-changed green in go/ and rust/
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
TLSV-045 withdrawn in spec/pki-validation (ID kept as withdrawn); validity_too_long, the web-long corpus case and its files removed; go/egress and rust/ti-tls no longer cap the validity period; ti-cli schema updated; ti-tls traceability regenerated. just check green in rust/ and go/.
<!-- SECTION:FINAL_SUMMARY:END -->
