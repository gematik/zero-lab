---
id: TASK-467
title: 'egress: an OCSP response counts only for the issuer''s CertID and when fresh'
status: Done
assignee: []
created_date: '2026-12-01T06:04:00Z'
updated_date: '2026-12-02 17:43'
labels:
  - go
  - security
  - spec
dependencies: []
references:
  - go/egress/revocation.go
  - spec/pki-validation/README.md
priority: medium
type: bug
ordinal: 469000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Security review 2026-12-01. ocspStatus (revocation.go): (1) golang.org/x/crypto/ocsp.ParseResponseForCert matches a SingleResponse by serial number only; issuerNameHash and issuerKeyHash are never compared with the issuer, and ocsp.Response does not expose them. A response an authorised signer of issuer A made about another issuer's certificate with the same serial counts (RFC 6960 3.2). (2) A response without nextUpdate counts at any age, only thisUpdate <= now is checked: an old 'good' response from before a revocation can be stapled, and the verdict is then reused for 24 hours. (3) A delegated responder's key is not held to TLSV-042, so an RSA-1024 delegate counts.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 TLSV-044 in spec/pki-validation states the CertID check, the maximum age of a response without nextUpdate and the delegate's key, with conformance cases
- [x] #2 A response whose CertID issuer hashes do not match the issuer gives no status
- [x] #3 A response without nextUpdate older than the stated age gives no status, stapled or fetched
- [x] #4 A delegate whose key TLSV-042 does not admit gives no status
- [x] #5 Tests named after TLSV-044 cover each case
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
TLSV-044 in spec/pki-validation now states the CertID check (issuer name and key hashes), 24 h after thisUpdate for a response without nextUpdate (stapled or fetched, also bounding reuse), and TLSV-042 for a delegate's key. Corpus: web-other-issuer-certid, web-no-next-update-fresh/-old-stapled/-old-responder, web-weak-delegate (delegate web-ocsp-1024 on web-ca-1024's existing key, no new private key; ocsp.sh signs with RSA too). Go: certIDNamesIssuer re-reads ResponseData, keyOf(delegate).admissibleCA(); TestTLSV044AnOCSPResponseCountsOnlyForTheIssuersCertID, ...WithoutNextUpdateCountsForADay, TestTLSV044ADelegatesKeyMeetsTLSV042, all failing before. Rust ti-tls web got the nextUpdate and delegate-key rules (CertID was already compared), unreleased. Released in go/egress v0.1.0.
<!-- SECTION:FINAL_SUMMARY:END -->
