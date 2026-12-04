---
id: TASK-474
title: >-
  zero-epa: a long version in x-useragent makes the Aktensysteme refuse the VAU
  handshake
status: Done
assignee: []
created_date: '2026-12-02 17:49'
updated_date: '2026-12-04 15:07'
labels:
  - epa
  - go
dependencies: []
priority: medium
ordinal: 475000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
zero-epa sends x-useragent (and User-Agent) as "zero-epa-client/" + Version (go/epa/session.go). Built with VERSION=0.29.1-dev.81e086a, every Aktensystem in dev and ref answered the VAU handshake with 400 "CBOR not well-formed"; the same code built with VERSION=0.29.1 works. The header's allowed format and length are not checked before sending, so a development or pre-release build silently cannot reach any Aktensystem.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The x-useragent zero-epa sends follows the format and length the Aktensystem specification allows, whatever version the binary is built with
- [x] #2 A build whose version does not fit that format still reaches the Aktensysteme, or refuses to start with an error naming the version
- [x] #3 A test named after the requirement covers a pre-release version such as 0.29.1-dev.81e086a
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: A_22470-06 (gemSpec_Aktensystem_ePAfueralle V1.8.2): client ID up to 20 of [a-zA-Z0-9-], version up to 15 of [a-zA-Z0-9.-]. go/epa headerVersion fits any version: other characters become '-', a longer one is cut at the last '.' or '-' within 15 (0.29.1-dev.81e086a -> 0.29.1-dev), else at 15. UserAgent uses ResolveVersion, so a go install build sends its module version. Test TestA22470XUserAgentFitsWhateverTheVersion.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
