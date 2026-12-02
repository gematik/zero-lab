---
id: TASK-474
title: >-
  zero-epa: a long version in x-useragent makes the Aktensysteme refuse the VAU
  handshake
status: To Do
assignee: []
created_date: '2026-12-02 17:49'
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
- [ ] #1 The x-useragent zero-epa sends follows the format and length the Aktensystem specification allows, whatever version the binary is built with
- [ ] #2 A build whose version does not fit that format still reaches the Aktensysteme, or refuses to start with an error naming the version
- [ ] #3 A test named after the requirement covers a pre-release version such as 0.29.1-dev.81e086a
<!-- AC:END -->
