---
id: TASK-470
title: 'zero-epa: a connect timeout of its own, shorter than the answer''s'
status: To Do
assignee: []
created_date: '2026-12-02 08:47'
labels:
  - epa
  - go
dependencies: []
references:
  - docs/design/servers.md
priority: medium
type: enhancement
ordinal: 472000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A proxy's `timeout` (ProxyConfig.Timeout) is the http.Client timeout of every call to an Aktensystem, the answer included, and it has to fit a document of 25 MiB and more. An Aktensystem that cannot be reached at all (packets dropped, e.g. epa-as-3.ref.epa4all.de over a TI-Gateway that does not route 10.31.194.0/24) is only given up after that whole timeout: GET /api/proxies/{name}/insurants/{kvnr} asks all providers in parallel and answers after 10 s with timeout: 10s, although two providers answered at once. Rule 24 of docs/design/servers.md asks for timeouts on every phase of an outbound call; establishing the connection is a phase of its own and needs far less time than the answer.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A proxy configuration takes connect_timeout, bounding the TCP connection and the TLS handshake to an Aktensystem; without it a default of a few seconds applies
- [ ] #2 An Aktensystem that does not accept the connection fails after connect_timeout, while a slow answer on an established connection still gets timeout
- [ ] #3 A negative connect_timeout, or one longer than timeout, is refused by the configuration's validation, naming the setting
<!-- AC:END -->
