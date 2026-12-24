---
id: TASK-556
title: >-
  metsubushi: large bodies and a WebSocket echo, to test a gateway in front of
  it
status: Done
assignee: []
created_date: '2026-12-23T19:20:00Z'
updated_date: '2026-12-23T19:33:00Z'
labels:
  - metsubushi
  - go
dependencies: []
references:
  - go/metsubushi/README.md
  - docs/design/testing.md
priority: medium
ordinal: 553000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
metsubushi is the resource behind ZETA Guard's policy enforcement point. To test the Guard with gematik's ZETA client, with and without the ZETA/ASL channel and with `zeta ws`, it has to answer bodies larger than its JSON, take large request bodies and speak WebSocket. Today every answer is a few hundred bytes of JSON, a request body is ignored and there is no upgrade (go/metsubushi/main.go). The module has no dependency and keeps none: the server side of RFC 6455 is written in a file of its own, with a fuzz target for the frame parser (docs/design/testing.md).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 GET /api/bytes/{n} answers n bytes with Content-Length and the SHA-256 of the body in a header, reproducible by ?seed=, without holding the body in memory; above the configured bound it answers 400
- [x] #2 GET /api/stream/{n} answers the same bytes chunked, with ?chunk= and ?delay= within bounds, and the SHA-256 in a trailer
- [x] #3 /api/anything and GET / answer the length and SHA-256 of a request body without holding it; the fields they had stay
- [x] #4 GET /api/ws echoes text and binary messages, fragmented ones too, answers ping with pong, closes on a close frame, with 1009 above the configured message size and after the idle time
- [x] #5 The frame parser has a fuzz target; the tests drive the WebSocket over a TCP connection with a client of their own
- [x] #6 The README lists the endpoints and the variables
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
The module keeps no dependency: RFC 6455 is in go/metsubushi/ws.go, about 300 lines. The body of a seed is the AES-256-CTR key stream under SHA-256(seed) with a zero counter and not math/rand's ChaCha8, so that a client computes it with openssl or any crypto library; a test pins it to openssl's output. /api/bytes sends the digest as a header and generates the body twice for it (CPU, no memory); Go's net/http sends no trailer beside a Content-Length. The variables carry the METSUBUSHI_ prefix that docs/conventions/naming-and-config.md asks for; PORT and the pod's variables keep their names. The server accepts the first subprotocol a client offers, since some clients fail a handshake that chose none. After its own close frame for an error the server half-closes and reads on for a second: closing with unread input resets the connection and can take the close frame with it.

Added after the first run on the acceptance host: gematik's zeta CLI 0.16.1 prints a response body as text, so a binary body arrives mangled (1024 bytes become 1938) and cannot be verified. ?format=hex on /api/bytes and /api/stream answers n lowercase hexadecimal digits, the hex of the first ceil(n/2) bytes of the same key stream cut to n, as text/plain; charset=us-ascii, with X-Body-Sha256 over the digits as sent; an unknown format is a 400. Verified by just check-changed in go/ and the image run locally.
2026-12-24, after the maintainer's remark that the bodies were larger than the WebSocket: made smaller before the merge. /api/stream with ?chunk= and ?delay=, the digest in X-Body-Sha256, X-Seed, the random seed, ?format= and the three METSUBUSHI_ variables are gone (criterion 2 and what the notes above say of them no longer hold). /api/bytes/{n} answers n characters of text, the hex of SHA-256(seed ":" i) for i = 0, 1, … cut to n, which a text client carries unchanged and any client computes; the bounds are constants and the request body is bounded by http.MaxBytesHandler. bytes.go went from 355 lines to about 90.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/metsubushi: GET /api/bytes/{n} and /api/stream/{n} (seed, chunk, delay; SHA-256 in X-Body-Sha256 as header and as trailer), bodyLength and bodySha256 in the echo with 413 above the bound, GET /api/ws as an RFC 6455 echo with bounds on message size and idle time; METSUBUSHI_MAX_BYTES, METSUBUSHI_WS_MAX_MESSAGE_BYTES, METSUBUSHI_WS_IDLE_TIMEOUT; README, the page's endpoint list and AGENTS.md. Verified: just check-changed in go/ (vet, staticcheck, golangci-lint, modernize, tests), go test -race, FuzzReadFrame for 20 s without a finding, and the linux/amd64 image run locally: /api/bytes against sha256sum and openssl, /api/stream with curl --raw, a 5 MB upload, and a WebSocket echo with a fragmented message, a ping and a close. Not done here: a release (it would be go/metsubushi v0.4.0 with its ReleaseNotes section), and a run with zeta ws through a Guard, which needs one.
<!-- SECTION:FINAL_SUMMARY:END -->
