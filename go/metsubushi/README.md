# metsubushi

A featherweight pod **smoke-test** endpoint, styled after the
[gematik developer portal](https://developer.gematik.solutions). It serves a
responsive HTML page that reports live pod information and reflects request
headers back to you, plus a small [httpbin](https://httpbin.org)-style JSON API.

The whole thing is a single static Go binary embedded into a `scratch` image —
**~8.5 MB**, no shell, no libc, runs as a **non-root** user on port **8080**.

## Endpoints

| Method | Path                | Description                              |
| ------ | ------------------- | ---------------------------------------- |
| GET    | `/`                 | The smoke-test page to a browser (`Accept: text/html`); to curl and programs the request echoed back, as `/api/anything` |
| GET    | `/healthz`          | Liveness, uptime, request count          |
| GET    | `/api/info`         | Pod metadata (hostname, pod name/IP, …)  |
| GET    | `/api/headers`      | Reflected request headers                |
| any    | `/api/get`          | Echo: method, args, headers, origin, and the length and SHA-256 of the request body |
| any    | `/api/anything`     | Alias of `/api/get`                      |
| GET    | `/api/ip`           | Client origin IP                         |
| GET    | `/api/uuid`         | Random UUIDv4                            |
| GET    | `/api/status/{code}`| Returns the given HTTP status code       |
| GET    | `/api/bytes/{n}`    | `n` bytes with `Content-Length`, their SHA-256 in the header `X-Body-Sha256`; `?format=hex` for text |
| GET    | `/api/stream/{n}`   | `n` bytes chunked, without `Content-Length`, their SHA-256 in the trailer `X-Body-Sha256` |
| GET    | `/api/ws`           | WebSocket echo (RFC 6455)                |

### Large answers: `/api/bytes/{n}`

```bash
curl -sD - -o body.bin 'http://localhost:8080/api/bytes/10485760?seed=1'   # X-Body-Sha256: da24d8f2…
sha256sum body.bin
```

Answers `n` bytes as `application/octet-stream` with `Content-Length`, up to
`METSUBUSHI_MAX_BYTES` (100 MiB unless set); a larger or malformed `n` is a 400.
The body is never held in memory, so a pod's memory does not grow with `n`.

- `?seed=` (1 to 64 of `A-Z a-z 0-9 . _ -`) makes the body reproducible. Without
  it the server draws a random seed, so two answers differ. Either way the seed
  is in the header `X-Seed`, and asking again with it gives the same bytes.
- `X-Body-Sha256` is the SHA-256 of the body in hex, as `sha256sum` prints it.
  It is a header, so it arrives before the body and through a gateway that
  drops trailers. The price is that the server generates the body twice, once
  into the hash and once onto the wire: CPU, not memory.
- The body is the AES-256-CTR key stream under the key SHA-256(seed) with a
  zero counter block, so a client can compute what it should have received
  without the server, and `n` bytes are the first `n` of any longer answer
  under the same seed:

  ```bash
  key=$(printf %s 1 | sha256sum | cut -d' ' -f1)
  head -c 10485760 /dev/zero | openssl enc -aes-256-ctr -K "$key" -iv 00000000000000000000000000000000 | cmp - body.bin
  ```

  The stream is test data, not a secret: anyone with the seed has it.
- `?format=hex` is for a client that carries text and would mangle the bytes,
  such as gematik's `zeta` CLI, which prints a body as text. The body is then
  exactly `n` lowercase hexadecimal digits as `text/plain; charset=us-ascii`:
  the hex encoding of the first ⌈n/2⌉ bytes of the same key stream, cut to `n`
  characters. `X-Body-Sha256` is of the body as sent, the digits, so the
  client hashes what it received. `format=binary` is the default; any other
  value is a 400.

  ```bash
  curl -s 'http://localhost:8080/api/bytes/1000?seed=1&format=hex' | sha256sum   # = X-Body-Sha256
  ```

### Streamed answers: `/api/stream/{n}`

```bash
curl -sN --raw 'http://localhost:8080/api/stream/30?seed=1&chunk=10&delay=1000' | xxd
```

The same bytes as `/api/bytes/{n}` under the same seed and `?format=`, sent
with `Transfer-Encoding: chunked` and no `Content-Length`. Each chunk is flushed on
its own, which shows whether a gateway buffers the answer, and when its
timeouts strike.

- `?chunk=` is the chunk size in bytes, 1 to 1048576 (default 16384).
- `?delay=` is the pause between two chunks in milliseconds, 0 to 10000
  (default 0). Chunks times delay may not exceed 5 minutes; beyond that the
  answer is a 400.
- The SHA-256 of the body comes after it, in the trailer `X-Body-Sha256`
  (`curl --raw` shows it; so does `/api/bytes/{n}` with the same seed, as a
  header). A gateway that re-frames the answer may drop the trailer.

### Large requests: `/api/anything`

```bash
head -c 10485760 /dev/urandom | tee body.bin | curl -s --data-binary @- http://localhost:8080/api/anything
sha256sum body.bin
```

The echo (`/api/anything`, `/api/get` and `/` to a program) takes any method
and answers, beside the request line and headers, `bodyLength` and
`bodySha256` of the request body. The body is read through the hash and never
held or sent back. A body above `METSUBUSHI_MAX_BYTES` is a 413.

### WebSocket echo: `/api/ws`

```bash
zeta ws https://guard.example/api/ws      # each JSON line of stdin comes back
websocat ws://localhost:8080/api/ws
```

The server side of RFC 6455, written here without a library. After the
handshake the server sends nothing of its own accord; every text or binary
message comes back unchanged, in one frame of the same type, so a JSON text
message is the same bytes on its way back.

- Fragmented messages are assembled; a ping is answered with a pong, also
  between the fragments of a message.
- A close frame is answered with a close frame of the same status, and the
  connection ends.
- A message above `METSUBUSHI_WS_MAX_MESSAGE_BYTES` (1 MiB unless set), summed
  over its fragments, closes the connection with status 1009; a client that
  sends no frame for `METSUBUSHI_WS_IDLE_TIMEOUT` (5 minutes unless set) is
  closed with 1001. A ping counts as a frame.
- What the RFC forbids closes with 1002 (an unmasked frame, a reserved bit or
  opcode, a fragmented or long control frame, a continuation of nothing), text
  that is not UTF-8 with 1007.
- No extension is negotiated, so nothing is compressed. Of the subprotocols a
  client offers, the first is accepted. The `Origin` is not checked: the echo
  holds nothing a page of another origin could reach.
- A request that is no WebSocket handshake is answered 426.

## ZETA PEP proxy headers

When the page is served behind the gematik ZETA PEP HTTP Proxy
(A_25669-01), the proxy injects three additional headers carrying
**Base64-URL-encoded JSON**. The page detects them, decodes the payload, and
renders it as syntax-highlighted JSON (the raw value stays available behind a
*raw base64url* toggle):

| Header                     | Contents                          |
| -------------------------- | --------------------------------- |
| `zeta-user-info`           | User-Info structure               |
| `zeta-popp-token-content`  | PoPP token payload                |
| `zeta-client-data`         | Client data                       |

## Run

```bash
# from go/, the build context of the image
docker build -t metsubushi:latest -f metsubushi/Dockerfile .
docker run --rm -p 8080:8080 metsubushi:latest
# open http://localhost:8080
```

Surface real pod identity via environment variables (the Kubernetes manifest
wires these up through the downward API):

```bash
docker run --rm -p 8080:8080 \
  -e POD_NAME=metsubushi-7c9f-abcde \
  -e POD_NAMESPACE=default \
  -e POD_IP=10.42.1.7 \
  -e NODE_NAME=node-eu-2 \
  metsubushi:latest
```

| Variable        | Purpose                                  |
| --------------- | ---------------------------------------- |
| `PORT`          | Listen port (default `8080`)             |
| `POD_NAME`      | Pod name shown on the page               |
| `POD_NAMESPACE` | Namespace shown on the page              |
| `POD_IP`        | Pod IP shown on the page                 |
| `NODE_NAME`     | Node name shown on the page              |
| `SERVICE_NAME`  | Service label (default `metsubushi`)     |
| `LOGOUT_URL`    | If set, shows a **Log out** button that navigates here |
| `METSUBUSHI_MAX_BYTES` | Largest body of `/api/bytes`, `/api/stream` and of a request, in bytes (default `104857600`, 100 MiB) |
| `METSUBUSHI_WS_MAX_MESSAGE_BYTES` | Largest WebSocket message, in bytes (default `1048576`, 1 MiB) |
| `METSUBUSHI_WS_IDLE_TIMEOUT` | How long a WebSocket connection may stay silent, as a Go duration (default `5m`) |

A value that is not a number above 0, or not a duration, stops the start.

## Kubernetes

```bash
kubectl apply -f k8s.yaml
```

The manifest runs the pod non-root with a read-only root filesystem, all
capabilities dropped, and liveness/readiness probes on `/healthz`.

## Local development

No external dependencies — `index.html` is embedded into the binary at build
time via `go:embed`.

```bash
go run .          # serves on :8080
go vet ./...
go test ./...
go test -run '^$' -fuzz '^FuzzReadFrame$' -fuzztime 30s .   # the WebSocket frame parser
```
