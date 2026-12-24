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
| GET    | `/api/bytes/{n}`    | `n` characters of text that follow from `?seed=`, with `Content-Length` |
| GET    | `/api/ws`           | WebSocket echo (RFC 6455)                |

### Large answers: `/api/bytes/{n}`

```bash
curl -s 'http://localhost:8080/api/bytes/10485760?seed=1' | sha256sum
```

Answers `n` characters as `text/plain` with `Content-Length`, up to 100 MiB; a
larger or malformed `n` is a 400. The body is text, so a client that prints a
body as text, such as gematik's `zeta` CLI, carries it unchanged. It is never
held in memory.

A client computes the body without the server: the lowercase hex of
SHA-256(`seed` `:` `i`) for `i` = 0, 1, …, one after the other, cut to `n`
characters. `?seed=` is any text, empty unless given, so the same request
gives the same body, and `n` characters are the first `n` of any longer answer
under the same seed:

```bash
for i in $(seq 0 15); do printf %s "1:$i" | sha256sum | cut -c1-64 | tr -d '\n'; done | head -c 1000 \
  | cmp - <(curl -s 'http://localhost:8080/api/bytes/1000?seed=1')
```

### Large requests: `/api/anything`

```bash
head -c 10485760 /dev/urandom | tee body.bin | curl -s --data-binary @- http://localhost:8080/api/anything
sha256sum body.bin
```

The echo (`/api/anything`, `/api/get` and `/` to a program) takes any method
and answers, beside the request line and headers, `bodyLength` and
`bodySha256` of the request body. The body is read through the hash and never
held or sent back. A body above 100 MiB is a 413.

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
- A message above 1 MiB, summed over its fragments, closes the connection with
  status 1009; a client that sends no frame for 5 minutes is closed with 1001.
  A ping counts as a frame.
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
