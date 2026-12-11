module github.com/gematik/zero-lab/go/kv/mariadb

go 1.27.0

require (
	github.com/gematik/zero-lab/go/kv v0.14.0
	// The MariaDB wire protocol, which the standard library does not speak (design.md, Dependencies).
	// Pure Go, no cgo; it requires filippo.io/edwards25519, for the client_ed25519 authentication
	// plugin (approved 2026-11-25, TASK-429), and from v1.11.0 github.com/klauspost/compress for the
	// protocol's compression, with unsafe and amd64 assembly (approved 2026-12-06, TASK-518).
	github.com/go-sql-driver/mysql v1.11.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
)
