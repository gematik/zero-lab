module github.com/gematik/zero-lab/go/brainpool

go 1.27.0

// Moved the operations on private keys to a package of their own, which v1.6.0 takes back.
retract v1.5.0

require (
	github.com/gematik/zero-lab/go/bpx509 v1.0.0
	golang.org/x/crypto v0.62.0
)
