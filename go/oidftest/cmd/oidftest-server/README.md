# oidftest-server (TEST-ONLY)

The test federation of [go/oidftest](../..), a federation master and one sektoral IDP, served as a
pod of a test cluster, so that a relying party logs in end to end through its egress client under
the web profile. It is TEST-ONLY: every key but a given one is generated at start and lives as long
as the process, the IDP logs in a fixed test user at once, and it never belongs in a production
deployment.

```console
just docker-build oidftest      # in go/: the image zero-oidftest on scratch
```

| Variable | Meaning |
|---|---|
| `OIDFTEST_LISTEN_URL` | Where it listens, `https://0.0.0.0:8443`; always TLS, as the IDP's PAR and token endpoints need mutual TLS |
| `OIDFTEST_PUBLIC_URL` | Where relying parties reach it, `https://<host>[:port]`, a DNS name or an IP address. The master's entity identifier; the IDP is `<PUBLIC_URL>/idp`. A relying party whose client verifies under go/egress's web profile needs a DNS name: it has no reference identity for an address (TLSV-024), and the start warns |
| `OIDFTEST_LISTEN_TLS_CERT_PATH`, `_KEY_PATH` | A server certificate the deployment issued for the public host (cert-manager, a service CA); both or neither |
| `OIDFTEST_CA_CERT_PATH`, `_KEY_PATH` | Without a server certificate: the CA that issues one for the public host; both or neither. Without either, a CA is generated at start |
| `OIDFTEST_CA_OUT_PATH` | Where the issuing CA is written, PEM, for the relying parties' roots; required for a generated CA |
| `OIDFTEST_MASTER_KEY_PATH` | The master's P-256 key, PEM; without it a key is generated at start |
| `OIDFTEST_TRUST_ANCHOR_OUT_PATH` | Where the master's public key is written, as a JWKS, the relying parties' trust anchor; required for a generated key |
| `OIDFTEST_RELYING_PARTIES` | Entity identifiers, comma-separated, onboarded the first time they are asked about: their entity configuration is fetched from `<id>/.well-known/openid-federation` |
| `OIDFTEST_RELYING_PARTY_TLS_CA_PATH` | The CA bundle the relying parties' servers are verified against; without it the system's roots |

An issued server certificate names the public host as its one DNS name, or its one IP address, on
a P-256 key, for 90 days, and is issued again once two thirds of that have passed. It has no OCSP responder or CRL, so
go/egress accepts it with the warning `revocation_unavailable` (TLSV-044).

A start that is inconsistent stops (servers.md rule 17). The start logs the public URL, where the
certificate comes from with the CA's SHA-256, the master key's thumbprint and the relying parties.
The image has no shell and no probe command: probe the port.

In a cluster the generated CA and trust anchor live as long as the pod and change when it restarts.
A deployment whose relying parties start apart from it gives the CA and the master key from a
Secret instead (`OIDFTEST_CA_CERT_PATH`, `_KEY_PATH`, `OIDFTEST_MASTER_KEY_PATH`), and the relying
parties the CA certificate and the public key.
