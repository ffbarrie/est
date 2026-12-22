# EJBCA: where it stands, and the plan for milestone 2

Milestone 1 closes without a verified EJBCA integration. This document records what exists, what was tried, what
EJBCA Community offers, and the options for milestone 2, so the work can start from facts rather than from memory.

## What exists today

`ca_backend: "ejbca"` ([internal/ca/ejbca](../internal/ca/ejbca/ejbca.go)) signs through EJBCA's REST API:

- `POST /certificate/pkcs10enroll` with the device's CSR, authenticated to EJBCA with a TLS client certificate
  (estd's own administrator credential, `ejbca_ca.client_cert_file`/`client_key_file`);
- a random, one-time end-entity username and password per enrollment, which assumes the operator's End Entity
  Profile allows ad hoc credentials;
- the CA certificate fetched live from EJBCA for `/cacerts`;
- a `503` with `Retry-After` when EJBCA is slow or unreachable, with nothing stored, like the other backends.

It is tested against a mock server shaped like EJBCA's published OpenAPI specification, **not against a real
EJBCA**. It also lacks what the `local` and `openssl` backends have:

| | local | openssl | ejbca |
|---|---|---|---|
| Verified against the real CA | yes (in-process) | yes (`openssl ca`) | **no** |
| Revokes superseded certificates in the CA (`ca.Revoker`) | n/a (estd's store is the CA's record) | yes | **no** |
| Revocation published by estd (`revocation`) | yes | yes | refused by config validation (EJBCA publishes its own CRL and OCSP) |
| Root key rollover (`ca_rollover`) | yes | yes | no |
| Development build: device reset | yes | yes | refused |
| Development build: issued certificates dated by the fake clock | yes | yes | no (estd logs a warning) |

## What was tried

The backend was run against EJBCA 9.3.7 Community (`keyfactor/ejbca-ce` in Docker). Protocol configuration, CA trust
and the administrator role's access rules were confirmed correct in EJBCA's own audit log. Every REST call answered
normally **without** a client certificate. But as soon as **any** client certificate was presented, the connection was
reset right after a successful TLS handshake. That held for two client certificates from two different CAs, and for two
TLS stacks (curl/LibreSSL and `openssl s_client`). Nothing reached EJBCA's audit log, so the requests never reached the
application. This points at the container's two-way-TLS connector setup, not at estd's requests. A sibling project,
working against the same EJBCA, independently avoided client certificates and used CMP with a shared secret instead.
(The full account is in [AGENTS.md](../AGENTS.md).)

## What EJBCA Community offers

From Keyfactor's EJBCA 9.x documentation, as read in December 2026:

- **REST:** Community has the *Enrollment* REST API, a subset of the Management REST API, which is Enterprise-only.
  It authenticates administrators with a client certificate, or with an OAuth bearer token (whether Community
  supports OAuth for this is not yet confirmed).
- **EST:** Enterprise-only. An operator on EJBCA Community can't offer EST from EJBCA itself, which is one more reason
  for an EST server such as estd in front of it.
- **CMP** (RFC 4210): available in Community, with an **RA mode** in which a trusted client (here, estd) enrolls end
  entities in the same message that submits the key, with no pre-registered end entity. In RA mode the request can be
  authenticated with an **HMAC shared secret** (password-based MAC; PBMAC1 is detected automatically). Keyfactor
  documents enrolling and revoking this way with `openssl cmp`: `-cmd p10cr` sends an existing CSR, `-cmd rr` revokes,
  `-secret` gives the shared secret.

## Options for milestone 2

### A. Diagnose the REST client-certificate path (time-boxed)

Start a fresh EJBCA Community container following Keyfactor's quick start for client-certificate access, then call
the REST API with **Keyfactor's own open-source REST client for Community** before estd.

- If their client also fails, the container setup is the problem: document it and move on to B.
- If it works, compare its TLS and HTTP requests with estd's and fix estd's backend.

Cost: one session on the developer's machine, little or no code. It decides the fate of the existing backend.

### B. A CMP backend that runs `openssl cmp` (recommended)

A new backend, e.g. `ca_backend: "ejbca-cmp"`, built the way the `openssl` backend is: estd writes the CSR to a
temporary file and runs `openssl cmp -cmd p10cr` against EJBCA's CMP alias in RA mode, authenticated by the shared
secret. The same tool gives `ca.Revoker` (`-cmd rr`), so superseded certificates are revoked in EJBCA too.

- Fits the codebase: the openssl backend's rules carry over (inputs only through file paths, never the command line;
  the issued certificate checked after the fact; the `openssl` Docker image already has the tool, OpenSSL 3.0+).
- The shared secret must never appear on the command line: `-secret file:…` or `env:…`.
- Proven path: the sibling project and Keyfactor's own guide use CMP with HMAC against EJBCA Community.
- Open questions: CMP over plain HTTP is EJBCA's documented default, and its docs call CMP over TLS unnecessary
  because the messages are protected themselves. Decide whether estd talks to EJBCA over HTTP on a private network or
  over TLS. Also decide how estd verifies EJBCA's responses (`-srvcert` pinning, or PBM-protected responses).

### C. A native CMP client in Go

The same as B without a subprocess: CMP messages (RFC 4210, ideally the Lightweight CMP Profile, RFC 9483) and the
password-based MAC written with `cryptobyte`, no new dependency. Cleaner at run time, but several times the work of B,
and every message format would need fuzz targets. Worth it only if running `openssl` from estd becomes unwelcome.

### D. REST with an OAuth bearer token

Only if A shows client certificates can't work and Community turns out to support OAuth for the REST API. Not
investigated yet.

## Proposed plan

1. Do A, time-boxed to one session. If the REST path works, the existing backend becomes verified and gains
   `ca.Revoker` through the REST revoke call.
2. Otherwise do B: an `openssl cmp` backend in RA mode with HMAC, verified against EJBCA Community in Docker.
3. Either way, milestone 2's EJBCA work is done when:
   - estd issues and renews through EJBCA Community, end to end, in a Docker setup beside estd;
   - a re-bootstrap revokes the device's earlier certificates **in EJBCA**, and EJBCA's CRL shows them;
   - `scripts/docker-smoke.sh` (or a variant) runs a machine against it, in CI if an EJBCA container can run there;
   - the README, AGENTS.md and this document say what is verified, and the "not verified" warnings go.

## Also in milestone 2

The other open items from the README's Future work: an HA store with a tamper-evident audit log in place of the file
store, and access control for the observation listener.
