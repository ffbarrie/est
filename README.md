# est

An [EST](https://www.rfc-editor.org/rfc/rfc7030) (Enrollment over Secure Transport) server, written in Go, plus
simulators for the other two parties in a device's life, built to learn EST end to end and to show how it could
replace SCEP for networked devices such as casino slot machines:

| Program | Plays | Does |
|---|---|---|
| `estd` | the operator (e.g. a casino) | issues and renews certificates over mutual TLS, bootstraps devices from their factory certificates, publishes revocations (CRL, OCSP), rolls over its root CA |
| `vendorca` | a device manufacturer | runs a factory CA, issues factory certificates (IDevIDs), ships device metadata to operators |
| `egm` | a slot machine (GSA G2S EGM) | commissions trust in the operator, bootstraps, renews, survives RAM clears and root rollovers |
| `device` | any other device (a kiosk, a terminal, a sensor) | the same, with the generic identity instead of the G2S EGM one |

The CA behind `estd` is pluggable, selected at runtime by one config field (`ca_backend`): a local, in-process CA
built on `crypto/x509`; one that shells out to a real `openssl ca`; or EJBCA's REST API. See
[CA backends](#ca-backends).

**Contents:** [Quick start](#quick-start) · [Guided tour](#guided-tour) · [Status](#status) · [Build & test](#build--test) ·
[Running it](#running-it) · [CA backends](#ca-backends) ·
[Watching estd](#watching-estd-observe-and-estd-watch) ·
[Development build](#development-build-forcing-failures-resetting-devices-moving-the-clock) ·
[Vendor bootstrap](#vendor-bootstrap-factory-certificates) ·
[Signed vendor metadata](#signed-vendor-metadata) ·
[Factory certificate revocation](#factory-certificate-revocation-crl_file) ·
[Simulating the factory floor](#simulating-the-factory-floor-vendorca-and-egm) ·
[Generic devices](#generic-devices-device) ·
[Commissioning](#commissioning-on-the-casino-floor-egm-cacerts) ·
[Bootstrap enrollment](#bootstrap-enrollment-egm-enroll) ·
[Identity profiles](#identity-profiles-generic-and-gsa-g2s) ·
[Renewal and RAM clear](#renewal-and-ram-clear-egm-reenroll-egm-ram-clear) ·
[Operator approval](#operator-approval-estd-approve) ·
[Publishing revocations](#publishing-revocations-crl-and-ocsp) ·
[Revoking certificates](#revoking-certificates-estd-revoke) ·
[Root CA key rollover](#root-ca-key-rollover-estd-rollover-egm-cacerts-update) · [Docker](#running-via-docker) ·
[Future work](#future-work) · [Architecture](#architecture)

## Quick start

The fastest way to see EST work end to end: estd in Docker with throwaway dev certificates, and a simulated slot
machine that commissions, enrolls and renews against it. It needs Docker, Go and openssl.

```bash
scripts/gen-dev-certs.sh ./.devcerts          # a dev CA, estd's config, a vendor and two slot machines
docker run --rm --name estd -p 8443:8443 -p 8080:8080 -p 127.0.0.1:8090:8090 \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/.devcerts:/etc/estd:ro" -v "$(pwd)/.devcerts/data:/var/lib/estd:rw" \
  ghcr.io/ffbarrie/est:develop
```

Open <http://localhost:8090/> to watch each request as estd checks it. Then, in another terminal, be the machine:

```bash
go build -o egm ./cmd/egm
M=.devcerts/machines/AG-000123
FP=$(openssl x509 -in .devcerts/ca.crt -noout -fingerprint -sha256 | cut -d= -f2)
./egm cacerts -dir $M -server https://localhost:8443 -fingerprint "$FP"   # trust the operator's CA
./egm enroll -dir $M                                                      # bootstrap with the factory identity
./egm reenroll -dir $M                                                    # renew, with a new key
./egm status -dir $M
```

From there: [the openssl CA image and Docker details](#running-via-docker), the
[development build](#development-build-forcing-failures-resetting-devices-moving-the-clock) for forcing failures,
resetting the machine and moving the clock, and the [factory floor](#simulating-the-factory-floor-vendorca-and-egm)
for how the vendor and machines were made. If ports 8443, 8080 or 8090 are taken, change the host side of each `-p`
(e.g. `-p 18443:8443`) and the URLs to match.

## Guided tour

To learn how EST works step by step, [scripts/demo.sh](scripts/demo.sh) plays a slot machine's life against estd,
pausing before each step to say what is about to happen, which part of RFC 7030 it is, and what to look for on the
observation page. It needs Go, openssl and curl (no Docker): it builds the development build of estd and `egm`, sets
everything up in `./.demo` and runs estd on this machine until the tour ends.

```bash
scripts/demo.sh                     # then open http://127.0.0.1:8090/ beside the terminal
scripts/demo.sh -backend openssl    # the same with estd's openssl CA
```

The steps: commissioning (`/cacerts` and the fingerprint), a genuine machine refused because it wasn't shipped to
this casino, bootstrap with the factory certificate, renewal, the CA down (`503` + `Retry-After`), the answer lost
after a certificate was issued, a RAM clear held for operator approval (`202`) that revokes the old certificates,
a certificate that expired before renewal (estd's clock moved a year ahead), and a device reset back to a first
bootstrap. Ctrl-C stops it at any time; `-auto` runs it without pausing (CI does, with both CAs), and
`EST_PORT`/`CRL_PORT`/`OBSERVE_PORT` move its ports.

## Status

- **Endpoints implemented:** `GET /cacerts`, `POST /simpleenroll`, `POST /simplereenroll`, `GET /csrattrs`.
- **Not implemented:** `/fullcmc`, `/serverkeygen` (no concrete need for them yet; both interfaces are small enough
  to extend without a redesign).
- **Auth:** mutual TLS only, for every endpoint. `/cacerts` and `/csrattrs` accept an anonymous connection (no client
  certificate) per RFC 7030 — that's their bootstrap use case. `/simpleenroll` and `/simplereenroll` require a client
  certificate the server already trusts, and an operational client certificate only ever entitles its holder to a
  certificate for **its own identity** (the same subject attributes — CN, OU and `serialNumber` included — and SAN
  set) on either endpoint. A device's certificate also renews only while it is still the device's registered
  identity.
- **Vendor bootstrap:** per-manufacturer trust pools for device factory certificates (IDevIDs), gated by
  vendor-supplied device metadata. See [Vendor bootstrap](#vendor-bootstrap-factory-certificates).
- **Identity profiles:** a bootstrapping device gets exactly the identity its vendor registered for it, never one it
  picks. By default that's `CN=<common_name or serial>`; a vendor of GSA G2S slot machines can opt in to the `gsa-g2s`
  profile, which issues the identity the GSA Network & Security Specification v2.1 prescribes (`CN=<EGM ID>,
  OU=G2S_egm`). See [Identity profiles](#identity-profiles-generic-and-gsa-g2s).
- **Policy:** keys must be RSA 2048–8192 or ECDSA P-256/P-384/P-521; trust-relevant certificate fields (CA flag, key
  usage, extended key usage) come from the CA, never the CSR; the CA copies the subject exactly; names in vendor
  metadata are validated and unique.
- **Revocation:** estd revokes a device's earlier certificates when the device bootstraps again (e.g. after a RAM
  clear), operators revoke certificates or whole machines with `estd revoke` (key compromise, decommissioning), and
  estd refuses revoked certificates on `/simpleenroll` and `/simplereenroll`. With the `local` or `openssl` CA
  backend and a `revocation` config, it also **publishes** them as a signed CRL and through an OCSP responder, on a
  separate plain-HTTP listener, so G2S hosts and other relying parties see them too. See
  [Publishing revocations](#publishing-revocations-crl-and-ocsp).
- **Signed vendor metadata:** vendors sign the device lists they ship (JWS, by a document-signing certificate under
  their root), naming the operator and a sequence number; with `require_signed_metadata` estd refuses an unsigned,
  tampered, older or other-casino list. See [Signed vendor metadata](#signed-vendor-metadata).
- **Factory certificate revocation:** a vendor ships a CRL file (`crl_file`) for its factory certificates; estd
  refuses a bootstrap whose factory certificate (or issuing CA) it revokes, and keeps working with the last CRL until a
  new one arrives. See [Factory certificate revocation](#factory-certificate-revocation-crl_file).
- **Watching requests live:** an optional local web page and `estd watch` in a terminal show every EST request as
  the series of checks estd made, with each outcome and the certificates involved. See
  [Watching estd](#watching-estd-observe-and-estd-watch).
- **Development build:** a separate build (`-tags estddev`) adds tools for developing clients: forcing failures
  (refusals, `202` pending, delays, dropped connections), resetting a device so it bootstraps as if new, and a clock
  that can be moved to try certificate expiry and renewal (the simulated machine has its own, `egm -clock`). See
  [Development build](#development-build-forcing-failures-resetting-devices-moving-the-clock).
- **Operator approval** (RFC 7030 §4.2.3): per vendor, re-bootstraps or all bootstraps can wait (`202` +
  `Retry-After`) until an operator approves that device *and key* with `estd approve`, so a cloned factory identity
  can't silently replace the real machine. See [Operator approval](#operator-approval-estd-approve).
- **Root CA key rollover** (RFC 7030 §4.1.3): prepare, cutover and retirement, with link certificates served from
  `/cacerts`, machines adopting the new root and later dropping the old one automatically, and estd refusing to retire
  the old root while a machine still depends on it. See
  [Root CA key rollover](#root-ca-key-rollover-estd-rollover-egm-cacerts-update).
- **Device side:** `egm` (a slot machine) and `device` (any other device) implement the whole client lifecycle, with
  one shared EST client (`internal/estclient`) and only their identity differing — commissioning (`/cacerts` with fingerprint
  confirmation), bootstrap with its factory certificate, renewal with a new key each time, RAM clear, and root
  rollover — and `vendorca` the manufacturer's factory CA. See
  [Simulating the factory floor](#simulating-the-factory-floor-vendorca-and-egm).
- **Robustness:** listener timeouts, a 30-second bound on every CA call (`503` + `Retry-After` when exceeded), a cached
  CRL (at most one revocation scan per 10 seconds), fuzz targets for every parser of untrusted input, run in CI on
  every pull request.
- **CA backend:** pluggable via `ca_backend` in config — `"local"` (`crypto/x509`-based, default), `"openssl"`
  (shells out to `openssl ca`), or `"ejbca"` (EJBCA's REST API; not verified against a live instance). See
  [CA backends](#ca-backends); a fourth implementation would be just as easy to add behind the same `ca.CABackend`
  interface, with no HTTP-layer changes.
- **Storage:** issued certificates, CSRs, a per-device certificate index and revocation records are written to local
  files (see `internal/store`) — a deliberate placeholder, expected to be swapped for something heavier later.
- **Containers:** two images, both running as a non-root user: the default (distroless, local or EJBCA CA) and one
  with `openssl` for the openssl CA. CI publishes them only after a smoke test runs a simulated machine against each.
  See [Running via Docker](#running-via-docker).

Relevant RFCs, in the order they matter here: RFC 7030 (the base EST spec), RFC 8951 (clarifies base64 encoding and
retires the `Content-Transfer-Encoding` header), RFC 9908 (clarifies and extends the `/csrattrs` response format).

## Build & test

```bash
go build ./...
go test ./... -race
gofmt -l .   # should print nothing
go vet ./...
# the development build has its own code and tests:
go vet -tags estddev ./...
go test -tags estddev -race ./cmd/estd ./internal/faults ./internal/estapi ./internal/devreset ./internal/devclock ./internal/store ./internal/ca/openssl
```

CI runs all of these, the fuzzers below, and [scripts/docker-smoke.sh](scripts/docker-smoke.sh) against both Docker
images (see [Running via Docker](#running-via-docker)).

### Fuzzing

Every parser that takes attacker-controlled bytes has a Go fuzz target: OCSP requests (POST body and GET
path), the `/simpleenroll` CSR body, the slot machine's handling of `/cacerts` and enrollment responses,
both PKCS#7 decoders, vendor device metadata, and the factory CA's CSR signing. Their seed inputs run
as ordinary tests in `go test ./...`. To fuzz one (Go allows one target per run):

```bash
go test -run='^$' -fuzz='^FuzzOCSPResponse$' -fuzztime=60s ./internal/revocation
```

CI fuzzes each target for 20 seconds on every pull request. Beyond crashes, each target checks a
property: for example, every OCSP answer is either a valid signed response or a malformed/unauthorized
error, and the machine never accepts a certificate that isn't for its own key and serial. A failing
input is saved under the package's `testdata/fuzz/`; committing it keeps it as a regression test.

One external dependency, `golang.org/x/crypto` (its `cryptobyte` package for ASN.1, and `ocsp` for OCSP requests and
responses) — a narrow, deliberate exception to an otherwise stdlib-only codebase, not an oversight; see `AGENTS.md`.

## Running it

```bash
go build -o estd ./cmd/estd
./estd -config config.json
```

`config.json` is a JSON file. Three fully worked examples exist, one per CA backend — copy whichever matches, then
edit the paths: [config.example.json](config.example.json) (`"local"`, the default),
[config-openssl.example.json](config-openssl.example.json), [config-ejbca.example.json](config-ejbca.example.json).
They share every field *except* the CA-backend-related ones (`ca_backend` and whichever of `ca_key_file`/
`openssl_ca`/`ejbca_ca` that backend needs) — see the
field reference below.

### Config fields

| Field | Required | Meaning |
|---|---|---|
| `listen_addr` | yes | Address to listen on, e.g. `"0.0.0.0:8443"` |
| `server_cert_file` / `server_key_file` | yes | The server's own TLS certificate/key (PEM) |
| `client_ca_files` | yes | PEM bundle(s) of CA certificates trusted for client mTLS |
| `ca_backend` | no | `"local"` (default), `"openssl"`, or `"ejbca"` — which `CABackend` signs certificates; see below |
| `ca_cert_file` | only for `ca_backend: "local"`/`"openssl"` | The issuing CA's certificate (PEM). Not read under `"ejbca"`, which fetches it live |
| `ca_key_file` | only for `ca_backend: "local"` | The issuing CA's private key (PEM). Not read under `"openssl"`/`"ejbca"` |
| `openssl_ca` | only for `ca_backend: "openssl"` | `{config_file, openssl_path, extensions_section}` — see below |
| `ejbca_ca` | only for `ca_backend: "ejbca"` | `{base_url, client_cert_file, client_key_file, ca_name, ca_subject_dn, certificate_profile_name, end_entity_profile_name, server_ca_file?}` — see below |
| `issued_ext_key_usage` | no | Extended key usage of issued certificates with `ca_backend: "local"`: `["clientAuth"]` (default), add `"serverAuth"` for devices that are also TLS servers (GSA EGMs). openssl and EJBCA set it in their own configuration |
| `store_dir` | yes | Directory where issued certificates and CSRs are persisted |
| `cert_validity` | yes | Validity duration given to every issued certificate, e.g. `"8760h"` |
| `csr_attrs` | no | Configures the `GET /csrattrs` response; omit entirely for a `204` response |
| `observe` | no | The observation page and live event stream: `{listen?, buffer?}` (default `"127.0.0.1:8090"`, 5000 events) — see [Watching estd](#watching-estd-observe-and-estd-watch) |
| `revocation` | no | CRL + OCSP publishing (`local`, `openssl` backends): `{listen_addr, base_url, crl_validity?, ocsp_validity?, ocsp_responder_cert_file?, ocsp_responder_key_file?, ocsp_signature_algorithm?}` — see [Publishing revocations](#publishing-revocations-crl-and-ocsp) |
| `ca_rollover` | no | Root key rollover (`local`, `openssl` backends): `{new_ca_cert_file, new_with_old_cert_file, old_with_new_cert_file}`, served from `/cacerts`; the phase follows from `ca_cert_file`. After cutover also `old_ca_cert_file` and `old_ca_key_file` (local) or `old_openssl_config_file` + optional `old_ocsp_responder_*` (openssl) — see [Root CA key rollover](#root-ca-key-rollover-estd-rollover-egm-cacerts-update) |
| `operator_id` | if any vendor sets `require_signed_metadata` | This operator's name as vendors put it in the signed device lists they ship (`vendorca ship -operator`), e.g. `"dev-casino"`; 1–64 letters, digits, `.`, `_`, `-` — see [Signed vendor metadata](#signed-vendor-metadata) |
| `vendors` | no | Per-manufacturer factory-certificate trust: `[{id, name?, identity_profile?, gsa_manufacturer_id?, require_approval?, require_signed_metadata?, trust_anchor_files, device_metadata_file, crl_file?}]`; `gsa_manufacturer_id` only with `"identity_profile": "gsa-g2s"`; `require_approval` is `"none"` (default), `"rebootstrap"` or `"all"`; `require_signed_metadata` (`true`/`false`) refuses an unsigned metadata file; `crl_file` is the vendor's factory CRL file ([Factory certificate revocation](#factory-certificate-revocation-crl_file)) — see [Vendor bootstrap](#vendor-bootstrap-factory-certificates), [Identity profiles](#identity-profiles-generic-and-gsa-g2s) and [Operator approval](#operator-approval-estd-approve) |
| `approval` | no | `{retry_after?, validity?}`: the `Retry-After` sent to a held device (default `"1m"`) and how long an approval stays usable (default `"24h"`) |

### CA backends

Three `ca.CABackend` implementations exist, selected by `ca_backend`. They differ in where the CA certificate and
private key live: `"local"` is fully offline (both in this process), `"openssl"` is local-file-plus-subprocess (CA
cert read locally, key never leaves the `openssl` subprocess), `"ejbca"` is fully remote (both fetched from EJBCA
over HTTPS, nothing CA-related stored locally at all).

Each CA call (issuing, revoking) gets 30 seconds. A backend that doesn't answer in time — a hung `openssl` process, an
unreachable EJBCA — gets the client a `503` with `Retry-After` (RFC 7030 §4.2.3), and nothing is stored, so the retry is
safe. The EST listener's write timeout (60 s) outlasts that, so a certificate is never issued and stored but cut off
on the way to the client, and `egm` waits up to 90 s for an enrollment answer, longer than both. With the openssl
backend a timed-out `openssl ca` is killed.

- **`"local"`** (default) — signs in-process via `crypto/x509`, no external process. `ca_key_file` is required in
  this mode; the server process holds the CA private key in memory. See
  [config.example.json](config.example.json) for a full example.
- **`"openssl"`** — signs by shelling out to a real `openssl ca` command against an operator-provisioned OpenSSL CA
  directory (the classic `index.txt`/`serial`/`newcerts/` flat-file database). The server process **never reads or
  holds the CA private key** in this mode — key access is delegated entirely to the `openssl` subprocess, whose own
  `openssl.cnf` points at it. See [config-openssl.example.json](config-openssl.example.json) for a full example;
  the backend-specific part is:
  ```json
  "ca_backend": "openssl",
  "openssl_ca": {
    "config_file": "/var/lib/estd-ca/openssl.cnf"
  }
  ```
  See [openssl-ca.example.cnf](openssl-ca.example.cnf) for a fully worked, tested `openssl.cnf` — including the
  `copy_extensions = copy` + fixed `[est_extensions]` section combination that keeps `BasicConstraints`/`KeyUsage`/
  `ExtKeyUsage` server-controlled (never CSR-derived) while still copying a requested SAN through, the same
  guarantee `LocalCA` provides in Go code. `scripts/gen-dev-certs.sh` also generates a throwaway OpenSSL CA
  directory (`openssl-ca/` + a runtime `config-openssl.json`, distinct from the committed
  `config-openssl.example.json` above) alongside its usual dev certs, for trying this backend locally. Like its other
  files it uses the container's paths: the CA directory is `/var/lib/estd-ca` (`dir` in `openssl-ca/openssl.cnf`).

  **In Docker, use the openssl image** (`ghcr.io/ffbarrie/est:develop-openssl`, or `docker build --target openssl`):
  the default image is distroless and has no `openssl` binary (by design — see
  [Running via Docker](#running-via-docker)), so `ca_backend: "openssl"` fails `config.Validate()`'s startup check
  there. `openssl ca` updates its CA directory (`index.txt`, `serial`, `newcerts/`), so mount that directory
  read-write, apart from the read-only `/etc/estd`: the examples and `gen-dev-certs.sh` use `/var/lib/estd-ca`.
- **`"ejbca"`** — signs via [EJBCA's REST API](https://docs.keyfactor.com/ejbca/latest/ejbca-rest-interface) over
  HTTPS, authenticating to EJBCA with a TLS client certificate (the same mechanism EJBCA's own Admin GUI uses,
  mapped to an administrator role with enrollment privileges). Neither `ca_cert_file` nor `ca_key_file` is read in
  this mode — the CA certificate is fetched live from EJBCA too. See
  [config-ejbca.example.json](config-ejbca.example.json) for a full example; the backend-specific part is:
  ```json
  "ca_backend": "ejbca",
  "ejbca_ca": {
    "base_url": "https://ejbca.example.com:8443/ejbca/ejbca-rest-api/v1",
    "client_cert_file": "/etc/estd/ejbca-client.crt",
    "client_key_file": "/etc/estd/ejbca-client.key",
    "ca_name": "ExampleCA",
    "ca_subject_dn": "CN=Example CA,O=Example Org,C=SE",
    "certificate_profile_name": "ENDUSER",
    "end_entity_profile_name": "ExampleEEP"
  }
  ```
  `client_cert_file`/`client_key_file` are **estd's own credentials for authenticating to EJBCA** — not something
  this repo can generate for you (unlike the other two backends' dev-cert tooling): obtain them from whoever
  administers your EJBCA instance, issued with an administrator role authorized to enroll against the configured
  CA/profiles. Similarly, `client_ca_files` (the trust anchor for *incoming* EST client mTLS) has no local CA file
  to reuse under this backend, unlike `"local"`/`"openssl"` — it's a separate, operator-provided bundle, since
  there's no reason it need be the same CA EJBCA issues from.

  Each enrollment generates a random, one-time username/password to satisfy EJBCA's end-entity model — **this
  assumes the configured End Entity Profile permits ad hoc/self-service enrollment with arbitrary credentials**,
  which is not universal across EJBCA deployments; check this against your own profile configuration.

  **Verification caveat, stated plainly**: this backend's mTLS-to-EJBCA design was tried against a real EJBCA
  instance (EJBCA 9.3.7 Community, `keyfactor/ejbca-ce`) and did not work — not just tested against a mock server
  shaped like EJBCA's published OpenAPI spec. With Protocol Configuration, CA trust, and the administrator role's
  access rules all independently confirmed correct on that instance (verified via its own audit log), every REST
  endpoint tried returned a normal response with no client certificate presented, but reset the connection
  immediately after a fully successful TLS handshake as soon as *any* client certificate was presented — reproduced
  across two client certificates from two different issuing CAs sharing one key, and across two different TLS
  stacks (curl/LibreSSL and `openssl s_client`/OpenSSL), with no corresponding entry at all in EJBCA's own audit
  log (the request never reached the application layer). That points to a broken or unsupported two-way-TLS
  connector configuration in that specific container image, not to a bug in this backend's request logic. Treat
  the mock-verified request/response handling as a correct, spec-conformant starting point, but validate the
  mTLS-authentication path itself against your own deployment before relying on it — it may need an EJBCA
  Enterprise instance, a differently configured connector, or (as one other project independently found against
  the same EJBCA Community instance) an entirely different auth mechanism such as CMP with HMAC. Making it work is
  milestone 2: see [docs/ejbca-future-work.md](docs/ejbca-future-work.md).

`csr_attrs` supports two mechanisms, and both are documented in `config.example.json`:

- **Classic attributes** (`challenge_password`, `key_algorithm`, `required_extensions`, `extra_oids`): a list of OIDs
  and attributes the server wants the client to include in its CSR (RFC 7030 §4.5.2, as clarified by RFC 9908 §3.2).
- **Template** (`template`): a partially filled-in CSR — a subject DN with some RDNs dictated and others left blank,
  a key-type constraint, and extension values that may be partially specified — per RFC 9908 §3.4. The template's
  key-type constraint only supports EC (`curve_oid`); an RSA size requirement should use the top-level
  `key_algorithm` instead (see the doc comment on `csrattrs.Template.KeyType` for why).

`value_hex` fields throughout `csr_attrs` are raw, hex-encoded DER bytes — the server has no notion of what's inside
an extension's value; it just places the bytes you give it.

## Watching estd: `observe` and `estd watch`

estd can show each EST request as it happens, as the series of checks it made, so you can see why a machine was
enrolled, held or refused without reading code or logs:

```json
"observe": {"listen": "127.0.0.1:8090"}
```

- **A web page** at `http://127.0.0.1:8090/`: requests on the left (device, endpoint, status, time), and for the one
  you pick a ladder from client to estd: each step with ✓ passed, ✗ refused here, ⏸ waiting or • information, its
  reason, and the answer sent back. Below it, every certificate involved, decoded: the client's chain, the request, the
  issued certificate, with PEM. A second tab shows estd's own log (vendor list and CRL reloads, warnings). It updates
  live, can be filtered and paused.
- **`estd watch`** prints the same stream in a terminal, one line per step, and resumes by itself if estd restarts:

  ```text
  13:07:14.385 #6 → simpleenroll from 127.0.0.1:35070  client SERIALNUMBER=AG-999999,CN=Phoenix 27,O=Acme Gaming
  13:07:14.385 #6   • certificate request: SERIALNUMBER=AG-999999,CN=ACM_999999,OU=G2S_egm
  13:07:14.385 #6   ✓ trust anchor: a factory certificate of vendor acme  (vendor=acme)
  13:07:14.385 #6   ✓ factory CRL: not revoked by the vendor
  13:07:14.385 #6   ✗ vendor list: not on the vendor's list of machines shipped here  (device=acme/AG-999999)
  13:07:14.385 #6 ← 403 device is not registered with this operator  0.4 ms
  ```

  `estd watch [-url http://127.0.0.1:8090] [-history] [-json] [-log=false]`: `-history` starts with the events estd
  still keeps, `-json` prints one event per line for scripts.

The steps a request can show: `client certificate`, `certificate request`, `trust anchor` (a vendor's factory
certificate or an operational one), `factory CRL`, `vendor list`, `identity`, `earlier certificates` (first bootstrap
or re-bootstrap), `operator approval` (with the `estd approve` command to run), `key policy`, `issue`, `revoke
earlier`; for renewals `issued here` and `revocation`; for `/cacerts`, `CA certificates`.

Events are kept in memory only (the last `buffer`, default 5000) and forgotten on restart; the page catches up
from them when it opens or reconnects. They carry certificates and requests, never private keys. The listener is
plain HTTP with **no authentication yet**, so it defaults to this machine only. In a container, have it listen on all
of the container's interfaces (`"listen": "0.0.0.0:8090"`, as the dev configs do) and publish the port to the host's
localhost only: `docker run -p 127.0.0.1:8090:8090 …`.

## Development build: forcing failures, resetting devices, moving the clock

For developing and trying clients, a **development build** of estd adds three tools on top of the observation page:
it can answer requests with failures on purpose, forget a device so it bootstraps as if new, and run on a clock moved
ahead (or back) to try certificate expiry. It is a separate build, so a production estd can't do any of this:

```sh
go build -tags estddev -o estd ./cmd/estd                 # or, for a container:
docker build --build-arg BUILD_TAGS=estddev -t estd:dev .
docker build --build-arg BUILD_TAGS=estddev --target openssl -t estd:dev-openssl .   # with the openssl CA
```

It logs `DEVELOPMENT BUILD of estd … Never run this build in production.` at startup. The tools are used through the
observation listener, so `observe` must be configured: on the web page's **Development** tab (shown only on a
development build, with a red DEVELOPMENT BUILD badge), or with the commands `estd fail`, `estd reset` and
`estd clock`. Each takes `-url` (default `http://127.0.0.1:8090`) and, against a production estd, says that estd isn't
a development build. Everything they set is in memory, except a reset, which deletes files.

### Forcing failures

To see how a client copes when things go wrong, estd can be told to answer EST requests with a failure instead of
handling them, from the Development tab or with `estd fail`:

```sh
estd fail add -action pending -endpoint simpleenroll -device AG-000123 -retry-after 10s -times 2
estd fail add -action status -status 503 -message "CA maintenance" -retry-after 2m -endpoint simplereenroll
estd fail add -action delay -delay 5s
estd fail list
estd fail clear [-id N]                                   # without -id: remove every rule
```

| Action | What the client gets |
|---|---|
| `status` | the HTTP status you choose (400–599), with `-message` and an optional Retry-After |
| `pending` | 202 with Retry-After (default 60 s), as if waiting for operator approval |
| `delay` | the normal answer, `-delay` later (at most 2 minutes) |
| `drop` | the connection closes without any answer |
| `drop_after` | estd does the work (a certificate is issued and stored), then the connection closes: the machine never receives what it was issued |

A rule can be limited to one endpoint (`cacerts`, `simpleenroll`, `simplereenroll`, `csrattrs`) and one
device (the serialNumber in its client certificate), and to `-times N` requests (0: until removed). The first matching
rule applies. Each forced failure shows in the request's ladder as a ✗ `forced failure` step naming the rule, and in
estd's log. Rules are kept in memory only, so a restart clears them.

Clients may retry a GET by themselves after a dropped connection (Go's HTTP client does, for `/cacerts`), so a `drop`
rule on `cacerts` with `-times 1` may go unnoticed: use `-times 2` or leave it until removed.

### Resetting a device

To run a machine's first bootstrap again without the re-bootstrap path (which revokes its earlier certificates), the
development build can forget a device: everything estd keeps for it — its CSRs, certificates, revocation records,
approval requests and device index — and, with the openssl backend, the CA's own records of those certificates (their
`index.txt` lines and `new_certs_dir` copies). The CRL drops them at once. The device stays on the vendor's list, so
after a RAM clear it bootstraps as if new. It works with the `local` and `openssl` backends only.

```sh
estd reset list                               # the devices estd has records of
estd reset -device AG-000123                  # shows what would be removed, changes nothing
estd reset -device AG-000123 -yes             # removes it (-vendor acme if the serial is known for several vendors)
egm ram-clear -dir machines/AG-000123 -yes    # then commission and enroll the machine again
```

The **Development** tab of the page lists the same devices with a **Reset** button, which shows what will go and asks
first. This can't be undone, and estd's log records each reset.

### Moving the clock

To try certificate expiry and renewal without waiting a year, a development build's clock can be moved. It keeps
running, shifted from the real time by an offset: client certificates are checked at its time (so an expired one fails
the TLS handshake, and estd's log says why), and the certificates estd issues are dated by it, with the local and the
openssl backend (`openssl ca -startdate/-enddate`, for the config's `default_days`). Approvals, CRLs and vendor
metadata keep the real time. Each request's trace shows a `clock` step while the clock is moved, and the page shows
it in the header. The offset is in memory only: a restart is back at the real time.

```sh
estd clock                       # show it
estd clock -advance 400d         # 400 days ahead (also 25h, 1d12h, -90m)
estd clock -offset 700d          # set the offset
estd clock -reset                # the real time again
```

The **Development** tab has the same controls. A machine has its own clock: `egm -clock OFFSET <command>` runs every
certificate check of that command at the real time plus OFFSET, and `egm -clock 400d status` marks certificates
EXPIRED or NOT YET VALID at that time. Moving one clock and not the other shows clock skew, e.g. a machine at the real
time refuses a certificate estd dated 400 days ahead. For example, a certificate that expires before it is renewed:

```sh
estd clock -advance 400d                                   # past the 365-day certificate
egm reenroll -dir machines/AG-000123                       # refused: tls: expired certificate
egm -clock 400d status -dir machines/AG-000123             # operator identity ... (EXPIRED)
egm ram-clear -dir machines/AG-000123 -yes                 # recover: bootstrap again with the factory identity
egm -clock 400d cacerts -dir machines/AG-000123 -server https://localhost:8443 -fingerprint <sha256>
egm -clock 400d enroll -dir machines/AG-000123
```

## Vendor bootstrap (factory certificates)

Devices such as slot machines can arrive with a **factory certificate** (an IDevID, per IEEE 802.1AR) issued by
their manufacturer's own CA, and use it to obtain an **operational certificate** from this server on first boot.
Each manufacturer is configured as a vendor with its own trust pool and its own device-metadata file:

```json
"vendors": [
  {
    "id": "acme",
    "name": "Acme Gaming",
    "identity_profile": "gsa-g2s",
    "gsa_manufacturer_id": "ACM",
    "trust_anchor_files": ["/etc/estd/vendors/acme-root.crt"],
    "device_metadata_file": "/etc/estd/vendors/acme-devices.json"
  }
]
```

The metadata file is the **second channel**: how the vendor tells the operator which devices it has shipped. The
manufacturer is implicit — a record's vendor is whichever vendor's file it came from, never a field inside it:

```json
{
  "devices": [
    {"serial_number": "AG-000123", "egm_id": "ACM_000123", "model": "Phoenix 27", "attributes": {"cabinet": "upright"}}
  ]
}
```

What else a record holds depends on the vendor's `identity_profile` (see
[Identity profiles](#identity-profiles-generic-and-gsa-g2s)): with the default `generic` profile, an optional
`common_name`; with `gsa-g2s`, as above, the machine's `egm_id`.

Serials and common_names end up in operator certificates, and vendors are only semi-trusted, so a metadata file is
refused (at startup, or kept at the previous version on reload) unless each `serial_number` and `common_name` is 1–64
printable ASCII characters (RFC 5280's bound for a CN and a subject serialNumber) without leading or trailing spaces,
and the CN every device would get — its `common_name`, `egm_id` or serial — is unique within the vendor, also ignoring
case and runs of spaces, which X.509 name matching ignores.

The factory certificate proves the device is genuine; the metadata proves it was shipped to this operator. A
`/simpleenroll` authenticated with a vendor's factory certificate succeeds only if **all** of these hold:

1. The factory certificate's subject has a `serialNumber` attribute (OID 2.5.4.5, where 802.1AR puts it).
2. That serial number appears in **that vendor's** metadata file (exact, case-sensitive match).
3. The CSR's subject `serialNumber` equals it — a device can only obtain a certificate in its own name.
4. The CSR's subject is exactly the device's registered identity plus `serialNumber=<serial>` — `CN=<common_name or
   serial>` with the generic profile, `CN=<egm_id>, OU=G2S_egm` with `gsa-g2s`; one of each, no other attributes — and
   the CSR requests no extensions (so no SANs). estd checks the identity; it never rewrites it.

Rejections are `403` with a short reason, and are logged. Further rules:

- **Factory certificates can't re-enroll.** `/simplereenroll` with one is `403`; devices renew with the operational
  certificate they were issued, and `/simplereenroll` now also requires the subject `serialNumber` to stay the same.
- **A device's certificate renews only while it is still its registered identity.** estd looks the device up again
  on every renewal of a certificate it issued to a device. If the vendor's metadata no longer has the device (or the
  vendor is gone), renewal is `403` "device is not registered". If the record now gives the device another identity
  (a new `common_name` or `egm_id`, or the vendor moved to another identity profile), renewal is `403` and the device
  must bootstrap again — a RAM clear — to be issued the new one; estd never carries an outdated identity forward.
  Other record changes (model, attributes) are picked up by the next renewal.
- **Trust pools don't overlap.** At startup, a vendor anchor that is also in `client_ca_files`, or shared by two
  vendors, is a fatal error, so every verified chain maps to exactly one kind of trust.
- **Metadata reloads live.** Each file is re-read when its modification time or size changes, so new shipments take
  effect without a restart. If a changed file doesn't parse, the previous records stay in effect and the error is
  logged. Replace the file atomically (write a temp file, then `mv`).
- **What's recorded.** The stored `.json` metadata for each bootstrap-issued certificate includes `Vendor`,
  `DeviceSerial`, `DeviceModel` and `DeviceAttributes`. Certificates renewed from it carry the same device link.
- **Operational clients** (certificates chaining to `client_ca_files`) may only enroll or renew their own identity,
  with or without vendors configured.
- **openssl backend:** the CA policy must keep `serialNumber` and the OU (`serialNumber = optional` and
  `organizationalUnitName = optional` under the policy section, as in [openssl-ca.example.cnf](openssl-ca.example.cnf));
  `openssl ca` drops fields its policy doesn't list, and the certificate would lose the device serial or its role.

The metadata channel can be signed, and factory certificates revoked (next two sections).

### Signed vendor metadata

Anyone who can write a vendor's metadata file decides which machines may bootstrap: adding a cloned serial, or putting
back a machine the vendor had removed. So the vendor **signs** what it ships, and estd checks it:

```json
"operator_id": "dev-casino",
"vendors": [{"id": "acme", "require_signed_metadata": true, "trust_anchor_files": ["/etc/estd/vendors/acme-root.crt"], ...}]
```

A signed file is a JSON Web Signature (RFC 7515, flattened JSON serialization), so it stays one file that an atomic
replace swaps whole:

```json
{"protected": "<base64url header>", "payload": "<base64url payload>", "signature": "<base64url>"}
```

The header is `{"alg": "ES256", "typ": "device-metadata+jws", "x5c": ["<signer certificate>"]}` (ES256/384/512,
RS256 or PS256), and the payload the device list plus what makes it this operator's current list:

```json
{"operator": "dev-casino", "sequence": 7, "issued_at": "2026-12-20T18:00:00Z", "devices": [ ... ]}
```

estd accepts it only if:

- **The signer is the vendor's document signer.** Its certificate (`x5c`, plus any intermediates) chains to the
  vendor's `trust_anchor_files` and is valid now; it has the **document-signing** extended key usage (RFC 9336,
  `1.3.6.1.5.5.7.3.36`), `digitalSignature`, is not a CA and has **no TLS usage**. Every factory certificate also
  chains to the vendor root, so this is what keeps one machine's factory key from signing a list. The algorithm must
  match the key (RSA at least 2048 bits).
- **It is for this operator**: `operator` equals `operator_id`, so a list Acme signed for another casino is refused.
- **It is not older than the last list accepted.** estd records the highest `sequence` it accepted per vendor (and
  the payload's SHA-256) in its store (`metadata-sequence/`), across restarts: a lower sequence, or the same sequence
  with other content, is refused — so an old list can't be put back to revive a machine the vendor unshipped.
- `issued_at` is not more than 5 minutes in the future, and the devices pass the usual checks (previous section).

A refused file is handled like any bad file: at startup estd won't start; on reload the previous list stays in effect
and the error is logged. With `require_signed_metadata` an unsigned file is refused too. Without it, an unsigned file
loads as before, but a signed one is still verified (so `operator_id` is needed as soon as a vendor signs). The signer
certificate is checked at the current time, so a vendor must ship again with a renewed signer before it expires.

On the vendor side, `vendorca init` creates the signer (`metadata-signer.crt`, 3 years, never past the root), and
`ship`/`unship` sign every file they write, with the next sequence for that operator
(`<pki>/metadata-sequences.json`, kept above the current file's). `vendorca metadata-signer -dir <pki>` adds a signer
to a PKI made before signing existed; `-renew` replaces it (the old certificate moves to `retired-signers/`, its key is
deleted). A PKI without a signer writes plain files, and `ship` says so.

### Factory certificate revocation: `crl_file`

A factory identity can be stolen or cloned after the machine left the factory. The vendor then **revokes** that
factory certificate and ships a CRL file; estd refuses any bootstrap with it, wherever the machine (or its clone) turns
up:

```json
"vendors": [{"id": "acme", "trust_anchor_files": ["/etc/estd/vendors/acme-root.crt"],
             "device_metadata_file": "/etc/estd/vendors/acme-devices.json", "crl_file": "/etc/estd/vendors/acme-crl.pem"}]
```

The file is a PEM bundle the vendor writes (`vendorca crl`): its **issuing CA certificate**, that CA's **CRL** (the
revoked factory certificates) and the **root's CRL** (a revoked issuing CA). Carrying the issuing CA means estd verifies
every CRL when it loads the file, against the vendor root it already trusts:

- Each CRL must be signed by a `trust_anchor_files` root or a bundled CA under it (valid now, with `cRLSign`), be a
  complete CRL (no delta or partitioned CRL), carry a **CRL number**, and not be dated in the future; one per issuer.
- **CRL numbers don't go back.** estd records the highest number it accepted per issuer in its store, across restarts:
  an older CRL (one that doesn't yet list a revocation) or the same number with other content is refused.
- **Nothing changes until the vendor ships a new CRL.** A vendor without `crl_file` works as before. A CRL past its
  `nextUpdate` is still used, with a WARN at load and on every refusal it causes, rather than stopping bootstraps. A
  file that fails the checks above keeps the previous CRLs in effect (on reload, with an ERROR) or stops estd from
  starting; a `crl_file` that doesn't exist at startup is a configuration error.
- At bootstrap, every certificate of the verified factory chain is looked up in the CRL of the CA above it, before the
  device metadata. A revoked one is `403` "the factory certificate was revoked by the vendor" (or "…'s issuing CA…").
- **estd revokes nothing by itself.** A machine that already enrolled keeps its operational certificate and can renew
  it; the WARN for the refused bootstrap names the device and how many certificates estd issued it, and says
  `estd revoke -device <vendor>/<serial>` revokes them. Taking a machine off the floor is the operator's call.

On the vendor side, `vendorca revoke -dir <pki> -serial AG-000123 [-reason keyCompromise] [-crl acme-crl.pem]` records
the revocation (`<pki>/revoked.json`), and `vendorca crl -dir <pki> -out acme-crl.pem [-validity 720h]` writes the
file with the next CRL number (`<pki>/crl-number`; both CRLs get the same number, default `nextUpdate` 30 days).
`scripts/gen-dev-certs.sh` ships an empty CRL for each dev vendor.

### Simulating the factory floor: `vendorca` and `egm`

Simulators stand in for the parties on the production line. None is part of estd, and estd never calls them:

- **`cmd/vendorca`** — the manufacturer's **factory CA**: infrastructure a real vendor runs itself (usually offline and
  HSM-backed) and that never talks EST.
- **`cmd/egm`** — the **slot machine** (electronic gaming machine), from its factory identity through every EST step.
- **`cmd/device`** — **any other device** — see [Generic devices](#generic-devices-device) below. It's the same EST
  client (`internal/estclient`, with one command-line front end, `internal/estclient/cli`); only the identity it asks
  for differs, which is its *profile*: `egm` uses the GSA G2S EGM profile (`internal/egm`), `device` the generic one.

The machine generates its own key and only a certificate request leaves it — the flow a TPM or secure element enforces
on real hardware:

```bash
go build -o vendorca ./cmd/vendorca && go build -o egm ./cmd/egm

./vendorca init -dir ./acme-pki -vendor "Acme Gaming" -gsa-id ACM                                       # once per vendor
./egm factory-csr -dir ./machines/AG-000123 -serial AG-000123 -egm-id ACM_000123 -out ag123.csr         # on the machine
./vendorca sign -dir ./acme-pki -csr ag123.csr -serial AG-000123 -egm-id ACM_000123 -cn "Phoenix 27" -out ag123-chain.pem
./egm factory-install -dir ./machines/AG-000123 -chain ag123-chain.pem -root ./acme-pki/root.crt         # on the machine
./egm status -dir ./machines/AG-000123
```

- **The line assigns each machine a serial and, for a GSA vendor, an EGM ID.** The simulated machine (`egm`, a G2S
  EGM) stores both (`factory/serial`, `factory/egm-id`). `-gsa-id` at `init` and `-egm-id` at `sign` are optional — a
  vendor of other devices leaves them out, and its metadata has no `egm_id`. Given an EGM ID, `vendorca sign` refuses
  one that isn't the vendor's or that it already assigned to another machine (ignoring case and spaces), records it in
  `<pki>/issued/<serial>.egmid`, and `vendorca ship` puts it in the operator's metadata (for an estd vendor with the
  `gsa-g2s` profile). The factory certificate itself is unchanged: the EGM ID is for the operator certificate.
- **`vendorca init`** writes `root.crt`/`root.key` (P-384, 25 years: the trust anchor operators import — put
  `root.crt` in the vendor's `trust_anchor_files`) and `issuing.crt`/`issuing.key` (P-256, 15 years, `pathlen:0`,
  signed by the root). The root key is used only to sign the issuing CA, as an offline root would be.
- **`egm factory-csr`** generates a P-256 key inside the machine's simulated secure element and writes a CSR whose
  subject is **only** the serial number. The secure element (`internal/estclient.SecureElement`) exposes signing and the
  public key, never the private key; it's a key file today, and a TPM-backed implementation can replace it.
- **`vendorca sign`** is strict. It requires a valid CSR self-signature (proof of key possession); a CSR subject
  `serialNumber` **exactly equal** to `-serial`, the serial the line is programming (in a real factory, read from the
  serial plate or line controller, never trusted from the request); and an ECDSA P-256/P-384 or RSA ≥ 2048 key. It
  issues a **serial only once** — recorded in `<pki>/issued/<serial>.crt` — since two keys certified under one serial
  would make a clone indistinguishable from the real machine. Everything else comes from the factory profile: subject
  `O=<vendor>, CN=<cn>, serialNumber=<serial>`, `notAfter` 99991231235959Z (802.1AR's "no well-defined expiration"),
  `CA:FALSE`, key usage `digitalSignature`, EKU `clientAuth`. Nothing else in the CSR is used.
- **`egm factory-install`** accepts the chain only if the certificate is for the machine's own key and serial, is an
  end-entity certificate allowing client auth, and is signed by the next certificate (a CA) — and, with `-root`,
  verifies to the vendor root.
- **`vendorca issue -dir <pki> -out <machines> -serial ... -egm-id ...`** is a test-setup shortcut that runs all three steps for
  one machine through the same code.

A machine's directory mirrors a cabinet's storage:

```
<machine>/factory/    survives a RAM clear; written once on the production line
  serial, idevid.key (secure element), idevid.csr, idevid.crt, idevid-chain.pem
<machine>/operator/   the casino's credentials (filled by the EST client, wiped by a RAM clear — later steps)
```

**Devices must present `idevid-chain.pem`** (factory certificate + issuing CA) in TLS: the operator trusts only the
vendor root, so a machine presenting `idevid.crt` alone fails the handshake. With curl:
`--cert <machine>/factory/idevid-chain.pem --key <machine>/factory/idevid.key`. Nothing is ever overwritten: a vendor
PKI, a machine's factory key and its factory certificate are permanent.

**Shipping: the metadata channel, from the vendor's side.** When machines ship, the vendor tells the operator which
serials to expect by writing that operator's device metadata file — exactly the file estd reads as the vendor's
`device_metadata_file`:

```bash
./vendorca ship   -dir ./acme-pki -operator casino-a -out casino-a/acme-devices.json \
                  -serial AG-000123,AG-000124 -model "Phoenix 27" -attr cabinet=upright
./vendorca unship -dir ./acme-pki -operator casino-a -out casino-a/acme-devices.json -serial AG-000124
```

- Only serials **this factory CA issued** can be shipped, and the whole shipment is refused if any serial fails.
- A serial is **at one operator at a time**. The vendor's ledger (`<pki>/shipments.json`) records where each machine
  went, and shipping it to a different operator is refused until it has been `unship`ped from the current one. A
  transfer between casinos is `unship` from the old operator, then `ship` to the new one, so no machine is expected by
  two casinos at once.
- `ship` adds or updates records and keeps existing ones; `unship` removes records. The file is written atomically
  (sorted by serial), so a running estd hot-reloads a complete file, and **signed** for that operator with the next
  sequence number (see [Signed vendor metadata](#signed-vendor-metadata)); the command reports the sequence.

### Generic devices: `device`

Not everything that enrolls is a slot machine. `device` is the same client as `egm` — every command below works the
same way with `device` in place of `egm` — with the generic identity: it asks for and accepts only
`CN=<common name>, serialNumber=<serial>` with no OU, which is what estd issues to a vendor with the default
`generic` [identity profile](#identity-profiles-generic-and-gsa-g2s). The common name is programmed on the line
(`-cn`) and must be the `common_name` in the vendor's metadata for the device; without `-cn` it is the serial number,
and the metadata needs no `common_name`. GSA rules don't apply: a generic device doesn't check estd's certificate for
GSA roles.

```bash
go build -o device ./cmd/device
./vendorca init -dir ./kiosk-pki -vendor "Kiosk Co"                                   # no -gsa-id
./device factory-csr -dir ./devices/K-000001 -serial K-000001 -out k1.csr            # [-cn kiosk-1.floor]
./vendorca sign -dir ./kiosk-pki -csr k1.csr -serial K-000001 -cn "Cashier Kiosk" -out k1-chain.pem
./device factory-install -dir ./devices/K-000001 -chain k1-chain.pem -root ./kiosk-pki/root.crt
./vendorca ship -dir ./kiosk-pki -operator casino-a -out kiosk-devices.json -serial K-000001
./device cacerts -dir ./devices/K-000001 -server https://est.casino.example:8443
./device enroll  -dir ./devices/K-000001
```

`vendorca issue` makes either kind: a slot machine with `-egm-id`, a generic device without. `scripts/gen-dev-certs.sh`
creates one of each, from two vendors: Acme Gaming's machine `AG-000123` (`gsa-g2s`) and Kiosk Co's device
`K-000001` (`generic`) under `devices/`.

### Commissioning on the casino floor: `egm cacerts`

A machine arriving at a casino trusts its vendor, but not yet the operator. Before it can enroll it needs the operator's
CA as its trust anchor — RFC 7030's *bootstrap distribution of CA certificates* (§4.1.1):

```bash
./egm cacerts -dir ./machines/AG-000123 -server https://est.casino.example:8443
# shows the offered CA's subject and SHA-256 fingerprint, then asks:
#   Does it match exactly? Type yes to trust it:
./egm cacerts -dir ./machines/AG-000123 -server https://est.casino.example:8443 \
  -fingerprint "sha256 Fingerprint=CA:52:F5:..."      # non-interactive: the operator's published value
```

- The machine connects **provisionally**: it can't authenticate the EST server yet, so it fetches `/cacerts` over TLS
  without server verification. Nothing from that connection is trusted until a person confirms it, and no enrollment
  happens over it.
- The **technician compares the fingerprint** with the one the operator published (e.g. `openssl x509 -noout
  -fingerprint -sha256 -in operator-ca.crt`). `-fingerprint` accepts that output as-is, or hex in any case, with or
  without colons or spaces. A mismatch stores nothing and warns that this may not be the operator's EST server.
- The confirmed anchor must also **authenticate the EST server itself**: the server's TLS certificate (captured on the
  provisional connection) has to verify against it for the host name or IP used. A relay that serves the real
  `/cacerts` but terminates TLS with its own certificate is refused even though the fingerprint matches.
- On success the anchor is stored in `operator/trust-anchor.pem`, plus the full response in `operator/cacerts.pem`.
  Re-commissioning is refused; on a real machine that takes a RAM clear.
- `/cacerts` normally contains one self-signed CA. During a [root key rollover](#root-ca-key-rollover-estd-rollover-egm-cacerts-update)
  it has two: both are listed, and the technician confirms the one whose fingerprint the operator published. The other
  is trusted too only if the confirmed one vouches for it with a link certificate; more than two is refused.
- `egm status` shows the operator trust anchors and their fingerprints.

### Bootstrap enrollment: `egm enroll`

Once commissioned, the machine enrolls with its factory identity and gets its **operator certificate** (an LDevID):

```bash
./egm enroll -dir ./machines/AG-000123        # uses the EST server URL remembered at commissioning
./egm status -dir ./machines/AG-000123
```

- **The server is authenticated with the commissioned operator trust anchor**, for the host name or IP in the URL;
  never provisionally, and never with system roots. A server that doesn't chain to the anchor is refused at the TLS
  layer, before the machine presents anything.
- **The machine authenticates with its factory chain**, the TLS signature made by the factory secure element.
- A **new operator key** is generated in its own simulated secure element (`operator/ldevid.key`), separate from the
  factory key. The CSR's subject is the G2S EGM identity: `CN=<EGM ID>, OU=G2S_egm`, plus `serialNumber`. If an attempt
  fails, the next one reuses the same key.
- The returned certificate is accepted only if it is for the operator key and the machine's serial, has exactly the
  `G2S_egm` OU and the machine's EGM ID as CN (GSA §2.6.4.4: check the role before using a certificate), isn't a CA,
  and verifies to the operator anchor for TLS client auth.
- **The EST server must not carry a GSA role.** At commissioning and on every connection, a server certificate with an
  OU starting `G2S_`, `PUI_` or `S2S_` is refused: a G2S host's certificate is not the certificate service's. It's stored as `operator/ldevid.crt` and `ldevid-chain.pem`;
  enrolling again is refused (renewal is a separate step).
- **Refusals are shown with the server's reason** (e.g. `HTTP 403: device is not registered with this operator`).
  A `202` + `Retry-After` (held for [operator approval](#operator-approval-estd-approve)) is reported as pending and
  exits with code 3; `enroll -wait 30m` instead keeps asking, as `Retry-After` says, with the same key, until the
  request is approved, refused or time runs out.

### Identity profiles: generic and gsa-g2s

estd itself isn't tied to any industry standard. Each vendor has an `identity_profile` that decides what identity its
devices get at bootstrap; renewals then keep that identity exactly (every subject attribute and the SAN set), and
only while it is still the device's registered identity. The local CA copies the subject byte for byte, so it never
changes an identity either, even attributes Go's `pkix.Name` has no field for (emailAddress, domainComponent).

| | `generic` (default) | `gsa-g2s` |
|---|---|---|
| For | any device | GSA G2S slot machines (EGMs) |
| Vendor config | — | `gsa_manufacturer_id` (3 characters A-Z/0-9, unique across vendors) |
| Metadata record | optional `common_name` (`egm_id` refused) | required `egm_id` (`common_name` refused) |
| Issued subject | `CN=<common_name, or the serial>`, `serialNumber` | `CN=<egm_id>, OU=G2S_egm`, `serialNumber` |

**For every vendor:**

- **Keys.** RSA 2048–8192 bits or ECDSA P-256/P-384/P-521, checked before any CA backend (`400` otherwise).
- **Names.** Serials and common_names are 1–64 printable ASCII characters, and CNs are unique within the vendor (see
  the metadata rules above).
- **Extended key usage** comes from the CA, never the CSR: `issued_ext_key_usage` for the local CA (default
  `["clientAuth"]`), the extensions section of openssl.cnf for openssl, the certificate profile for EJBCA. Devices that
  are also TLS servers need `serverAuth` too.

**With `gsa-g2s`** (GSA Network & Security Specification v2.1):

- **EGM IDs.** `egm_id` is the machine's G2S EGM ID, which the manufacturer assigns: its GSA manufacturer ID, `_`, then
  1-28 printable ASCII characters in whatever scheme it uses (an incrementing number, the MAC address, ...) — the G2S
  schema's `t_uniqueIdentifier32`. A metadata file is refused (at startup, or kept at the previous version on reload)
  if an `egm_id` is malformed, doesn't start with that vendor's prefix, or repeats another record's — also ignoring
  case and runs of spaces, which X.509 name matching ignores in a CN. Vendors' prefixes must differ, which keeps EGM
  IDs unique across vendors.
- **Subject.** `CN=<EGM ID>, OU=G2S_egm` (§2.6.4.2, Table 2.2), plus the `serialNumber` estd binds the certificate to.
  The CA may add elements but must not change CN or OU, which is why estd checks rather than rewrites. The OU *is* the
  role — peers accept or refuse a connection on it (§2.6.4.4) — so bootstrap only ever issues `G2S_egm`.
- **Both client and server authentication** (§2.5): an EGM is a TLS client of its hosts and a server they call. Set
  `"issued_ext_key_usage": ["clientAuth", "serverAuth"]` (or the openssl.cnf equivalent).
- **estd is not a GSA end entity.** When any vendor uses `gsa-g2s`, estd refuses to start if its own TLS certificate has
  a `G2S_*`, `PUI_*` or `S2S_*` OU, so no EGM checking roles can take it for a G2S host; `egm` refuses such a server
  too. estd's certificate needs a DNS/IP SAN for the URL machines use instead.
- **G2S hosts** (`CN=<host ID>, OU=G2S_host`, the host ID arriving in DHCP option 43's `g2sCC` `+hostId`) need nothing
  special: they get their first certificate outside vendor bootstrap and can renew it, unchanged, as operational
  clients (`client_ca_files`). Bootstrap never issues the host role.

### Renewal and RAM clear: `egm reenroll`, `egm ram-clear`

```bash
./egm reenroll  -dir ./machines/AG-000123    # renew (RFC 7030 §4.2.2 /simplereenroll), with a new key
./egm ram-clear -dir ./machines/AG-000123    # back to factory state (asks for confirmation; -yes skips it)
```

- **`reenroll`** authenticates the server with the operator trust anchor and the machine with its *current operator
  certificate* (never the factory one: estd refuses factory certificates on `/simplereenroll`). It requests the same
  identity — subject (byte for byte, including anything the CA added) and SANs copied from the current certificate,
  as estd's identity check requires — with a **new
  key every time**. The new key waits in a pending secure element (`operator/ldevid.key.new`) until the renewed
  certificate passes the same checks as at enrollment; then key and certificate replace the old ones. A failed renewal
  never touches the current identity, and the retry reuses the pending key. estd doesn't revoke the previous
  certificate on renewal — it stays valid until it expires, but the machine no longer has its key.
- **`ram-clear`** erases everything in `operator/` — trust anchor, EST server URL, operator key and certificate — and
  keeps `factory/` untouched, as a real RAM clear does. The machine must then be re-commissioned (`egm cacerts`) and
  re-enrolled (`egm enroll`), which estd treats as a re-bootstrap (below). It refuses to run on a directory that isn't
  a machine.

The complete lifecycle, with no `curl`:
`vendorca init` → `egm factory-csr` → `vendorca sign` → `egm factory-install` → `vendorca ship` → `egm cacerts`
→ `egm enroll` → `egm reenroll` … → `egm ram-clear` → `egm cacerts` → `egm enroll`.

### RAM clears and re-bootstrap

A RAM clear returns a slot machine to its factory state: its operational certificate, key and the operator's trust
anchor are gone, and only the factory certificate remains. The machine bootstraps again exactly as on day one —
`/simpleenroll` with its factory certificate, under the same three checks. Repeat bootstraps are allowed, and:

- **Earlier certificates are revoked.** Every certificate on record for that vendor and device serial — from earlier
  bootstraps and from renewals of them — is revoked once the new one is stored, with reason
  `superseded: device re-bootstrapped` and the replacing serial. A device therefore has exactly one live certificate.
  Bootstraps of the same device are serialized, so concurrent retries can't leave two live certificates.
- **Revoked certificates are refused** on `/simpleenroll` and `/simplereenroll` (`403`). Only certificates estd
  itself issued (byte-for-byte match in its store) are subject to this; certificates minted directly by the operator's
  CA are unaffected.
- **Re-bootstraps are flagged.** The log line is a `WARN` `re-bootstrap enrollment` (vs `INFO` `bootstrap
  enrollment`) with the counts of prior and newly revoked certificates, and the stored metadata has
  `"Rebootstrap": true` plus `SupersededCertificates`, for matching against RAM-clear records.

With the `local` or `openssl` backend and a `revocation` config, these revocations are published as a CRL and via
OCSP, so other systems that trust the operator's CA (e.g. G2S hosts) can reject a superseded certificate too (next
section). With the `ejbca` backend they are still known only to estd.

### Operator approval: `estd approve`

A re-bootstrap is exactly what a clone of a machine's factory identity would do: present the factory certificate and
take over the device's identity, revoking the real machine's certificate. Where that matters, an operator can require
a person to approve it first, per vendor:

```json
"vendors": [{"id": "acme", "require_approval": "rebootstrap", ...}, {"id": "kiosk", "require_approval": "all", ...}],
"approval": {"retry_after": "1m", "validity": "24h"}
```

- `"rebootstrap"` holds a bootstrap of a device that already has certificates (after a RAM clear, or a clone);
  `"all"` also holds first bootstraps. `"none"` (the default) holds nothing. Renewals are never held.
- A held request gets **`202 Accepted` + `Retry-After`** (RFC 7030 §4.2.3) and is recorded in the store
  (`approvals/`) with the device, the **SHA-256 of the requested public key**, the subject, the client address and
  whether it's a re-bootstrap; estd logs a `WARN` `bootstrap held for operator approval`. Nothing is issued or revoked
  yet. The device repeats the request with the same key (`egm enroll` reuses its operator key across attempts).
- Keys estd would refuse anyway (e.g. RSA-1024) are refused at once (`400`), not queued. A device can have at most 5
  requests awaiting a decision (each new key is a new request); beyond that it gets `429`.

```bash
estd approve -config /etc/estd/config.json -list
estd approve -config /etc/estd/config.json -device acme/AG-000123 -key 6d2a1c4c2fec -comment "RAM clear, TICKET-42"
estd approve -config /etc/estd/config.json -device kiosk/K-000001 -key ef417a9d -deny -comment "not on the floor plan"
```

- An approval names the **device and its key** (`-key`: the fingerprint from `-list`, or a unique prefix of at least
  8 hex digits). It lets exactly that key through, **once**: the record is removed when the certificate is issued, and
  a second request for the same device with another key — a clone's — stays held. Ask the technician at the machine
  for the fingerprint, or compare the request's time and address.
- Approving a re-bootstrap warns that the device's current certificates will be revoked when it enrolls.
- An approval **lapses** after `approval.validity` (default 24h) if the device doesn't come back for it; its next
  request waits again. A **denied** request is refused (`403 the operator refused this enrollment request`) from then
  on; the device can only be reconsidered with a new key.
- It asks for confirmation (`-yes` skips it) and records who decided (`-by`, default `$USER`) and `-comment`. A
  running estd picks decisions up at the device's next request; no restart.

### Publishing revocations: CRL and OCSP

```json
"revocation": {
  "listen_addr": ":8080",
  "base_url": "http://est.casino.example:8080",
  "crl_validity": "24h",
  "ocsp_validity": "1h",
  "ocsp_responder_cert_file": "/etc/estd/ocsp-responder.crt",
  "ocsp_responder_key_file": "/etc/estd/ocsp-responder.key",
  "ocsp_signature_algorithm": "sha256"
}
```

Supported with the `local` and `openssl` backends; how the CRL and OCSP responses get signed differs (below).

- A **separate plain-HTTP listener** (`listen_addr`, which must differ from `listen_addr` of the EST listener) serves:
  - `GET /crl`: the current CRL, DER (`application/pkix-crl`), with `Cache-Control` up to its `nextUpdate`;
  - `POST /ocsp` (`application/ocsp-request`) and `GET /ocsp/<base64 request>` (RFC 6960 Appendix A.1): OCSP.

  Plain HTTP is the convention for both: the CRL and OCSP responses are signed, and checking revocation mustn't
  itself depend on a TLS connection to the CA.
- **Every issued certificate should say where to look**: `<base_url>/crl` (CRL Distribution Points) and
  `<base_url>/ocsp` (Authority Information Access). The local CA adds them itself. With the `openssl` backend, openssl
  builds the certificates, so add them to the `[est_extensions]` section of your `openssl.cnf` (see
  [openssl-ca.example.cnf](openssl-ca.example.cnf); `scripts/gen-dev-certs.sh` does this).
- The **CRL** lists every revoked certificate, with the revocation time and RFC 5280 reason (`superseded` for a
  re-bootstrap). It's cached: estd looks at its revocation records at most once every 10 seconds, however many
  requests arrive (the CRL is public, so this bounds the work anyone can cause), and rebuilds the CRL only when the
  revocation set changed or half of `crl_validity` (default 24h) has passed. Revocations estd records itself (a
  re-bootstrap) reach the CRL at once; those from `estd revoke`, a separate process, within those 10 seconds. OCSP
  always reads the current records. Each rebuild gets a strictly larger CRL number, also across restarts.
  - `local`: estd signs it with the CA key.
  - `openssl`: estd never holds the CA key, so the CRL is made by `openssl ca -gencrl` (the openssl.cnf needs a
    `crlnumber` file) and estd serves it. Every revocation is first passed to openssl with `openssl ca -revoke` and
    its reason, so openssl's own `index.txt` and CRL agree with estd.
- **OCSP** answers with `ocsp_validity` (default 1h) between `thisUpdate` and `nextUpdate`. They're signed by a
  **delegated OCSP responder** when `ocsp_responder_cert_file`/`ocsp_responder_key_file` are set: a certificate the CA
  issued for this purpose only (extended key usage `OCSPSigning`, RFC 6960 §4.2.2.2), included in each response so
  relying parties can verify it. Otherwise, with the `local` backend, the CA key signs them directly; with the
  `openssl` backend, OCSP is off (404) without a responder. estd checks at startup that the responder was issued by
  the CA, has `OCSPSigning`, and matches its key. Answers:
  - `revoked`, with time and reason, for a certificate estd revoked;
  - `good`, for a certificate estd issued and hasn't revoked;
  - `unknown`, for a serial estd has no record of (e.g. a certificate the operator CA issued outside estd);
  - `unauthorized`, for another CA's certificates; `malformedRequest`, for a request it can't parse.

  Every response is signed fresh. A **nonce** in the request (RFC 6960 §4.4.1) comes back in the signed response, so
  the client knows the answer isn't a replay; a nonce that's empty or longer than 32 octets makes the request
  `malformedRequest` (RFC 8954).

  **Signature algorithm:** `ocsp_signature_algorithm` is `"sha256"` (default) or `"sha1"` (RSA keys only). GSA EGMs
  are only *required* to verify RSA/SHA-1 OCSP responses (RSA/SHA-256 is recommended, anything else optional; GSA
  Network & Security Specification v2.1 §2.6.1.10). So when any vendor uses the `gsa-g2s` profile, estd refuses to
  start unless OCSP is signed with an RSA key, and logs a warning at startup unless `"sha1"` is set — keep SHA-256
  only if every EGM on the floor verifies it.
- **The CA certificate must allow CRL signing** (`keyUsage` with `cRLSign`): estd refuses to start otherwise, rather
  than issue certificates pointing at a CRL it could never produce. `scripts/gen-dev-certs.sh` creates its dev CA
  with `keyCertSign,cRLSign`, a delegated OCSP responder (`ocsp-responder.{crt,key}`), and enables `revocation` in
  both `config.json` and `config-openssl.json` (port 8080).
- **CA backends that keep their own revocation state** implement the `ca.Revoker` hook, and estd calls it on every
  revocation (re-bootstrap and `estd revoke`). It's idempotent and estd passes earlier revocations again each time,
  so if the CA couldn't be reached once (the request fails, and the machine retries), it catches up. The `openssl`
  backend implements it; `ejbca` doesn't yet.

### Revoking certificates: `estd revoke`

Operators revoke certificates themselves, e.g. for a compromised key or a decommissioned or stolen cabinet:

```bash
estd revoke -config /etc/estd/config.json -serial 4E7B7734EADE164A   -reason keyCompromise -comment "INC-1042"
estd revoke -config /etc/estd/config.json -device acme/AG-000123     -reason cessationOfOperation
```

- `-serial` revokes one certificate (hex, with or without colons, as `openssl x509 -serial` prints it). `-device
  <vendor>/<serial>` revokes every certificate estd issued to that machine: its bootstrap certificate and all renewals.
- Reasons (RFC 5280): `unspecified` (default), `keyCompromise`, `affiliationChanged`, `superseded`,
  `cessationOfOperation`. `certificateHold` isn't offered: estd's revocations are permanent.
- It lists what it will revoke (skipping what's already revoked) and asks for confirmation; `-yes` skips the prompt.
  Only certificates estd issued can be revoked this way.
- It writes the same records a re-bootstrap does, so a **running estd** refuses the certificates immediately and its
  next CRL and OCSP answers include them, with the reason; no restart. With the `openssl` backend it also runs
  `openssl ca -revoke` for each certificate (holding the same lock as the server, so they never collide). If that
  fails, estd has still recorded the revocation; re-run the same command to retry — it's safe to repeat.
- **Revoking isn't decommissioning.** A machine still listed in its vendor's device metadata can bootstrap again with
  its factory certificate (after a RAM clear, say), and `estd revoke -device` warns when that's the case. To
  decommission a machine, also have it removed from the metadata (`vendorca unship`): then its bootstrap is refused.

Checking with `openssl`, as a relying party would:

```bash
curl -s http://localhost:8080/crl | openssl crl -inform DER -noout -text
openssl ocsp -issuer ca.crt -cert ldevid.crt -url http://localhost:8080/ocsp -CAfile ca.crt
openssl verify -crl_check -CAfile ca.crt -CRLfile crl.pem ldevid.crt    # "certificate revoked" after a re-bootstrap
```

`scripts/gen-dev-certs.sh` builds a simulated vendor and its production line with `vendorca` and `egm` (so it needs
Go as well as `openssl`):

- `vendor-pki/acme/` — Acme Gaming's two-tier factory CA (the vendor's side).
- `machines/AG-000123/` — a machine that went through the factory flow **and was shipped** to this operator.
- `machines/AG-999999/` — a genuine Acme machine that was **not** shipped here.
- `vendors/acme-root.crt` and `vendors/acme-devices.json` — what the operator received: the vendor root (out of band)
  and the metadata from `vendorca ship`. Both generated configs point their `vendors` entry at these.

For example:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout op.key \
  -subj "/CN=egm-ag-000123/serialNumber=AG-000123" -outform DER -out op.csr
base64 op.csr | curl --cacert .devcerts/ca.crt \
  --cert .devcerts/machines/AG-000123/factory/idevid-chain.pem \
  --key .devcerts/machines/AG-000123/factory/idevid.key \
  -H 'Content-Type: application/pkcs10' --data-binary @- \
  https://localhost:8443/.well-known/est/simpleenroll | base64 -d | openssl pkcs7 -inform DER -print_certs
```

Responses are a single line of base64 (RFC 8951 §3 / RFC 4648, no line breaks), so strict decoders such as
GNU `base64 -d` accept them as they are. estd still accepts request bodies with line breaks (CRLF or LF),
which RFC 8951 §3.1 asks receivers to tolerate.

### Root CA key rollover: `estd rollover`, `egm cacerts-update`

An operator root key doesn't last forever, and re-commissioning every machine on the floor to replace it isn't
practical. RFC 7030 §4.1.3 lets `/cacerts` carry the change instead, with four certificates while it's under way:

| Certificate | Subject and key of | Signed by | Lets… |
|---|---|---|---|
| OldWithOld | current root | current root | (what `/cacerts` always served) |
| NewWithNew | new root | new root | — the new root itself |
| NewWithOld | new root | current root | a machine trusting the current root learn the new one |
| OldWithNew | current root | new root | a machine trusting only the new root validate old certificates |

It runs in two phases, then the old root is retired. estd tells the phases apart by which root `ca_cert_file` names,
so moving between them is a config change, not a new mode:

1. **Prepare** (`ca_cert_file` = the old root): estd still issues with the old key and serves the new root and both
   links. Machines adopt the new root.
2. **Cutover** (`ca_cert_file` = the new root): estd issues with the new key and serves the new root, the old root
   and both links (RFC 7030 §4.1.3 recommends keeping the old root in `/cacerts`). Machines that hadn't adopted the
   new root yet still can, and revocations stay published for both roots.
3. **Retirement** (no `ca_rollover`): once no certificate the old root issued is still in use, the operator removes
   the rollover config and the old root. estd serves only the new root; machines stop trusting the old one.

```bash
estd rollover -config config.json -out ./rollover      # [-cn "Casino Root CA G2"] [-years 20] [-ca-key ...]
estd rollover status -config config.json               # after cutover: can the old root be retired yet?
```

- Creates `new-ca.key` (mode 0600; it becomes the operator root at cutover) and `new-ca.crt`, `new-with-old.crt`,
  `old-with-new.crt`, and prints the `ca_rollover` config block and both roots' fingerprints. The new key is the
  same kind as the current one; the new root keeps the current subject with a new CommonName (default: a generation
  suffix, `Root CA` → `Root CA G2`). Nothing is ever overwritten.
- `local` and `openssl` backends. With `openssl`, pass `-ca-key` (the key lives in the openssl CA directory).
  The current CA must be a **self-signed root**: rollover replaces a root key, not an intermediate's.
- **Prepare:** add the printed `ca_rollover` block and restart estd. At startup estd checks that the three
  certificates link to `ca_cert_file` exactly (subject bytes and key, signatures, validity, the new root has
  `cRLSign`) and refuses to start otherwise; then `/cacerts` serves the current root followed by the new root and
  both links.
- **Cutover**, once most machines have renewed (the rest are covered either way):
  - point `ca_cert_file`/`ca_key_file` at `new-ca.crt`/`new-ca.key` (with `openssl`: point `openssl_ca.config_file`
    at a new openssl CA directory for the new root), and add the old root to `ca_rollover`:
    `old_ca_cert_file` (the old root certificate; required), plus, to keep publishing its revocations,
    `old_ca_key_file` (local backend, required with `revocation`) or `old_openssl_config_file` (openssl backend,
    required: revocations of pre-cutover certificates go to the old openssl CA) and optionally
    `old_ocsp_responder_cert_file`/`old_ocsp_responder_key_file` (the old root's delegated OCSP responder);
  - add `new-ca.crt` to `client_ca_files` and **keep the old root there**: machines still holding a certificate
    issued before the cutover authenticate with it until they renew;
  - if estd's TLS certificate is reissued from the new root, **append `new-with-old.crt`** to `server_cert_file`,
    so machines that trust only the old root can still authenticate estd (and then adopt the new root);
  - publish the new root's fingerprint for commissioning, and restart estd.

  estd checks the cutover too and refuses to start if the links don't match the new root and the old root, if an
  old-root setting it needs is missing, if `client_ca_files` lacks either root, or if a server certificate from the
  new root lacks NewWithOld in its chain. `/cacerts` then serves the new root, the old root, NewWithOld and
  OldWithNew.

  For example, a server certificate from the new root:

  ```bash
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -subj /CN=est.casino.example -out server.csr
  openssl x509 -req -in server.csr -CA rollover/new-ca.crt -CAkey rollover/new-ca.key -CAcreateserial -days 825 \
    -extfile <(printf 'subjectAltName=DNS:est.casino.example\nextendedKeyUsage=serverAuth\n') -out server-only.crt
  cat server-only.crt rollover/new-with-old.crt > server.crt
  ```

- **Revocation after cutover** is published for both roots, each signing for its own certificates only:
  - `/crl` stays the **old root's** CRL, because certificates issued before the cutover already point there; it's
    signed with the old key (local) or generated by the old openssl CA. The new root's CRL is at
    **`/crl/<id>`** (the first 16 hex digits of the SHA-256 of its public key; estd logs the URL). The local CA
    puts that URL in every certificate it issues after cutover; with openssl, put it in the new CA's
    `openssl.cnf` (`crlDistributionPoints`).
  - `/ocsp` answers for both, routed by the issuer the request names: signed by the old root (or its delegated
    responder) for old-root certificates, by the new one for the rest. Without an old responder (openssl), OCSP
    about old-root certificates answers `unauthorized`.
  - Revocations reach the CA that issued the certificate: with openssl, pre-cutover certificates are revoked in the
    old openssl CA, the rest in the new one. A CA never records a certificate it didn't issue.

- **Retirement**, once no machine depends on the old root any more:
  - **`estd rollover status -config config.json`** says whether that's the case. It lists every certificate the old
    root issued that is still in use — unexpired, unrevoked, and the machine's newest certificate (one a renewal
    superseded doesn't count) — by machine, with expiry dates, and when the last one expires; machines renew from the
    new root at their next `egm reenroll`. It also checks that estd's own TLS
    certificate verifies through the new root: machines drop the old root once `/cacerts` stops serving it, and would
    then be locked out of an estd still presenting an old-root certificate. When both are fine, it prints "Ready to
    retire the old root" and the steps below.
  - remove the `ca_rollover` block, remove the old root from `client_ca_files`, and restart estd. Optionally drop
    `new-with-old.crt` from `server_cert_file`, and stop publishing the old root's fingerprint.
  - **estd refuses to start** if that would strand a machine: if any certificate it issued that is still in use (as
    above) no longer verifies against `client_ca_files`, its machine could never authenticate to renew it. Wait for those
    certificates to renew or expire, or revoke them (`estd revoke`), first. The same check runs on every start, so it
    also catches a `client_ca_files` edited by mistake.
  - Revocation publishing then covers the new root alone: `/crl` becomes its CRL, which certificates issued after
    cutover also find at `/crl/<id>`. A relying party that still trusts the old root gets no CRL for it and
    `unauthorized` from OCSP, so it fails closed; drop the old root there too.

On the machines:

- **`egm reenroll`** checks `/cacerts` first, over a connection authenticated with the roots it already trusts, and
  **adopts** a new root only if a link certificate signed by one of them carries that root's exact subject and key
  (NewWithOld). No technician involved. A failed check is a warning; it never blocks the renewal.
- **`egm cacerts-update -dir <machine>`** does the same check on its own (for machines that aren't due for renewal).
- Adopted roots are **added** to `operator/trust-anchor.pem`, after the one confirmed at commissioning. `egm status`
  lists them.
- **Retired roots are dropped** by the same check (`egm reenroll`, `egm cacerts-update`): a root that the
  authenticated `/cacerts` no longer offers, or that has expired, is removed from `operator/trust-anchor.pem`. Two
  guards: a machine never drops the root that issued its own current certificate while both are valid; it never drops
  anything unless a root it trusts is still offered and valid — a machine that slept through the whole rollover keeps
  the old root rather than end up trusting nothing (it needs re-commissioning with the new root's fingerprint); and it
  never drops a root the server's own TLS certificate still needs, so an operator who retires the old root before
  reissuing estd's certificate doesn't lock the fleet out.
- A machine **commissioned during the prepare phase** confirms the published fingerprint as usual and also trusts the
  other root if the confirmed one vouches for it. So does one **commissioned after cutover**, which confirms the
  new root (the fingerprint published from then on) and also trusts the old one until it's retired.
- After cutover, a machine that never adopted the new root still renews: it authenticates estd through NewWithOld,
  adopts the new root, and accepts its certificate from it, all in one `egm reenroll`. Nothing on the machine
  changes between the phases.

Anything else is ignored: a new root without a link, a link signed by a root the machine doesn't trust, a link for
a different name or key, or an expired link (`internal/estclient/rollover.go`, fuzzed as `FuzzFindNewAnchors`).

## Running via Docker

Images are built from the [Dockerfile](Dockerfile) (multi-stage, `CGO_ENABLED=0`, a distroless
`nonroot` final image — no shell, no package manager, runs as uid/gid `65532`) and published to
`ghcr.io/ffbarrie/est` on every merge to `develop` (tag `develop`) and `main` (tags `latest` and `main`), always
alongside a `sha-<short-commit>` tag. For the `openssl` CA backend there is a second image with the `openssl`
package on Debian slim (also uid/gid `65532`), published with the same tags plus `-openssl` (`develop-openssl`,
`latest-openssl`, …). CI publishes neither unless [scripts/docker-smoke.sh](scripts/docker-smoke.sh) passes: both
images, run as below, with a simulated slot machine enrolling, renewing and re-bootstrapping against each. To run it
yourself against the published images (it needs Go, openssl and curl, and publishes ports 8443, 8080 and 8090 unless
told otherwise, e.g. when another service holds them):

```bash
scripts/docker-smoke.sh ghcr.io/ffbarrie/est:develop ghcr.io/ffbarrie/est:develop-openssl
EST_PORT=18443 CRL_PORT=18080 OBSERVE_PORT=18090 scripts/docker-smoke.sh ghcr.io/ffbarrie/est:develop ghcr.io/ffbarrie/est:develop-openssl
```

```bash
docker pull ghcr.io/ffbarrie/est:develop            # or :develop-openssl
# or build locally:
docker build -t estd:dev .
docker build --target openssl -t estd:openssl .
```

The image expects config and certs mounted **read-only** at `/etc/estd/` (matching `config.example.json`'s layout)
and `store_dir` mounted **read-write** at `/var/lib/estd/`. Since the image runs as a fixed non-root uid, the host
directory backing the read-write mount needs to be writable by uid `65532` before the first run:

```bash
mkdir -p ./data && chown 65532:65532 ./data   # or: chmod a+rwX ./data for a quick local test
```

For a quick local try with throwaway dev certs, [scripts/gen-dev-certs.sh](scripts/gen-dev-certs.sh) generates a
test CA, server cert, and client cert (the same recipe used to verify every change to this server), a simulated vendor
with two machines (see [Vendor bootstrap](#vendor-bootstrap-factory-certificates); requires Go), plus a matching
`config.json`. Its private keys are readable by you only (mode 0600), so run the container as you with `--user`
rather than as the image's uid 65532, which couldn't read them on Linux (Docker Desktop on macOS and Windows maps
file ownership itself; `--user` does no harm there):

```bash
scripts/gen-dev-certs.sh ./.devcerts
docker run --rm --name estd -p 8443:8443 -p 8080:8080 -p 127.0.0.1:8090:8090 \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/.devcerts:/etc/estd:ro" \
  -v "$(pwd)/.devcerts/data:/var/lib/estd:rw" \
  ghcr.io/ffbarrie/est:develop

# or with the openssl CA: the openssl image, its CA directory read-write, and the other config
docker run --rm --name estd -p 8443:8443 -p 8080:8080 -p 127.0.0.1:8090:8090 \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd)/.devcerts:/etc/estd:ro" \
  -v "$(pwd)/.devcerts/data:/var/lib/estd:rw" \
  -v "$(pwd)/.devcerts/openssl-ca:/var/lib/estd-ca:rw" \
  ghcr.io/ffbarrie/est:develop-openssl -config /etc/estd/config-openssl.json

# from another terminal:
curl --cacert ./.devcerts/server.crt https://localhost:8443/.well-known/est/cacerts
curl -s http://localhost:8080/crl | openssl crl -inform DER -noout -text      # revocation list
docker exec estd /usr/local/bin/estd watch                                     # every request, live
# or open http://localhost:8090/ (published to this machine only)
```

## Future work

Milestone 1 (EST end to end with the `local` and `openssl` CAs, the device side, observation, the development tools
and the [guided tour](#guided-tour)) is done. Milestone 2:

- **A verified EJBCA integration.** The `ejbca` backend is tested against a mock only, and a real EJBCA Community
  refused its client-certificate authentication. [docs/ejbca-future-work.md](docs/ejbca-future-work.md) records what
  was tried, what EJBCA Community offers (CMP with a shared secret, but no EST), and the plan: diagnose the REST path
  first, then, if needed, a CMP backend that runs `openssl cmp`. It includes revocation in EJBCA (the `ca.Revoker`
  hook), which `local` and `openssl` already have.
- **An HA store and a tamper-evident audit log** in place of the file store, for production use.
- **Access control for the observation listener.** The page, the event stream and the development build's tools are
  plain HTTP with no authentication, so the listener defaults to this machine only (and to the host's localhost when
  published from a container). Who may watch estd in production, and how, is still open.

## Architecture

See [AGENTS.md](AGENTS.md) for the package layout, extension points (`CABackend`, `Store`), and the conventions this
codebase follows — written for whoever (human or agent) works on this code next.
