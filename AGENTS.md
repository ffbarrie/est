# AGENTS.md

Guidance for AI coding agents working in this repository.

## What this is

An EST (RFC 7030 — Enrollment over Secure Transport) server, written in Go. It issues
and renews X.509 certificates over mTLS. The CA backend is pluggable, selected at
runtime via `ca_backend` in config: a local, `crypto/x509`-based backend (default), an
`openssl`-backed one that shells out to a real `openssl ca` command-line CA, or an
`ejbca`-backed one that calls EJBCA's REST API over HTTPS. All three backends
envisioned from the project's first design conversation now exist.

## Build, test, run

```bash
go build ./...              # build everything
go test ./...                # run all unit tests
go test ./... -race          # required for internal/store changes (concurrent writes)
gofmt -l .                   # must report nothing before committing
go vet ./...
go test -run='^$' -fuzz='^FuzzX$' -fuzztime=20s ./internal/pkg   # one fuzz target per run
```

Parsers of attacker-controlled input have fuzz targets in `fuzz_test.go` files (listed in the
`fuzz` job of `.github/workflows/ci.yml`, which runs each for 20s on PRs). A new parser of
network, vendor or device input gets one too, added to that matrix; keep the parsing in a pure
function (bytes in, values out) so it can be fuzzed without HTTP or files. Assert properties
(what may be accepted), not just "no panic". Commit failing inputs from `testdata/fuzz/`.

There is no `Makefile` — the above are the actual commands, run directly.

The development build has its own code and tests (`-tags estddev`; see "Forced failures" below):

```bash
go vet -tags estddev ./...
go test -tags estddev -race ./cmd/estd ./internal/faults ./internal/estapi ./internal/devreset ./internal/devclock ./internal/store ./internal/ca/openssl
```

End-to-end verification (mTLS, real certs): `scripts/gen-dev-certs.sh` generates a test CA, server and client
certs, a simulated vendor and two machines, plus configs for the local and openssl CAs; drive a machine with
`cmd/egm` (`cacerts`, `enroll`, `reenroll`, `ram-clear`, as in the README's Quick start) and watch it on the
observation page or with `estd watch`. `scripts/docker-smoke.sh` does exactly that against both Docker images
(CI runs it before publishing; `EST_PORT`/`CRL_PORT`/`OBSERVE_PORT` move its host ports). `scripts/demo.sh` is the
guided tour (README "Guided tour"): it runs the development build natively, rewriting gen-dev-certs.sh's container
paths, and narrates each step; CI runs it with `-auto` for both CAs, so a change to a command's flags or output
that breaks a step fails CI. Keep its explanations true when behaviour changes.

## Layout

```
cmd/estd/main.go        entrypoint: config load, wiring, TLS listener, graceful shutdown; subcommands revoke, approve, rollover [status], watch, fail, reset, clock
cmd/estd/dev_on.go      development build only (-tags estddev): forced failures, device reset, fake clock; dev_off.go is the production no-op
cmd/vendorca/           simulated vendor factory CA CLI (init, sign, issue, ship, unship, metadata-signer, revoke, crl) — not part of estd
cmd/egm/                simulated slot machine (GSA G2S EGM) CLI: internal/estclient/cli with internal/egm's profile — not part of estd
cmd/device/             simulated generic device CLI: the same, with the generic profile — not part of estd
internal/ca/            CABackend interface (+ optional Revoker, CRLGenerator) + LocalCA (crypto/x509-based signer)
internal/ca/openssl/    CABackend impl that shells out to `openssl ca` (see below)
internal/ca/ejbca/      CABackend impl calling EJBCA's REST API over HTTPS (see below)
internal/pkcs7/         degenerate PKCS#7 SignedData encode/decode (cryptobyte)
internal/csrattrs/      CsrAttrs response encoder for /csrattrs (cryptobyte)
internal/store/         Store interface + FileStore (CSR/cert persistence)
internal/devices/       Registry interface + FileRegistry (vendor device metadata, plain or signed JWS; factory CRLs)
internal/estapi/        HTTP handlers, TLS/mTLS config, routing
internal/observe/       request traces + log tee into an in-memory event hub; web page and SSE stream (estd watch reads it)
internal/faults/        forced-failure rules and their /dev/faults API (only linked into the development build)
internal/devreset/      device reset and its /dev/devices, /dev/reset API (development build only: every file is tagged estddev)
internal/devclock/      the fake clock and its /dev/clock API (development build only: every file is tagged estddev)
internal/revocation/    CRL + OCSP responder over plain HTTP (local and openssl backends), from store revocations
internal/config/        JSON config loading + validation
internal/vendorpki/     two-tier factory CA; strict CSR signing; shipping (signed operator metadata files)
internal/estclient/     simulated EST client (Device): SecureElement, factory/ + operator/ storage, commissioning,
                        enrollment, renewal, rollover, RAM clear; identity via Profile (GenericProfile)
internal/estclient/cli/ the shared command line (factory-csr ... status) for cmd/egm and cmd/device
internal/egm/           the GSA G2S EGM Profile: EGM ID, CN=<EGM ID>, OU=G2S_egm, refuses GSA-role EST servers
```

## Conventions and constraints (don't relitigate these without asking)

- **`LocalCA` never shells out; `internal/ca/openssl` deliberately does, and only
  there.** `internal/pkcs7` and `internal/csrattrs` use `openssl` solely as a
  *test-time oracle* (see `internal/pkcs7/pkcs7_test.go`), never invoked by the
  server itself. `internal/ca/openssl` is the one exception, by design: it's a
  `ca_backend: "openssl"`-selected `CABackend` that signs by invoking a real
  `openssl ca` subprocess against an operator's CA directory. If you touch that
  package, preserve its two load-bearing safety properties (both have tests): CSR
  content only ever reaches `openssl` via a temp file path argument, never a CLI
  argument or shell string (no command-injection surface); and issued certificates
  are checked for `IsCA` after the fact as a defense-in-depth backstop against a
  misconfigured operator `openssl.cnf` (see `openssl-ca.example.cnf` for the
  `copy_extensions = copy` + fixed `[est_extensions]` section shape this depends on).
- **`CABackend` and `Store` are the extension seams.** `internal/ca/openssl` and
  `internal/ca/ejbca` are both real precedents for "a CA backend becomes a sibling
  package under `internal/ca/` implementing the same interface" — a fourth is just as
  easy to add the same way. A different storage backend would replace
  `internal/store`'s `FileStore` without touching `internal/ca` or `internal/estapi`.
  Don't hard-code assumptions that only one implementation of either will ever exist.
- **`internal/ca/ejbca`'s mTLS-to-EJBCA design has been tried against a real EJBCA
  instance (EJBCA 9.3.7 Community, `keyfactor/ejbca-ce`) and failed at the TLS
  connector level** — not just tested against the mock server shaped like EJBCA's
  published OpenAPI spec. With Protocol Configuration, CA trust, and administrator
  role/access-rule bindings all independently confirmed correct (verified via the
  instance's own audit log), every REST endpoint tested returns a clean response
  with no client certificate presented, and the connection is reset immediately
  after a fully successful TLS handshake as soon as *any* client certificate is
  presented — reproduced with two different client certificates from two different
  issuing CAs sharing one key, with two different TLS stacks (curl/LibreSSL and
  `openssl s_client`/OpenSSL), with zero corresponding entry in EJBCA's own audit
  log (meaning the request never reaches the EJBCA application layer at all). This
  points at a broken or unsupported two-way-TLS connector configuration in that
  container image, not at anything fixable via `internal/ca/ejbca`'s code or
  config. It is consistent with a separate, independent finding recorded outside
  this repo (a sibling project's ADR, working against the same EJBCA instance):
  that project deliberately avoided client-certificate auth for EJBCA enrollment on
  Community Edition, using CMP HMAC auth instead. If you touch this package, do not
  claim it's been verified end-to-end against a real instance — only that the
  mTLS-auth design was attempted and hit an infrastructure-level wall, distinct from
  `internal/ca/openssl`, which *is* verified against the real `openssl` binary. It
  also generates a random one-time username/password per enrollment — documented as
  an assumption about the operator's EJBCA End Entity Profile allowing ad hoc
  credentials, not a universal guarantee. A verified EJBCA integration is milestone 2
  (decided with the user); `docs/ejbca-future-work.md` has the options and the plan
  (diagnose the REST path, else a CMP backend running `openssl cmp` in RA mode with
  an HMAC secret). Keep that document current as the work proceeds.
- **Certificate template fields that affect trust are always server-controlled,
  never taken from the CSR**: `BasicConstraints`/`IsCA`, `KeyUsage`, `ExtKeyUsage`.
  A client-supplied CSR must never be able to request `CA:true` or arbitrary EKUs.
  See `internal/ca/local.go` and the corresponding test in `internal/ca/ca_test.go`
  (`TestIssueCertificate_IgnoresRequestedCAExtension`).
- **v1 auth is mTLS-only**, for both `/simpleenroll` and `/simplereenroll` — no
  HTTP Basic/Digest fallback. `/cacerts` is reachable without a client cert
  (bootstrap use case); the TLS layer uses `tls.VerifyClientCertIfGiven` rather
  than `RequireAndVerifyClientCert` for this reason (see `internal/estapi/tls.go`).
- **Vendor factory-certificate trust is scoped, not general** (`internal/estapi/vendors.go`).
  All anchors share one TLS `ClientCAs` pool; after the handshake, the anchor the
  verified chain ends at decides whether the client is operational or a vendor's
  device. A vendor-anchored certificate may only `/simpleenroll`, and only if its
  subject `serialNumber` is in that vendor's metadata (`internal/devices`) and the
  CSR's subject `serialNumber` equals it; `/simplereenroll` rejects it. The vendor
  of a device record is implicit in which vendor's metadata file it came from —
  never read from the record. Anchors may not overlap between vendors or with
  `client_ca_files` (startup error), and an ambiguous chain is rejected, not
  guessed. `devices.Registry` is an extension seam like `Store`.
- **Re-bootstrap revokes; revocation is estd-enforced only.** A device's certificates
  are indexed by (vendor, device serial) in the store, and renewals inherit the link
  from the client certificate's stored metadata. A bootstrap of a device that already
  has certificates (e.g. after a RAM clear) is allowed, flagged (`Rebootstrap`,
  `SupersededCertificates`, a WARN log), and revokes every earlier unrevoked one *after*
  the new certificate is stored; bootstraps of one device are serialized
  (`Server.lockDevice`). Revoked certificates are refused on both enroll endpoints, but
  only for certificates estd issued (DER compared, not just serial). With the `local`
  backend and a `revocation` config, `internal/revocation` publishes these records as a
  CRL and OCSP responses (signed directly by the CA key) on a separate plain-HTTP
  listener, and the local CA puts CDP/AIA-OCSP URLs in every certificate; estd refuses to
  start if the CA lacks `cRLSign`. With the `openssl` backend, the CRL comes from
  `openssl ca -gencrl` (`ca.CRLGenerator`), OCSP needs a delegated responder
  (`ocsp_responder_*`, checked at startup; included in responses), and the CDP/AIA URLs live in
  the operator's openssl.cnf. The CRL is cached: the store is scanned at most once per
  `Options.CRLRecheck` (`DefaultCRLRecheck`, 10 s), one scan at a time (`Service.build`), and
  estapi calls `Server.OnRevoke` (wired to `Publisher.Invalidate`) after a re-bootstrap so
  estd's own revocations show at once; OCSP always reads the store. OCSP responses echo a
  request nonce in `responseExtensions` (`internal/revocation/nonce.go`: x/crypto/ocsp neither
  reads request extensions nor writes response extensions, so the nonce is parsed with
  cryptobyte and the response re-signed with the same key and algorithm; RFC 8954 limits,
  fuzzed as `FuzzRequestNonce`). `revocation.ocsp_signature_algorithm` (`Options.OCSPHash`)
  is SHA-256 or SHA-1 (RSA only); with a gsa-g2s vendor estd refuses a non-RSA OCSP key and
  warns unless SHA-1 (`checkGSAOCSP`, GSA §2.6.1.10). CA backends with their own revocation state implement the optional
  `ca.Revoker` hook (openssl: `openssl ca -revoke`, under a cross-process flock shared with
  issuance); estd calls it on re-bootstrap and from `estd revoke`, for *all* of a device's
  earlier certificates each time (idempotent, so failures heal on retry). `ejbca` neither
  publishes nor implements `ca.Revoker` yet (config validation rejects `revocation` for it).
  Operators revoke with `estd revoke` (`cmd/estd/revoke.go`, by `-serial` or
  `-device vendor/serial`), which writes the same store records — a running estd picks
  them up with no restart. Revocations are permanent (no `certificateHold`). Revoking
  a device doesn't stop a new bootstrap while it's in vendor metadata; decommissioning
  also needs `vendorca unship` (the command warns). For the local backend the CLI never
  loads the CA key (the store is the local CA's revocation state).
- **Operator approval holds bootstraps, never renewals** (`internal/estapi/approval.go`, `cmd/estd/approve.go`).
  A vendor's `require_approval` (`none` default, `rebootstrap`, `all`) decides which bootstraps wait;
  `Server.holdForApproval` runs inside `lockDevice`, right after `CertificatesForDevice` (which tells a re-bootstrap
  from a first bootstrap), after `checkKeyPolicy` (refused keys are never queued) and before anything is issued or
  revoked. A held request is 202 + Retry-After and an `ApprovalRequest` in the store (`approvals/<id>.json`, id from
  vendor, serial and the SHA-256 of the CSR's SubjectPublicKeyInfo; created with an exclusive link). An approval is for
  that device **and key** only, valid until `ApprovedUntil` (`approval.validity`, 24h), and consumed (deleted) only
  after issuance and revocation succeed; a lapsed one goes back to pending; a denied one is 403 for good. At most
  `maxPendingPerDevice` (5) new requests wait per device (429). The client keeps its operator key across attempts,
  which is what makes key-bound approval work; `enroll -wait` (`cli.enrollWaiting`) retries as Retry-After says.
- **Enrollment identity check is intentionally simple** (`internal/estapi/identity.go`),
  and applies to operational clients on **both** `/simpleenroll` and `/simplereenroll`:
  the same subject attributes (every type and value, compared as a sorted multiset
  element by element — CN, OU and the device serialNumber included, so a renewal can
  never change a role such as GSA's) plus an identical SAN set between the CSR and the
  authenticated client certificate. Not a general policy engine — mismatches are
  rejected outright (403), not partially honored. An operational certificate is never
  a licence to enroll other identities; only vendor bootstrap issues a new identity.
  A certificate linked to a device (store metadata Vendor/DeviceSerial) additionally
  renews only while it is still the device's current registered identity
  (`checkStillRegistered`: fresh registry lookup, then `checkBootstrapSubject`); an
  unknown device or vendor (`devices.ErrUnknownDevice`/`ErrUnknownVendor`) is 403, and
  a changed identity is 403 with "bootstrap again". Subjects are never re-encoded: the
  local CA issues with `RawSubject` from the CSR, and `egm reenroll` sends the current
  certificate's `RawSubject`.
- **Timeouts nest: CA call < listener write < client.** estapi bounds each CA call with
  `Server.CATimeout` (default `DefaultCATimeout`, 30 s; a timeout, ours or a backend
  client's, is 503 + Retry-After, nothing stored). The EST listener's WriteTimeout
  (`newESTServer`, 60 s) must exceed it (`TestNewESTServer_Timeouts`), and `egm`'s
  `EnrollTimeout` (90 s) exceeds that. The openssl backend kills `openssl ca` when the
  context ends (`WaitDelay`, deadline error wrapped).
- **estd stays general; GSA is an opt-in identity profile.** Each vendor's
  `identity_profile` (`devices.ProfileGeneric` default, `devices.ProfileGSAG2S`) decides
  the identity bootstrap issues, via `devices.Device.Identity()`; `checkBootstrapSubject`
  (`internal/estapi/policy.go`) requires the CSR subject to be exactly that CN and OUs plus
  one serialNumber, with no requested extensions; estd checks, never rewrites (GSA forbids
  the CA to change CN/OU). Generic: CN = record `common_name` or the serial, no OU, no
  `egm_id`. gsa-g2s: the vendor needs `gsa_manufacturer_id` (3 chars A-Z/0-9, unique) and
  each record an `egm_id` (`[A-Z0-9]{3}_[ -~]{1,28}`, the vendor's prefix, unique even after
  `devices.FoldName` case/space folding); CN = egm_id, OU = G2S_egm. For every profile,
  serials and common_names are 1-64 printable ASCII (`checkName`) and each device's CN
  (`Device.Identity()`) is unique within the vendor after `FoldName`. `checkKeyPolicy` (RSA
  2048-8192, ECDSA P-256/384/521) runs before any CA backend for everyone. Issued EKU is CA
  config (`issued_ext_key_usage`, default clientAuth), never the CSR. GSA-only code lives in
  `internal/estapi/gsa.go`; estd applies `CheckNotGSAEndEntity` to its own server
  certificate only when a vendor uses gsa-g2s (`checkGSAServerRole`). Don't add GSA rules
  that apply to deployments without GSA vendors.
- **`vendorca`/`internal/vendorpki` simulate a different organization** (the device
  manufacturer). Keep them independent of estd's packages (`internal/ca`, `internal/estapi`,
  …): estd must only ever consume their outputs (root certificate, device chains,
  metadata files), never their code. One in-process `crypto/x509` implementation is
  enough — the vendor side deliberately does *not* get pluggable backends. Factory
  identities and PKIs are never overwritten.
- **The device (`internal/estclient`, with `internal/egm`) is a third, independent party.**
  One EST client serves every device; what differs is its `Profile` (the CN and OUs it
  requests and accepts, and an optional check of estd's TLS certificate): `GenericProfile`
  (CN = factory `common-name` or the serial, no OU; `cmd/device`) and `egm.Profile` (CN =
  EGM ID, OU = G2S_egm, refuses GSA-role servers; `cmd/egm`). Don't fork the client for a new
  kind of device: add a profile, and an `estclient/cli.Program` for its command line. Neither
  package may import `internal/vendorpki` or estd's packages; they only exchange files with
  them (tests use an inline CA for that reason). Only the `vendorca issue` CLI shortcut
  composes them with `vendorpki`, to simulate the whole line (a slot machine with
  `-egm-id`, a generic device without). The factory key lives behind
  `estclient.SecureElement` (sign + public key only, never the private key) so a TPM can replace
  the file-backed simulation. Factory signing is strict: proof of possession, CSR subject
  `serialNumber` exactly equal to the line's serial, and each serial issued only once
  (`<pki>/issued/<serial>.crt`); only the serial and public key are taken from the CSR.
  For a GSA vendor (`init -gsa-id`) the line may also assign the EGM ID
  (`SignOptions.EGMID`, optional): reserved O_EXCL in
  `<pki>/egm-ids/` (folded, released if issuance fails), recorded in
  `issued/<serial>.egmid`, shipped as `egm_id`. `vendorpki` and `egm` keep their own copy
  of the EGM ID pattern (no shared code with estd).
- **`estclient` is an EST client with its own wire-format code.** It decodes certs-only PKCS#7
  itself (`internal/estclient/pkcs7.go`) rather than importing `internal/pkcs7`, and never uses an
  HTTP proxy from the environment. Commissioning (`egm cacerts`) is RFC 7030 §4.1.1
  bootstrap: a provisional, unauthenticated TLS fetch of `/cacerts`; the anchor is stored
  only after the fingerprint is confirmed **and** the server's TLS certificate verifies
  against it for the host used. No enrollment over a provisional connection; one self-signed
  CA in `/cacerts`, or two during a root rollover (the confirmed one is the anchor, the other is
  trusted only if the confirmed one vouches for it); an installed anchor is never replaced.
  Bootstrap enrollment (`egm enroll`) authenticates the server with that anchor only
  (`VerifyConnection`, never system roots), presents the factory chain via
  `GetClientCertificate`, uses a separate operator key (`operator/ldevid.key`, behind
  `SecureElement`, reused across failed attempts), requests its profile's identity plus
  `serialNumber`, and accepts the returned certificate only if it's for that key, serial,
  exactly that CN and set of OUs, and verifies to the anchor for client auth.
  Renewal (`egm reenroll`) authenticates with the current operator identity, copies its
  subject (`RawSubject`) and SANs into the CSR, and always rekeys: the new key waits in
  `operator/ldevid.key.new` (reused on retry) and replaces the live key and certificate
  only after the response passes the same checks; a failed renewal leaves the current
  identity untouched. `egm ram-clear` erases `operator/` only, never `factory/`, and
  refuses directories without a factory serial.
- **Root key rollover (RFC 7030 §4.1.3): prepare and cutover phases.** `ca.NewRollover`
  (`internal/ca/rollover.go`) builds NewWithNew, NewWithOld and OldWithNew; `estd rollover` writes them
  (never overwrites). The phase is not configured: `ca.CheckRolloverPhase` derives it from `ca_cert_file`
  (old root = prepare, `CheckRollover`; new root = cutover, `CheckCutover`, which needs no old root cert
  because OldWithNew carries its name and key). `Rollover.Served(phase)` is what `/cacerts` appends: new
  root + both links in prepare; the old root (`OldWithOld`, from `old_ca_cert_file`, required) + both
  links in cutover (the backend already serves the new root). estd refuses to start on any mismatch, and also (`cmd/estd/rollover.go`) if a
  server certificate issued by the new root lacks NewWithOld in its chain, or, in cutover, if
  `client_ca_files` lacks either root. Self-signed roots only; `local` and `openssl` only. After
  cutover `newCASetup` (which owns the rollover, so `estd revoke` gets it too) wraps the openssl backend
  to route `ca.Revoker` calls by issuer to the old or new openssl CA, and the revocation listener runs a
  `revocation.Service` per root behind a `revocation.Publisher`: `/crl` = the old root's CRL (old
  certificates point there), `/crl/<CAID>` = the new root's (the local CA's CDP after cutover), OCSP
  routed by the CertID's issuer. Every `Service` covers only its own CA's certificates (CRL entries and
  "revoked" answers are filtered by issuer), and the openssl backend never revokes a certificate it
  didn't issue. **Retirement** is removing `ca_rollover` and the old root from `client_ca_files`;
  `estd rollover status` (`cmd/estd/retire.go`) lists the old root's certificates still in use
  (in use, not verifiable through the new root alone) and checks estd's TLS
  certificate verifies through the new root (`serverVerifiesTo`), and on every start
  `checkNotStranding` refuses if any certificate in the store still in use (`findStranded`:
  unexpired, unrevoked, and for a device its newest via `CertificatesForDevice` — renewal
  doesn't revoke the superseded one) no longer verifies for client auth against
  `client_ca_files` (`Store.ListCertificates`; no override: revoke or wait). On the machine,
  `estclient.findNewAnchors` is the only way a root is added after commissioning: a self-signed CA whose
  exact subject and key are certified by a link signed by an already trusted anchor, all valid now.
  `UpdateOperatorTrust` fetches `/cacerts` authenticated with the current anchors; `Reenroll` runs it
  first and never fails because of it. Anchors live in `operator/trust-anchor.pem` as a bundle, the
  commissioned one first; adoption appends, and `retiredAnchors` drops a root the authenticated
  `/cacerts` no longer offers or that expired — never the valid issuer of the machine's valid current
  certificate, nothing at all unless an offered, valid root remains, and nothing if the server
  chain presented on that connection would no longer verify against the roots kept (`TrustUpdate`,
  `Renewal.DroppedAnchors`; property-checked in `FuzzFindNewAnchors`).
- **Shipping writes estd's metadata format without importing estd.** `vendorpki` keeps its
  own copy of the `{"devices": [...]}` shape (no vendor field) and of the signed form rather than importing
  `internal/devices`; the file format is the contract. Only issued serials ship, a serial
  is at one operator at a time (ledger `<pki>/shipments.json`; transfer = `unship` then
  `ship`), and files are replaced atomically because estd hot-reloads them.
- **Signed vendor metadata** (`internal/devices/signed.go`, `internal/vendorpki/metasign.go`). A metadata file is
  either the plain `{"devices": ...}` or a flattened-JSON JWS (told apart by a `payload` member) whose payload is
  `{operator, sequence, issued_at, devices}`. `VerifySignedMetadata` (pure, fuzzed as `FuzzVerifySignedMetadata`
  with the fixed signer in `internal/devices/testdata/signer`, property: only payloads the signer signed are accepted)
  requires the `x5c` leaf to chain to the vendor's trust anchors at `now`, carry `id-kp-documentSigning` (RFC 9336) and
  `digitalSignature`, not be a CA, and have **no TLS EKU** — the vendor root also anchors factory certificates, so this
  is what stops a device key from signing a list; `alg` must fit the key (ES256/384/512 per curve, RS256/PS256 ≥ 2048);
  strict JSON everywhere (no unknown members, no unprotected `header`, no `crit`). The registry (`vendorFile.load`)
  then checks the operator (`operator_id`), refuses a sequence below the one recorded, or equal with another payload
  digest (`ErrMetadataRollback`), applies the device rules (`checkDevices`, shared with plain files), and only then
  records the sequence (`devices.SequenceStore`, implemented by `store.FileStore`, never lowered); a refused file keeps
  the previous list. `require_signed_metadata` refuses plain files; a signed file is verified even without it. Read-only
  tools (`estd revoke`) pass no SequenceStore. The vendor's signer is ECDSA P-256 under the root (`vendorca init`
  creates it, `metadata-signer -renew` replaces it), and `ship`/`unship` sign with `max(ledger, file) + 1` per operator
  (`<pki>/metadata-sequences.json`), refusing to write into another operator's signed file.
- **Factory certificate revocation** (`internal/devices/crl.go`, `crl_registry.go`; `internal/estapi/factorycrl.go`;
  `internal/vendorpki/crl.go`). A vendor's optional `crl_file` is a PEM bundle of CRLs plus issuing CA certificates;
  `ParseFactoryCRLs` (pure, fuzzed as `FuzzParseFactoryCRLs` with the fixed PKI in `internal/devices/testdata/crl`,
  property: only CRLs the vendor's CAs signed are accepted — compared by `RawTBSRevocationList`, since ECDSA signatures
  differ between fuzz workers) verifies every CRL at load against the anchors or a bundled CA that chains to them at
  `now` (name match + signature + cRLSign), requiring a CRL number (≤ 2^64-1), no delta/IDP, `thisUpdate` not in the
  future, one CRL per issuer (`issuerKey` = subject + SPKI). The registry records each issuer's CRL number in the
  `SequenceStore` under `crl/<vendor>/<issuer key>` (same never-lower, same-number-same-digest rule as metadata) and
  keeps the previous CRLs on any refused reload. estd **only refuses bootstraps** (`checkFactoryRevocation`, before the
  metadata lookup, over every verified chain, via the optional `devices.FactoryRevocationChecker`): it never revokes
  operational certificates itself (decided with the user), only logs how many the device has and the `estd revoke`
  hint; renewal is unaffected. A CRL past `nextUpdate` is still used and logged (status changes only when the vendor
  ships a new CRL). `estd revoke` doesn't load CRLs.
- **Observation** (`internal/observe`, `internal/estapi/trace.go`, `cmd/estd/watch.go`). With `observe` configured,
  `estapi.Server.traced` wraps the EST mux: `Hub.Begin` records the request and the client's (verified) chain, the
  handlers add named steps through `trace(r)` (a nil `*observe.Trace` when off, every method nil-safe, so handlers
  never check), and the wrapper records the answer from a `responseRecorder` (status, first 512 bytes of an error body,
  Retry-After). When adding a decision to a handler, add its step next to the `http.Error`, in plain words (the page
  and `estd watch` show them verbatim). `observe.LogHandler` tees slog records (Info and up) into the hub; estd installs
  it over its own `stdHandler` (`cmd/estd/logging.go`), never over slog's default handler, which routes through the
  log package and deadlocks once slog.SetDefault points the log package back at slog. The hub keeps the last
  `buffer` events in memory and streams to subscribers without blocking: one that falls behind is disconnected and
  resumes from Last-Event-ID; a resume point beyond the hub's newest (estd restarted) gets a `reset` event and a full
  replay. The page builds the DOM with text nodes only (client-supplied subjects and error text; a test refuses
  `innerHTML`). The listener is plain HTTP, unauthenticated, default `127.0.0.1:8090`, closed (not shut down
  gracefully) on exit because streams never go idle. Access control is deliberately deferred (decided with the user).
- **Forced failures** (`internal/faults`, `cmd/estd/dev_on.go`, `cmd/estd/fail.go`). Development build only:
  `go build -tags estddev` (Dockerfile `BUILD_TAGS`). Only `dev_on.go` imports `internal/faults`, so a production
  binary contains none of it (`go list -deps ./cmd/estd | grep faults` must print nothing without the tag); keep it
  that way. `setupDev` sets `estapi.Server.Faults` (an interface, checked on every request inside `traced`, so it may
  be set after `Handler()`) and mounts `/dev/` on the observation mux. The management API takes JSON only and refuses
  a cross-origin `Origin`, so a web page can't change the rules. `drop` and `drop_after` end the trace with status 0
  (a failure) and abort with `http.ErrAbortHandler`. `estd fail` is in both builds and says so when the server has
  no `/dev/faults`. CI vets and tests the development build too.
- **Device reset** (`internal/devreset`, `internal/store/forget.go`, `internal/ca/openssl/forget.go`, `cmd/estd/reset.go`).
  Development build only, and every file of it carries `//go:build estddev` (tests too), so production has none of the
  deleting code. A reset (one device; decided with the user) removes the CA backend's records first
  (`devreset.CARecords`: openssl edits `index.txt` and `new_certs_dir` itself, under `runCA`'s mutex and flock, since
  `openssl ca` can't delete; after a rollover both CAs), then estd's (`FileStore.ForgetDevice`: CSRs, certificates,
  metadata, revocations, approvals, the device index last), so a failure leaves estd's records and the reset can be
  repeated; then `Server.OnRevoke` refreshes the CRL. The local CA keeps no records of its own; any other backend
  (EJBCA) is refused. Vendor metadata and metadata sequences are untouched. Same API rules as forced failures (JSON,
  same origin); `estd reset` without `-yes` is a dry run, and the page asks first.
- **Fake clock** (`internal/devclock`, `cmd/estd/clock.go`; scope decided with the user: certificate expiry and
  renewal). Production has hooks only, nil by default: `estapi.Server.Clock` (estd sets `tls.Config.Time =
  srv.Now`, so client certificates are verified at it), `ca.LocalCA.Now`, and `openssl.CA.Dates` (passed as
  `-startdate/-enddate`; the dev build's `UseClock` reads `default_days`, openssl's 30 if unset). The development
  build sets them from a `devclock.Clock` (real time + an in-memory offset, at most 100 years either way), adds a
  `clock` trace step to every request while moved (`devHooks`, in front of the forced failures), and serves
  `/dev/clock` (same API rules). Approvals, CRLs, vendor metadata and factory CRLs keep the real time (`estd approve`
  is another process). The machine's clock is separate: `estclient.Device.Now` (nil: time.Now) is used by every
  certificate check in the client, set by `egm -clock OFFSET` before the command (`cli.Program.open`); the client keeps
  its own offset parser (no shared code with estd). `findStranded` checks a certificate not yet valid at its
  `NotBefore`, so certificates dated ahead don't stop estd from starting once the clock is back.
- **Two images from one Dockerfile.** The default (last) stage is distroless `nonroot`, no shell and no openssl; the
  `openssl` stage (`--target openssl`) is Debian slim with the `openssl` package only, also uid/gid 65532, for
  `ca_backend: "openssl"`, published with an `-openssl` tag suffix. Keep the default image distroless: don't add tools
  to it. The openssl CA directory is state, mounted read-write at `/var/lib/estd-ca` (config stays read-only in
  `/etc/estd`). CI's `docker-smoke` job builds both and runs `scripts/docker-smoke.sh` (the gen-dev-certs.sh
  `docker run` hints, then `egm` enroll, renew and re-bootstrap, and the CRL) before anything is published; keep the
  hints, the README and that script in step.
- **`scripts/gen-dev-certs.sh` builds the vendor and machines with `cmd/vendorca` and
  `cmd/egm`** (needs Go). The operator side gets copies of what it would receive
  (`vendors/acme-root.crt`, `vendors/acme-devices.json`), never the vendor's PKI dir.
- **Avoid third-party dependencies where the stdlib covers it.** There are two narrow
  exceptions, both packages of the Go-team module `golang.org/x/crypto` already in
  `go.mod`: `cryptobyte` (used in `internal/pkcs7`, `internal/csrattrs` and `internal/estclient`
  to build/parse ASN.1 instead of hand-rolled `encoding/asn1.RawValue` tag/length
  arithmetic — what `crypto/x509` itself uses internally), and `ocsp` (used only in
  `internal/revocation`: OCSP request parsing and signed responses, which the stdlib
  lacks; approved explicitly). These are deliberate exceptions, not a general
  relaxation of the no-dependencies stance. If a task
  seems to need a different third-party dependency, flag it rather than adding it
  silently.
- **`/fullcmc` and `/serverkeygen` are out of scope for v1** — not routed, 404 by
  default. Fine to add later behind the existing interfaces if asked. (`/csrattrs`
  *is* implemented — see `internal/csrattrs`.)

## Git flow

Branch flow is `feature/* -> develop -> main`. Branch new work off `develop`, not
`main`. `.metadata/` (Eclipse workspace state) and `.claude/settings.local.json`
are gitignored on purpose — don't re-add them without checking first.
