// Package ca defines the CA-backend abstraction used by the EST server and
// a local, crypto/x509-based implementation of it.
package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"time"
)

// CABackend issues certificates from CSRs and reports the CA's own
// certificate(s). Implementations may be a local, in-process CA or a
// remote CA such as EJBCA; the estapi layer depends only on this interface.
type CABackend interface {
	// CACertificates returns the certificate(s) to serve from GET /cacerts,
	// ordered issuing-CA-first.
	CACertificates(ctx context.Context) ([]*x509.Certificate, error)

	// IssueCertificate validates csr and, on success, signs and returns the
	// new certificate. It does not persist anything; callers are
	// responsible for storing the result via a separate store.Store.
	IssueCertificate(ctx context.Context, csr *x509.CertificateRequest) (*x509.Certificate, error)
}

// Revoker is implemented by CA backends whose CA keeps its own revocation
// state (an openssl index.txt, an EJBCA database): estd calls it whenever
// it revokes a certificate it issued — on a device re-bootstrap and for
// `estd revoke` — after recording the revocation in its store.
//
// It is optional (checked with a type assertion): ca.LocalCA doesn't
// implement it, because with the local CA estd's store *is* the CA's
// revocation state and internal/revocation publishes it directly.
//
// Implementations must be idempotent: revoking an already revoked
// certificate is not an error. estd calls the hook again for certificates
// its store already shows as revoked, so a call that failed earlier is
// retried and the CA catches up.
type Revoker interface {
	// RevokeCertificate revokes cert with an RFC 5280 §5.3.1 reason code.
	RevokeCertificate(ctx context.Context, cert *x509.Certificate, reasonCode int) error
}

// CRLGenerator is implemented by CA backends that produce their own CRL
// because estd doesn't hold the CA key. internal/revocation serves the
// result instead of signing a CRL itself.
type CRLGenerator interface {
	// GenerateCRL returns a DER-encoded CRL with the given validity
	// (thisUpdate to nextUpdate).
	GenerateCRL(ctx context.Context, validity time.Duration) ([]byte, error)
}

var (
	// ErrInvalidCSRSignature indicates the CSR's self-signature did not
	// verify against its own public key (proof-of-possession failure).
	ErrInvalidCSRSignature = errors.New("ca: csr signature does not verify")

	// ErrCABackendUnavailable indicates the backend could not service the
	// request for reasons unrelated to the CSR itself (e.g. a remote CA is
	// unreachable).
	ErrCABackendUnavailable = errors.New("ca: backend unavailable")
)
