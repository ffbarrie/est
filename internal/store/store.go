// Package store persists certificate signing requests and issued
// certificates. This is a v1 placeholder abstraction: the file-based
// implementation here is expected to be swapped for something heavier
// later, so callers should depend only on the Store interface.
package store

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"time"
)

// ErrNotFound indicates no record exists for the requested certificate
// serial number.
var ErrNotFound = errors.New("store: not found")

// Metadata records context about a CSR or certificate beyond its raw DER.
type Metadata struct {
	// Requester is the authenticated mTLS client's Subject.CommonName, if
	// any (populated for /simpleenroll and /simplereenroll; empty for
	// unauthenticated bootstrap operations).
	Requester string

	RemoteAddr string
	ReceivedAt time.Time

	// Vendor and DeviceSerial link a certificate to a device. They are set
	// for a bootstrap enrollment authenticated with a vendor's factory
	// certificate, and carried forward to every certificate later renewed
	// from it, so all of a device's certificates can be found (and
	// revoked) together.
	Vendor       string `json:",omitempty"`
	DeviceSerial string `json:",omitempty"`

	// DeviceModel and DeviceAttributes are the vendor's metadata record
	// for the device at bootstrap time.
	DeviceModel      string            `json:",omitempty"`
	DeviceAttributes map[string]string `json:",omitempty"`

	// Rebootstrap is true when this certificate came from a bootstrap
	// enrollment of a device that already had certificates on record —
	// typically after a RAM clear. SupersededCertificates lists the
	// (hex) serial numbers of the earlier certificates revoked as a
	// result.
	Rebootstrap            bool     `json:",omitempty"`
	SupersededCertificates []string `json:",omitempty"`
}

// Revocation records that a certificate was revoked by this server.
type Revocation struct {
	RevokedAt time.Time
	Reason    string

	// ReasonCode is the RFC 5280 §5.3.1 CRLReason published in the CRL and
	// in OCSP responses (0 = unspecified, 4 = superseded, ...).
	ReasonCode int `json:",omitempty"`

	// SupersededBy is the hex serial number of the certificate that
	// replaced the revoked one, if any.
	SupersededBy string `json:",omitempty"`
}

// Store persists CSRs and issued certificates, keyed by certificate serial
// number, along with the device index and revocation records the server
// enforces.
type Store interface {
	PutCSR(ctx context.Context, serial *big.Int, csrDER []byte, meta Metadata) error

	// PutCertificate stores certDER and meta. If meta.DeviceSerial is set,
	// the certificate is also indexed under (meta.Vendor,
	// meta.DeviceSerial) for CertificatesForDevice.
	PutCertificate(ctx context.Context, serial *big.Int, certDER []byte, meta Metadata) error

	// GetCertificate returns a stored certificate, or an error wrapping
	// ErrNotFound.
	GetCertificate(ctx context.Context, serial *big.Int) (*x509.Certificate, error)

	// GetMetadata returns a stored certificate's metadata, or an error
	// wrapping ErrNotFound.
	GetMetadata(ctx context.Context, serial *big.Int) (*Metadata, error)

	// CertificatesForDevice returns the serial numbers of every
	// certificate indexed under (vendor, deviceSerial), oldest first.
	CertificatesForDevice(ctx context.Context, vendor, deviceSerial string) ([]*big.Int, error)

	// Revoke records serial as revoked. Revoking an already revoked
	// serial keeps the original record and is not an error.
	Revoke(ctx context.Context, serial *big.Int, rev Revocation) error

	// Revocation returns the revocation record for serial, or nil if it
	// has not been revoked.
	Revocation(ctx context.Context, serial *big.Int) (*Revocation, error)

	// ListRevocations returns every revocation record, for publishing a
	// CRL. Order is unspecified.
	ListRevocations(ctx context.Context) ([]RevokedCertificate, error)

	// ListCertificates returns every stored certificate, e.g. to find
	// which are still issued by a root being retired. Order is
	// unspecified. A whole-store scan: not for request paths.
	ListCertificates(ctx context.Context) ([]*x509.Certificate, error)

	// Bootstrap requests held for operator approval (see ApprovalRequest).
	// CreateApprovalRequest records a new one (ErrExists if one with its ID
	// is on record), ApprovalRequest returns one (nil if none),
	// PutApprovalRequest records a decision on an existing one,
	// DeleteApprovalRequest removes one, ListApprovalRequests lists all.
	CreateApprovalRequest(ctx context.Context, req ApprovalRequest) error
	ApprovalRequest(ctx context.Context, id string) (*ApprovalRequest, error)
	PutApprovalRequest(ctx context.Context, req ApprovalRequest) error
	DeleteApprovalRequest(ctx context.Context, id string) error
	ListApprovalRequests(ctx context.Context) ([]ApprovalRequest, error)

	// MetadataSequence and SetMetadataSequence record the newest signed
	// vendor metadata file accepted per vendor (devices.SequenceStore):
	// its sequence and payload digest, never going back.
	MetadataSequence(ctx context.Context, vendorID string) (seq uint64, digest string, err error)
	SetMetadataSequence(ctx context.Context, vendorID string, seq uint64, digest string) error
}

// RevokedCertificate pairs a revoked certificate's serial number with its
// revocation record.
type RevokedCertificate struct {
	Serial *big.Int
	Revocation
}

// CRL reason codes (RFC 5280 §5.3.1) used by this server.
const (
	ReasonUnspecified = 0
	ReasonSuperseded  = 4
)
