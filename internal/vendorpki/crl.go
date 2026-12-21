package vendorpki

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Factory certificate revocation.
//
// The vendor revokes a machine's factory certificate (a stolen or cloned
// identity) with Revoke, and ships the result to operators as a CRL file
// written by WriteCRL: a PEM bundle of the issuing CA certificate, the
// issuing CA's CRL (the revoked factory certificates) and the root's CRL
// (empty: the issuing CA isn't revoked), so the operator can verify both
// CRLs against the vendor root it already trusts. Every CRL written gets
// the next CRL number (ledger <pkiDir>/crl-number), and operators refuse
// a CRL number lower than one they've seen.

const (
	revokedFile   = "revoked.json"
	crlNumberFile = "crl-number"

	// DefaultCRLValidity is how far ahead a CRL's nextUpdate is. Operators
	// keep using a CRL past it (revocation status changes only when the
	// vendor ships a new one) but log that it's stale.
	DefaultCRLValidity = 30 * 24 * time.Hour
)

// Reason codes (RFC 5280 §5.3.1) that make sense for a factory certificate.
var RevocationReasons = map[string]int{
	"unspecified":          0,
	"keyCompromise":        1,
	"affiliationChanged":   3,
	"superseded":           4,
	"cessationOfOperation": 5,
}

// RevokedFactoryCert is a revoked factory certificate on record.
type RevokedFactoryCert struct {
	DeviceSerial string    `json:"device_serial"`
	CertSerial   string    `json:"cert_serial"` // hex
	RevokedAt    time.Time `json:"revoked_at"`
	Reason       int       `json:"reason"`
}

// ErrAlreadyRevoked means the serial's factory certificate is already
// revoked.
var ErrAlreadyRevoked = errors.New("vendorpki: factory certificate already revoked")

// Revoke records the revocation of the factory certificate issued for
// serial. It takes effect for operators with the next WriteCRL.
func Revoke(pkiDir, serial string, reason int) (*RevokedFactoryCert, error) {
	if !serialPattern.MatchString(serial) {
		return nil, fmt.Errorf("vendorpki: invalid serial %q", serial)
	}
	cert, err := loadCert(filepath.Join(pkiDir, issuedDirName, serial+".crt"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("vendorpki: no factory certificate was issued for %q", serial)
	}
	if err != nil {
		return nil, err
	}
	revoked, err := readRevoked(pkiDir)
	if err != nil {
		return nil, err
	}
	for _, r := range revoked {
		if r.DeviceSerial == serial {
			return nil, fmt.Errorf("%w: %s on %s", ErrAlreadyRevoked, serial, r.RevokedAt.Format(time.DateOnly))
		}
	}
	rec := RevokedFactoryCert{DeviceSerial: serial, CertSerial: cert.SerialNumber.Text(16),
		RevokedAt: time.Now().UTC().Truncate(time.Second), Reason: reason}
	revoked = append(revoked, rec)
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].DeviceSerial < revoked[j].DeviceSerial })
	data, err := json.MarshalIndent(revoked, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(pkiDir, revokedFile), append(data, '\n'), 0o644); err != nil {
		return nil, err
	}
	return &rec, nil
}

// CRLInfo describes a written CRL file.
type CRLInfo struct {
	Number     uint64
	Revoked    int
	NextUpdate time.Time
}

// WriteCRL writes the operator CRL file to out: the issuing CA
// certificate, its CRL of revoked factory certificates, and the root's
// CRL, each with the next CRL number and nextUpdate validity from now.
func WriteCRL(pkiDir, out string, validity time.Duration) (*CRLInfo, error) {
	if validity <= 0 {
		validity = DefaultCRLValidity
	}
	rootCert, rootKey, err := loadCA(pkiDir, rootCertFile, rootKeyFile)
	if err != nil {
		return nil, err
	}
	issuingCert, issuingKey, err := loadCA(pkiDir, issuingCertFile, issuingKeyFile)
	if err != nil {
		return nil, err
	}
	revoked, err := readRevoked(pkiDir)
	if err != nil {
		return nil, err
	}
	number, err := nextCRLNumber(pkiDir)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	next := now.Add(validity)

	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		serial, ok := new(big.Int).SetString(r.CertSerial, 16)
		if !ok {
			return nil, fmt.Errorf("vendorpki: %s: bad certificate serial %q", revokedFile, r.CertSerial)
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: r.RevokedAt, ReasonCode: r.Reason})
	}
	num := new(big.Int).SetUint64(number)
	issuingCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: num, ThisUpdate: now, NextUpdate: next, RevokedCertificateEntries: entries,
	}, issuingCert, issuingKey)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: issuing CA CRL: %w", err)
	}
	rootCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: num, ThisUpdate: now, NextUpdate: next,
	}, rootCert, rootKey)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: root CRL: %w", err)
	}
	data := certPEM(issuingCert)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: issuingCRL})...)
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: rootCRL})...)
	if err := writeFileAtomic(out, data, 0o644); err != nil {
		return nil, err
	}
	return &CRLInfo{Number: number, Revoked: len(entries), NextUpdate: next}, nil
}

// RevokedFactoryCerts lists the revocations on record.
func RevokedFactoryCerts(pkiDir string) ([]RevokedFactoryCert, error) {
	return readRevoked(pkiDir)
}

func readRevoked(pkiDir string) ([]RevokedFactoryCert, error) {
	data, err := os.ReadFile(filepath.Join(pkiDir, revokedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []RevokedFactoryCert
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", revokedFile, err)
	}
	return out, nil
}

// nextCRLNumber advances the CRL number ledger and returns the new number.
func nextCRLNumber(pkiDir string) (uint64, error) {
	path := filepath.Join(pkiDir, crlNumberFile)
	var n uint64
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return 0, err
	default:
		if _, err := fmt.Sscanf(string(data), "%d", &n); err != nil {
			return 0, fmt.Errorf("vendorpki: parse %s: %w", crlNumberFile, err)
		}
	}
	n++
	if err := writeFileAtomic(path, []byte(fmt.Sprintf("%d\n", n)), 0o644); err != nil {
		return 0, err
	}
	return n, nil
}

func loadCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("vendorpki: %s: no certificate", path)
	}
	return x509.ParseCertificate(b.Bytes)
}
