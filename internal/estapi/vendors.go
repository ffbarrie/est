package estapi

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
)

// VendorAnchors records which trust anchors belong to which device
// manufacturer, so a verified client certificate can be classified by the
// anchor its chain ends at:
//
//   - an operational anchor (client_ca_files): the client holds a
//     certificate issued by, or trusted as, the operator's own PKI;
//   - a vendor anchor: the client is presenting a factory certificate
//     (IDevID) and may only bootstrap-enroll, subject to that vendor's
//     device metadata.
//
// All anchors, of both kinds, go into the single TLS ClientCAs pool (TLS
// trust is per-listener, not per-route); the scoping happens here, after
// the handshake, from tls.ConnectionState.VerifiedChains.
type VendorAnchors struct {
	byFingerprint map[[32]byte]string // SHA-256 of anchor DER -> vendor ID
}

// NewVendorAnchors builds the vendor classification from each vendor's
// anchor certificates. operational are the client_ca_files anchors; an
// anchor may not appear both there and under a vendor, nor under two
// vendors, since then a chain ending at it would be ambiguous.
func NewVendorAnchors(operational []*x509.Certificate, vendors map[string][]*x509.Certificate) (*VendorAnchors, error) {
	opFP := make(map[[32]byte]bool, len(operational))
	for _, c := range operational {
		opFP[sha256.Sum256(c.Raw)] = true
	}
	va := &VendorAnchors{byFingerprint: make(map[[32]byte]string)}
	for vendorID, certs := range vendors {
		if len(certs) == 0 {
			return nil, fmt.Errorf("estapi: vendor %q has no trust anchors", vendorID)
		}
		for _, c := range certs {
			fp := sha256.Sum256(c.Raw)
			if opFP[fp] {
				return nil, fmt.Errorf("estapi: vendor %q trust anchor %q is also in client_ca_files; a factory-certificate anchor must not double as an operational one", vendorID, c.Subject)
			}
			if other, dup := va.byFingerprint[fp]; dup && other != vendorID {
				return nil, fmt.Errorf("estapi: trust anchor %q is configured for both vendor %q and vendor %q", c.Subject, other, vendorID)
			}
			va.byFingerprint[fp] = vendorID
		}
	}
	return va, nil
}

// LoadPEMCertificates reads every CERTIFICATE block from a PEM file.
func LoadPEMCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("estapi: read %s: %w", path, err)
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("estapi: parse certificate in %s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("estapi: no certificates found in %s", path)
	}
	return certs, nil
}

var errAmbiguousChain = errors.New("estapi: client certificate chains to both a vendor and an operational trust anchor")

// vendorFor reports which vendor's anchor the request's verified client
// certificate chain ends at. ok is false for an operational certificate
// (or when no vendors are configured). If the certificate verifies along
// several chains ending at different kinds or vendors of anchor, the
// classification is ambiguous and an error is returned rather than
// picking one.
func (va *VendorAnchors) vendorFor(r *http.Request) (vendorID string, ok bool, err error) {
	if va == nil || r.TLS == nil {
		return "", false, nil
	}
	seen := map[string]bool{} // vendor ID, or "" for operational
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		seen[va.byFingerprint[sha256.Sum256(anchor.Raw)]] = true
	}
	if len(seen) > 1 {
		return "", false, errAmbiguousChain
	}
	for id := range seen {
		return id, id != "", nil
	}
	return "", false, nil
}
