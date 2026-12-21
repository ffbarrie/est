package estclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// pendingOperatorKeyFile holds the new operator key during renewal, until
// the renewed certificate is installed. A failed attempt leaves it in
// place, and the next attempt reuses it.
const pendingOperatorKeyFile = "ldevid.key.new"

// ErrNotEnrolled: renewal needs an operator certificate (run enroll).
var ErrNotEnrolled = errors.New("estclient: device has no operator certificate (run enroll first)")

// Reenroll renews the device's operator certificate (RFC 7030 §4.2.2
// /simplereenroll), authenticating with the current operator identity:
//
//   - the server is authenticated with the operator trust anchor, exactly
//     as for enrollment;
//   - the device presents its current operator chain, signed by the
//     current operator key;
//   - the request is for the same identity — subject CN, serialNumber and
//     SANs copied from the current certificate, as estd requires — with a
//     new key (rekeying on every renewal), generated in a pending secure
//     element that a failed attempt keeps for the next one.
//
// The renewed certificate is checked like an enrollment response, and must
// keep the same CN. Then the new key and certificate replace the old ones.
// It returns the old and the new certificate.
//
// estd does not revoke the previous certificate on renewal; it stays valid
// until it expires, but the device no longer holds its key.
//
// Before renewing, the device checks /cacerts for a root rollover: it
// adopts a new root its current anchors vouch for and drops a retired or
// expired one (UpdateOperatorTrust).
// That check never blocks renewal: if it fails, the error is reported in
// Renewal.TrustUpdateErr and the renewal goes ahead.
func (m *Device) Reenroll(ctx context.Context, serverURL string) (*Renewal, error) {
	cur, err := m.OperatorCertificate()
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrNotEnrolled
	}
	res := &Renewal{}
	up, err := m.UpdateOperatorTrust(ctx, serverURL)
	if err != nil {
		res.TrustUpdateErr = err
	} else {
		res.AdoptedAnchors, res.DroppedAnchors = up.Adopted, up.Dropped
	}
	if res.Old, res.Renewed, err = m.reenroll(ctx, serverURL); err != nil {
		// res still says whether a new root was adopted.
		return res, err
	}
	return res, nil
}

// Renewal is the result of Reenroll. It is returned even when the renewal
// itself fails, since the rollover check before it may have succeeded.
type Renewal struct {
	Old, Renewed *x509.Certificate
	// AdoptedAnchors are new operator roots adopted before renewing.
	AdoptedAnchors []*x509.Certificate
	// DroppedAnchors are roots no longer trusted (retired or expired).
	DroppedAnchors []*x509.Certificate
	// TrustUpdateErr is why the rollover check failed, if it did.
	TrustUpdateErr error
}

func (m *Device) reenroll(ctx context.Context, serverURL string) (old, renewed *x509.Certificate, err error) {
	old, err = m.OperatorCertificate()
	if err != nil {
		return nil, nil, err
	}
	if old == nil {
		return nil, nil, ErrNotEnrolled
	}
	serial, err := m.Serial()
	if err != nil {
		return nil, nil, err
	}
	anchors, err := m.OperatorTrustAnchors()
	if err != nil {
		return nil, nil, err
	}
	if len(anchors) == 0 {
		return nil, nil, ErrNotCommissioned
	}
	if serverURL == "" {
		if serverURL, err = m.OperatorServerURL(); err != nil {
			return nil, nil, err
		}
		if serverURL == "" {
			return nil, nil, errors.New("estclient: no EST server URL recorded at commissioning; pass one explicitly")
		}
	}

	chainPEM, err := os.ReadFile(m.OperatorChainPath())
	if err != nil {
		return nil, nil, fmt.Errorf("estclient: read operator chain: %w", err)
	}
	chain, err := parseChain(chainPEM)
	if err != nil {
		return nil, nil, err
	}
	currentSE, err := OpenFileSecureElement(m.OperatorKeyPath())
	if err != nil {
		return nil, nil, err
	}

	opDir := filepath.Join(m.Dir, OperatorDir)
	pendingPath := filepath.Join(opDir, pendingOperatorKeyFile)
	var newSE SecureElement
	if _, err := os.Stat(pendingPath); err == nil {
		newSE, err = OpenFileSecureElement(pendingPath)
		if err != nil {
			return nil, nil, err
		}
	} else if newSE, err = GenerateFileSecureElement(pendingPath); err != nil {
		return nil, nil, err
	}

	// RawSubject: the renewal asks for exactly the current subject,
	// including attributes pkix.Name has no field for (a CA may add some),
	// which re-encoding old.Subject would drop.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		RawSubject:     old.RawSubject,
		DNSNames:       old.DNSNames,
		IPAddresses:    old.IPAddresses,
		EmailAddresses: old.EmailAddresses,
		URIs:           old.URIs,
	}, newSE)
	if err != nil {
		return nil, nil, fmt.Errorf("estclient: create CSR: %w", err)
	}

	clientCert := tls.Certificate{PrivateKey: currentSE}
	for _, c := range chain {
		clientCert.Certificate = append(clientCert.Certificate, c.Raw)
	}
	client, err := m.estClient(serverURL, anchors, clientCert)
	if err != nil {
		return nil, nil, err
	}
	certs, err := postEnroll(ctx, client, serverURL, "simplereenroll", csrDER)
	if err != nil {
		return nil, nil, err
	}
	cn, ous, err := m.identity()
	if err != nil {
		return nil, nil, err
	}
	renewed, newChain, err := m.acceptOperatorCert(certs, newSE.Public(), serial, cn, ous, anchors)
	if err != nil {
		return nil, nil, err
	}
	if renewed.Subject.CommonName != old.Subject.CommonName {
		return nil, nil, fmt.Errorf("%w: renewed CN %q, current %q", ErrBadEnrollResponse, renewed.Subject.CommonName, old.Subject.CommonName)
	}

	// Install: the chain and certificate are staged next to the live files,
	// then key, chain and certificate are each renamed into place. Renames
	// are atomic per file; a crash between them could leave a key that
	// doesn't match the certificate (the old key is gone), which this
	// simulator does not try to repair.
	if err := writeFileAtomic(filepath.Join(opDir, OperatorChainFile), chainPEMOf(newChain), 0o644, func() error {
		return os.Rename(pendingPath, m.OperatorKeyPath())
	}); err != nil {
		return nil, nil, err
	}
	if err := writeFileAtomic(filepath.Join(opDir, OperatorCertFile), chainPEMOf(newChain[:1]), 0o644, nil); err != nil {
		return nil, nil, err
	}
	return old, renewed, nil
}

// writeFileAtomic replaces path with data via a temp file and rename. If
// beforeRename is non-nil, it runs after the temp file is complete and
// just before the rename.
func writeFileAtomic(path string, data []byte, perm os.FileMode, beforeRename func() error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("estclient: create temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("estclient: write %s: %w", tmp.Name(), err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), perm); err != nil {
		return err
	}
	if beforeRename != nil {
		if err := beforeRename(); err != nil {
			return fmt.Errorf("estclient: install: %w", err)
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("estclient: replace %s: %w", path, err)
	}
	return nil
}

// RAMClear simulates a RAM clear (as a slot machine does): everything the operator
// gave the device — its trust anchor, EST server URL, operator key and
// certificate — is erased, and the factory identity is untouched. The
// device is back to the state it left the production line in, and must
// be re-commissioned (cacerts) and re-enrolled; estd treats that second
// bootstrap as a re-bootstrap and revokes the device's earlier
// certificates.
//
// It refuses to act on a directory that isn't a device (no factory
// serial), so it can never be pointed at an arbitrary directory.
func (m *Device) RAMClear() error {
	if _, err := m.Serial(); err != nil {
		return fmt.Errorf("estclient: %s is not a device: %w", m.Dir, err)
	}
	opDir := filepath.Join(m.Dir, OperatorDir)
	if err := os.RemoveAll(opDir); err != nil {
		return fmt.Errorf("estclient: RAM clear: %w", err)
	}
	if err := os.Mkdir(opDir, 0o750); err != nil {
		return fmt.Errorf("estclient: RAM clear: recreate operator storage: %w", err)
	}
	return nil
}
