package estclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Root CA key rollover, device side (RFC 7030 §4.1.3).
//
// When the operator replaces its root key, /cacerts serves the new root
// (NewWithNew) and a link certificate (NewWithOld): the new root's subject
// and key, signed by the old root's key. A device that trusts the old root
// can therefore check the new one cryptographically, with no technician:
// it adopts a new root only if a link certificate, signed by a root it
// already trusts, vouches for exactly that root's subject and key.
//
// Adopted roots are added to the device's anchors, never substituted:
// certificates issued under the old root stay valid until cutover.
//
// Once the operator retires the old root, /cacerts stops offering it, and
// the device stops trusting it (retiredAnchors): a root goes when the
// authenticated /cacerts no longer offers it, or when it has expired —
// but never the device's last offered, valid root, and never the root
// its own current certificate was issued by while that is valid.

// findNewAnchors returns the self-signed CA certificates in certs that the
// device should add to anchors: each must be vouched for by a CA
// certificate in certs that carries its exact subject and public key and
// is signed by one of the anchors, and both must be valid at now. Roots
// already trusted are skipped. The input is attacker-influenced (it comes
// from /cacerts); FuzzFindNewAnchors checks that nothing else gets through.
func findNewAnchors(certs, anchors []*x509.Certificate, now time.Time) []*x509.Certificate {
	var adopted []*x509.Certificate
	trusted := func(c *x509.Certificate) bool {
		for _, a := range append(anchors[:len(anchors):len(anchors)], adopted...) {
			if a.Equal(c) {
				return true
			}
		}
		return false
	}
	for _, root := range certs {
		if !root.IsCA || !isSelfSigned(root) || !validAt(root, now) || trusted(root) {
			continue
		}
		if vouchedFor(root, certs, anchors, now) {
			adopted = append(adopted, root)
		}
	}
	return adopted
}

// vouchedFor reports whether some link in certs certifies root's exact
// subject and key as a CA, signed by one of the anchors.
func vouchedFor(root *x509.Certificate, certs, anchors []*x509.Certificate, now time.Time) bool {
	for _, link := range certs {
		if link == root || !link.BasicConstraintsValid || !link.IsCA || !validAt(link, now) {
			continue
		}
		if !bytes.Equal(link.RawSubject, root.RawSubject) || !sameKey(link.PublicKey, root.PublicKey) {
			continue
		}
		for _, a := range anchors {
			if link.CheckSignatureFrom(a) == nil {
				return true
			}
		}
	}
	return false
}

// retiredAnchors splits anchors into those the device keeps and those it
// drops, given the CA certificates an authenticated /cacerts offered now.
// An anchor is dropped if it isn't offered any more or has expired,
// except:
//   - the issuer of current (the device's operator certificate) while
//     both are valid: the device still presents a chain through it;
//   - if no offered, valid anchor would remain, nothing is dropped: the
//     server answered, but trusting none of what it offers would leave
//     the device unable to authenticate it at all (it slept through the
//     whole rollover, or /cacerts is misconfigured);
//   - if the server's own certificate (serverChain: leaf first, as
//     presented on this connection) would no longer verify against the
//     anchors kept, nothing is dropped: the operator retired the old root
//     but still serves a TLS certificate from it, and dropping it would
//     lock the device out of the server at its next connection.
func retiredAnchors(anchors, offered []*x509.Certificate, current *x509.Certificate, serverChain []*x509.Certificate, now time.Time) (keep, drop []*x509.Certificate) {
	isOffered := func(a *x509.Certificate) bool {
		for _, o := range offered {
			if o.Equal(a) {
				return true
			}
		}
		return false
	}
	survivor := false
	for _, a := range anchors {
		// An expired root validates nothing, even for a certificate that
		// outlives it, so it never earns this exception.
		issuesCurrent := current != nil && validAt(current, now) && validAt(a, now) && current.CheckSignatureFrom(a) == nil
		if (isOffered(a) && validAt(a, now)) || issuesCurrent {
			keep = append(keep, a)
			survivor = survivor || (isOffered(a) && validAt(a, now))
			continue
		}
		drop = append(drop, a)
	}
	if !survivor || len(drop) == 0 {
		return anchors, nil
	}
	if len(serverChain) > 0 && !verifiesServer(serverChain, keep, offered, now) {
		return anchors, nil
	}
	return keep, drop
}

// verifiesServer reports whether the server certificate chain[0] verifies
// for server authentication against roots, with the rest of the chain and
// the /cacerts certificates as intermediates (the host name was already
// checked when the connection was made).
func verifiesServer(chain, roots, extra []*x509.Certificate, now time.Time) bool {
	rootPool, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, r := range roots {
		rootPool.AddCert(r)
	}
	for _, c := range append(append([]*x509.Certificate{}, chain[1:]...), extra...) {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots: rootPool, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

func validAt(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
}

func sameKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// OperatorTrustAnchors returns every operator root the device trusts: the
// one confirmed at commissioning first (until it's retired), then any
// adopted through a rollover. Nil if the device isn't commissioned.
func (m *Device) OperatorTrustAnchors() ([]*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorTrustAnchorFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("estclient: read operator trust anchors: %w", err)
	}
	return parseChain(data)
}

// TrustUpdate is what UpdateOperatorTrust changed.
type TrustUpdate struct {
	// Adopted are new operator roots, vouched for by a trusted one.
	Adopted []*x509.Certificate
	// Dropped are roots the device no longer trusts: retired by the
	// operator (no longer in /cacerts) or expired.
	Dropped []*x509.Certificate
}

// UpdateOperatorTrust fetches /cacerts from the operator's EST server —
// authenticated with the anchors the device already has — and brings
// those anchors up to date with a root rollover: it adopts a new root that
// a trusted one vouches for (findNewAnchors), then drops roots the
// operator has retired or that have expired (retiredAnchors). serverURL
// defaults to the one recorded at commissioning. Nothing changes if
// nothing is adopted or dropped.
func (m *Device) UpdateOperatorTrust(ctx context.Context, serverURL string) (*TrustUpdate, error) {
	anchors, err := m.OperatorTrustAnchors()
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, ErrNotCommissioned
	}
	if serverURL == "" {
		if serverURL, err = m.OperatorServerURL(); err != nil {
			return nil, err
		}
		if serverURL == "" {
			return nil, errors.New("estclient: no EST server URL recorded at commissioning; pass one explicitly")
		}
	}
	current, err := m.OperatorCertificate()
	if err != nil {
		return nil, err
	}

	// /cacerts needs no client certificate, so none is presented.
	client, err := m.estClient(serverURL, anchors, tls.Certificate{})
	if err != nil {
		return nil, err
	}
	certs, serverChain, err := getCACertsFrom(ctx, client, serverURL)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	up := &TrustUpdate{Adopted: findNewAnchors(certs, anchors, now)}
	var keep []*x509.Certificate
	keep, up.Dropped = retiredAnchors(append(anchors, up.Adopted...), certs, current, serverChain, now)
	if len(up.Adopted) == 0 && len(up.Dropped) == 0 {
		return up, nil
	}

	// The latest /cacerts response (with any link certificates) replaces
	// the earlier one as chain-building help, then the anchors file is
	// rewritten. Both are replaced atomically; the anchors file last.
	opDir := filepath.Join(m.Dir, OperatorDir)
	if err := writeFileAtomic(filepath.Join(opDir, OperatorCACertsFile), chainPEMOf(certs), 0o644, nil); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opDir, OperatorTrustAnchorFile), chainPEMOf(keep), 0o644, nil); err != nil {
		return nil, err
	}
	return up, nil
}

func getCACerts(ctx context.Context, client *http.Client, serverURL string) ([]*x509.Certificate, error) {
	certs, _, err := getCACertsFrom(ctx, client, serverURL)
	return certs, err
}

// getCACertsFrom is getCACerts, also returning the certificate chain the
// server presented on the connection (leaf first).
func getCACertsFrom(ctx context.Context, client *http.Client, serverURL string) (certs, serverChain []*x509.Certificate, err error) {
	endpoint := strings.TrimRight(serverURL, "/") + "/.well-known/est/cacerts"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("estclient: GET /cacerts: %w", err)
	}
	defer resp.Body.Close()
	if resp.TLS != nil {
		serverChain = resp.TLS.PeerCertificates
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("estclient: read /cacerts response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("estclient: GET /cacerts: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/pkcs7-mime") {
		return nil, nil, fmt.Errorf("estclient: /cacerts Content-Type %q, want application/pkcs7-mime", ct)
	}
	if certs, err = parseCertsOnlyBody(body); err != nil {
		return nil, nil, fmt.Errorf("estclient: /cacerts: %w", err)
	}
	return certs, serverChain, nil
}
