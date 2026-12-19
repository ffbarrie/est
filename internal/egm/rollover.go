package egm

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

// Root CA key rollover, machine side (RFC 7030 §4.1.3).
//
// When the operator replaces its root key, /cacerts serves the new root
// (NewWithNew) and a link certificate (NewWithOld): the new root's subject
// and key, signed by the old root's key. A machine that trusts the old root
// can therefore check the new one cryptographically, with no technician:
// it adopts a new root only if a link certificate, signed by a root it
// already trusts, vouches for exactly that root's subject and key.
//
// Adopted roots are added to the machine's anchors, never substituted:
// certificates issued under the old root stay valid until cutover.

// findNewAnchors returns the self-signed CA certificates in certs that the
// machine should add to anchors: each must be vouched for by a CA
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

func validAt(c *x509.Certificate, now time.Time) bool {
	return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
}

func sameKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// OperatorTrustAnchors returns every operator root the machine trusts:
// the one confirmed at commissioning first, then any adopted through a
// rollover. Nil if the machine isn't commissioned.
func (m *Machine) OperatorTrustAnchors() ([]*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorTrustAnchorFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("egm: read operator trust anchors: %w", err)
	}
	return parseChain(data)
}

// UpdateOperatorTrust fetches /cacerts from the operator's EST server —
// authenticated with the anchors the machine already has, unlike the
// provisional fetch at commissioning — and adopts any new root vouched for
// by one of them (see findNewAnchors). It returns the roots adopted, which
// is usually none. serverURL "" means the one recorded at commissioning.
func (m *Machine) UpdateOperatorTrust(ctx context.Context, serverURL string) ([]*x509.Certificate, error) {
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
			return nil, errors.New("egm: no EST server URL recorded at commissioning; pass one explicitly")
		}
	}

	// /cacerts needs no client certificate, so none is presented.
	client, err := m.estClient(serverURL, anchors, tls.Certificate{})
	if err != nil {
		return nil, err
	}
	certs, err := getCACerts(ctx, client, serverURL)
	if err != nil {
		return nil, err
	}
	adopted := findNewAnchors(certs, anchors, time.Now())
	if len(adopted) == 0 {
		return nil, nil
	}

	// The latest /cacerts response (it now includes the link
	// certificates) replaces the commissioning one as chain-building help,
	// then the anchors file gains the new roots. Both are replaced
	// atomically; the anchors file last.
	opDir := filepath.Join(m.Dir, OperatorDir)
	if err := writeFileAtomic(filepath.Join(opDir, OperatorCACertsFile), chainPEMOf(certs), 0o644, nil); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opDir, OperatorTrustAnchorFile), chainPEMOf(append(anchors, adopted...)), 0o644, nil); err != nil {
		return nil, err
	}
	return adopted, nil
}

// getCACerts GETs /cacerts over an authenticated client.
func getCACerts(ctx context.Context, client *http.Client, serverURL string) ([]*x509.Certificate, error) {
	endpoint := strings.TrimRight(serverURL, "/") + "/.well-known/est/cacerts"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("egm: GET /cacerts: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("egm: read /cacerts response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("egm: GET /cacerts: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/pkcs7-mime") {
		return nil, fmt.Errorf("egm: /cacerts Content-Type %q, want application/pkcs7-mime", ct)
	}
	certs, err := parseCertsOnlyBody(body)
	if err != nil {
		return nil, fmt.Errorf("egm: /cacerts: %w", err)
	}
	return certs, nil
}
