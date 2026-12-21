package estclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Files under <dir>/operator/ written by InstallOperatorTrust.
const (
	OperatorTrustAnchorFile = "trust-anchor.pem" // the operator CA the technician confirmed
	OperatorCACertsFile     = "cacerts.pem"      // the full /cacerts response
	OperatorServerFile      = "est-server"       // the EST server URL used at commissioning
)

// Errors from the bootstrap /cacerts step.
var (
	// ErrFingerprintMismatch: the trust anchor served by the EST server is
	// not the one the operator published. Something between the device
	// and the real EST server may be impersonating it.
	ErrFingerprintMismatch = errors.New("estclient: trust anchor fingerprint does not match")

	// ErrServerNotTrusted: the EST server's own TLS certificate does not
	// verify against the trust anchor it served, so it couldn't be used
	// to authenticate the server on later connections.
	ErrServerNotTrusted = errors.New("estclient: EST server's TLS certificate does not chain to the served trust anchor")
)

// CACerts is the result of a provisional /cacerts fetch: what the EST
// server presented, before anyone has decided to trust it.
type CACerts struct {
	// Certs is the /cacerts response, in the order served.
	Certs []*x509.Certificate

	// Candidates are the self-signed CA certificates among Certs: the
	// possible trust anchors, one of which the technician must confirm.
	// Normally one; two while the operator is rolling over its root key
	// (RFC 7030 §4.1.3), when the operator publishes the fingerprint of
	// the one to confirm.
	Candidates []*x509.Certificate

	// ServerChain is the TLS certificate chain the EST server presented.
	ServerChain []*x509.Certificate

	// ServerHost is the host name (or IP) the device connected to.
	ServerHost string

	// ServerURL is the EST server base URL the device was commissioned
	// against; it is remembered for enrollment.
	ServerURL string
}

// Fingerprint returns the SHA-256 fingerprint of cert's DER encoding in the
// format `openssl x509 -fingerprint -sha256` prints (uppercase hex pairs
// separated by colons), which is what an operator publishes for
// technicians to compare.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// FingerprintsEqual compares fingerprints ignoring case, colons, spaces
// and an optional "SHA256 Fingerprint=" prefix, so a technician can paste
// openssl output or type it in groups.
func FingerprintsEqual(a, b string) bool {
	norm := func(s string) string {
		if i := strings.Index(s, "="); i >= 0 {
			s = s[i+1:]
		}
		s = strings.ToUpper(s)
		return strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	}
	na, nb := norm(a), norm(b)
	return na != "" && na == nb
}

// FetchCACertsProvisional performs EST bootstrap distribution of CA
// certificates (RFC 7030 §4.1.1) for a device that does not yet trust
// any operator CA: it connects to serverURL over TLS *without*
// authenticating the server (it has nothing to authenticate it with yet),
// and GETs /.well-known/est/cacerts.
//
// Nothing returned here is trusted. The caller must have the candidate
// anchor confirmed out of band — the technician compares
// the Fingerprint of a candidate with the one the operator published — and
// only then call Device.InstallOperatorTrust. No enrollment happens over
// this provisional connection.
//
// The connection never uses an HTTP proxy from the environment: the
// device talks to the EST server directly.
func FetchCACertsProvisional(ctx context.Context, serverURL string) (*CACerts, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("estclient: EST server URL must be https://host[:port], got %q", serverURL)
	}

	var serverChain []*x509.Certificate
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				// Provisional: the server can't be authenticated yet (RFC
				// 7030 §4.1.1). Its chain is captured for the check in
				// InstallOperatorTrust once an anchor is confirmed.
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					serverChain = cs.PeerCertificates
					return nil
				},
			},
		},
	}

	endpoint := strings.TrimRight(serverURL, "/") + "/.well-known/est/cacerts"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("estclient: GET /cacerts: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("estclient: read /cacerts response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("estclient: GET /cacerts: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/pkcs7-mime") {
		return nil, fmt.Errorf("estclient: /cacerts Content-Type %q, want application/pkcs7-mime", ct)
	}

	certs, candidates, err := parseCACertsBody(body)
	if err != nil {
		return nil, err
	}
	if len(serverChain) == 0 {
		return nil, errors.New("estclient: EST server presented no TLS certificate")
	}

	host := u.Hostname()
	return &CACerts{Certs: certs, Candidates: candidates, ServerChain: serverChain, ServerHost: host,
		ServerURL: strings.TrimRight(serverURL, "/")}, nil
}

// parseCACertsBody parses a /cacerts response body and returns the
// certificates and the candidate trust anchors: the self-signed CA
// certificates among them, one normally and two during a root rollover.
// During commissioning the body comes from an *unauthenticated* server, so
// it is fully attacker-controlled; FuzzParseCACertsBody exercises this
// path.
func parseCACertsBody(body []byte) ([]*x509.Certificate, []*x509.Certificate, error) {
	certs, err := parseCertsOnlyBody(body)
	if err != nil {
		return nil, nil, fmt.Errorf("estclient: /cacerts: %w", err)
	}

	var candidates []*x509.Certificate
	for _, c := range certs {
		if c.IsCA && isSelfSigned(c) {
			candidates = append(candidates, c)
		}
	}
	switch len(candidates) {
	case 0:
		return nil, nil, errors.New("estclient: /cacerts contains no self-signed CA certificate to use as a trust anchor")
	case 1, 2: // two: the old and new root during a rollover
	default:
		return nil, nil, fmt.Errorf("estclient: /cacerts contains %d self-signed CA certificates; at most two (a root rollover) are expected", len(candidates))
	}
	return certs, candidates, nil
}

// parseCertsOnlyBody decodes an EST certs-only response body: base64 (RFC
// 8951; line breaks allowed) wrapping a degenerate PKCS#7 SignedData.
func parseCertsOnlyBody(body []byte) ([]*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
	if err != nil {
		return nil, fmt.Errorf("base64-decode: %w", err)
	}
	return decodeCertsOnly(der)
}

func isSelfSigned(c *x509.Certificate) bool {
	return c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil
}

// InstallOperatorTrust stores a confirmed /cacerts result as the device's
// operator trust anchor, in <dir>/operator/. confirmedFingerprint is the
// fingerprint the technician confirmed (the operator's published value);
// it must match the served anchor, or nothing is stored.
//
// Before storing, the EST server's own TLS certificate (captured on the
// provisional connection) must verify against the anchor for the host the
// device connected to — the anchor is what will authenticate the server
// from now on (RFC 7030 §4.1.3), so an anchor that can't do that is
// refused rather than stored.
//
// During a root rollover the server offers two roots. The confirmed one
// is the anchor; the other is trusted as well only if the confirmed root
// vouches for it with a link certificate (as UpdateOperatorTrust requires
// later on), and is otherwise ignored.
//
// It refuses (ErrExists) to replace an installed anchor: on a real
// device that takes a RAM clear and re-commissioning.
func (m *Device) InstallOperatorTrust(cc *CACerts, confirmedFingerprint string) error {
	var confirmed *x509.Certificate
	var offered []string
	for _, c := range cc.Candidates {
		offered = append(offered, Fingerprint(c))
		if FingerprintsEqual(Fingerprint(c), confirmedFingerprint) {
			confirmed = c
		}
	}
	if confirmed == nil {
		return fmt.Errorf("%w: served %s, confirmed %s", ErrFingerprintMismatch, strings.Join(offered, " and "), confirmedFingerprint)
	}
	anchors := append([]*x509.Certificate{confirmed}, findNewAnchors(cc.Certs, []*x509.Certificate{confirmed}, m.now())...)
	if len(cc.ServerChain) == 0 {
		return errors.New("estclient: EST server presented no TLS certificate")
	}
	if err := m.checkServer(cc.ServerChain[0]); err != nil {
		return err
	}

	roots := x509.NewCertPool()
	for _, a := range anchors {
		roots.AddCert(a)
	}
	inter := x509.NewCertPool()
	for _, c := range append(append([]*x509.Certificate{}, cc.ServerChain[1:]...), cc.Certs...) {
		inter.AddCert(c)
	}
	// DNSName is checked with VerifyHostname, which also matches an IP
	// address against the certificate's IP SANs.
	if _, err := cc.ServerChain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, DNSName: cc.ServerHost,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime: m.now(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrServerNotTrusted, err)
	}

	opDir := filepath.Join(m.Dir, OperatorDir)
	if err := os.MkdirAll(opDir, 0o750); err != nil {
		return fmt.Errorf("estclient: create operator storage: %w", err)
	}
	anchorPath := filepath.Join(opDir, OperatorTrustAnchorFile)
	if _, err := os.Stat(anchorPath); err == nil {
		return fmt.Errorf("%w: operator trust anchor already installed in %s (RAM clear to re-commission)", ErrExists, m.Dir)
	}
	if err := writeNew(filepath.Join(opDir, OperatorCACertsFile), chainPEMOf(cc.Certs), 0o644); err != nil {
		return err
	}
	if cc.ServerURL != "" {
		if err := writeNew(filepath.Join(opDir, OperatorServerFile), []byte(cc.ServerURL+"\n"), 0o644); err != nil {
			return err
		}
	}
	// Written last: its presence marks the device as commissioned.
	return writeNew(anchorPath, chainPEMOf(anchors), 0o644)
}

// OperatorTrustAnchor returns the operator trust anchor confirmed at
// commissioning, or nil if the device hasn't been commissioned yet.
// OperatorTrustAnchors also includes roots adopted through a rollover.
func (m *Device) OperatorTrustAnchor() (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorTrustAnchorFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("estclient: read operator trust anchor: %w", err)
	}
	chain, err := parseChain(data)
	if err != nil {
		return nil, err
	}
	return chain[0], nil
}

// OperatorServerURL returns the EST server URL remembered at commissioning,
// or "" if none was recorded.
func (m *Device) OperatorServerURL() (string, error) {
	b, err := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorServerFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("estclient: read EST server URL: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}
