// Package revocation publishes the revocations estd records, so relying
// parties other than estd — G2S hosts, anything that trusts the operator
// CA — can see them: a signed CRL (RFC 5280) and an OCSP responder
// (RFC 6960), served over plain HTTP.
//
// Who signs depends on the CA backend:
//
//   - local backend: estd holds the CA key, so it signs the CRL itself and
//     signs OCSP responses directly as the CA (or with a delegated
//     responder, if one is configured);
//   - openssl backend: estd never holds the CA key, so the CRL comes from
//     the backend (CRLGenerator: `openssl ca -gencrl`), and OCSP is signed
//     by a delegated responder certificate the CA issued for that purpose
//     (RFC 6960 §4.2.2.2, id-kp-OCSPSigning). Without one, OCSP is off.
//
// OCSP statuses come from estd's store (store.Store); every revocation
// goes through estd, which also passes it to the backend (ca.Revoker), so
// the store and the backend's own database agree. What gets revoked, and
// when, is decided elsewhere (internal/estapi, `estd revoke`).
//
// Each Service covers one CA: its CRL lists, and its OCSP answers about,
// only certificates that CA issued. During a root key rollover estd runs
// one per root and a Publisher serves them together.
//
// HTTP endpoints (Service.Handler, Publisher.Handler):
//
//	GET  /crl                  the default CA's CRL, DER (application/pkix-crl)
//	GET  /crl/<id>             the CRL of the CA with that ID (Service.ID)
//	(OCSP endpoints answer 404 when no OCSP signer is configured)
//	POST /ocsp                 OCSP request in the body (application/ocsp-request)
//	GET  /ocsp/<base64 req>    OCSP request in the URL (RFC 6960 Appendix A.1)
//
// OCSP requests go to the service whose CA the request's CertID names.
package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/ffbarrie/est/internal/store"
)

// Service builds CRLs and OCSP responses for one CA.
type Service struct {
	caCert       *x509.Certificate
	caSigner     crypto.Signer // nil with the openssl backend
	crlGenerator CRLGenerator  // nil: sign the CRL with caSigner
	ocspCert     *x509.Certificate
	ocspSigner   crypto.Signer // nil: OCSP disabled
	ocspSigAlg   x509.SignatureAlgorithm
	store        store.Store

	crlValidity  time.Duration
	ocspValidity time.Duration
	now          func() time.Time

	crlRecheck time.Duration

	build      sync.Mutex // one CRL rebuild (store scan) at a time
	mu         sync.Mutex
	issued     map[string]bool // hex serial -> issued by this CA (it never changes)
	crlChecked time.Time       // when the store was last scanned for the CRL
	crlStale   bool            // Invalidate was called since
	crl        []byte
	crlNumber  *big.Int
	crlThis    time.Time
	crlNext    time.Time
	crlContent [32]byte // digest of the revocation set the cached CRL was built from
}

// CRLGenerator produces a CRL for a CA whose key estd doesn't hold
// (implemented by the openssl backend; see ca.CRLGenerator).
type CRLGenerator interface {
	GenerateCRL(ctx context.Context, validity time.Duration) ([]byte, error)
}

// Options configures a Service.
type Options struct {
	// CASigner is the CA's private key, when estd holds it (local
	// backend): it signs the CRL unless CRLGenerator is set, and OCSP
	// responses unless a delegated responder is set.
	CASigner crypto.Signer

	// CRLGenerator, when set, produces the CRL instead of CASigner.
	CRLGenerator CRLGenerator

	// ResponderCert and ResponderSigner configure a delegated OCSP
	// responder: a certificate issued by the CA with the id-kp-OCSPSigning
	// extended key usage, and its key. Both or neither.
	ResponderCert   *x509.Certificate
	ResponderSigner crypto.Signer

	// CRLValidity is the gap between a CRL's thisUpdate and nextUpdate.
	// A fresh CRL is built when the revocation set changes, or once half
	// of this has elapsed. Defaults to 24h.
	CRLValidity time.Duration

	// OCSPValidity is the gap between an OCSP response's thisUpdate and
	// nextUpdate. Defaults to 1h.
	OCSPValidity time.Duration

	// CRLRecheck is how long a CRL is served without looking at the store
	// again: revocations recorded by another process (estd revoke) reach
	// the CRL within this time; those of this one, which calls
	// Invalidate, at once. It bounds the store scans unauthenticated CRL
	// requests can cause to one per CRLRecheck. Defaults to 10s.
	CRLRecheck time.Duration

	// OCSPHash is the hash OCSP responses are signed with: crypto.SHA256
	// (the default, also for 0) or crypto.SHA1, which needs an RSA OCSP
	// key. SHA-1 is for relying parties that require it, such as GSA
	// EGMs (GSA Network & Security Specification v2.1 §2.6.1.10: clients
	// MUST process RSA/SHA-1 responses, SHOULD process RSA/SHA-256).
	OCSPHash crypto.Hash
}

// ErrCANotCRLSigner: the CA certificate doesn't allow CRL signing.
var ErrCANotCRLSigner = errors.New("revocation: CA certificate lacks the cRLSign key usage, so it can't sign CRLs; reissue it with keyUsage keyCertSign,cRLSign")

// CheckCA reports whether caCert can sign CRLs (RFC 5280 §4.2.1.3:
// cRLSign must be asserted). estd checks this at startup, so a CA that
// can't publish revocations is caught before any certificate goes out
// pointing at a CRL that would never be produced.
func CheckCA(caCert *x509.Certificate) error {
	if caCert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return ErrCANotCRLSigner
	}
	return nil
}

// New returns a Service for caCert. It needs a way to produce the CRL
// (opts.CRLGenerator or opts.CASigner); OCSP is signed by the delegated
// responder if configured, else by opts.CASigner, and is off if neither is
// available.
func New(caCert *x509.Certificate, st store.Store, opts Options) (*Service, error) {
	if opts.CRLValidity <= 0 {
		opts.CRLValidity = 24 * time.Hour
	}
	if opts.OCSPValidity <= 0 {
		opts.OCSPValidity = time.Hour
	}
	if opts.CRLRecheck <= 0 {
		opts.CRLRecheck = DefaultCRLRecheck
	}
	if opts.CRLGenerator == nil && opts.CASigner == nil {
		return nil, errors.New("revocation: need the CA key or a CRL generator to publish a CRL")
	}
	s := &Service{
		caCert: caCert, caSigner: opts.CASigner, crlGenerator: opts.CRLGenerator, store: st,
		crlValidity: opts.CRLValidity, ocspValidity: opts.OCSPValidity, crlRecheck: opts.CRLRecheck,
		now: time.Now,
	}
	switch {
	case (opts.ResponderCert == nil) != (opts.ResponderSigner == nil):
		return nil, errors.New("revocation: OCSP responder certificate and key must be given together")
	case opts.ResponderCert != nil:
		if err := CheckResponder(caCert, opts.ResponderCert, opts.ResponderSigner); err != nil {
			return nil, err
		}
		s.ocspCert, s.ocspSigner = opts.ResponderCert, opts.ResponderSigner
	case opts.CASigner != nil:
		s.ocspCert, s.ocspSigner = caCert, opts.CASigner
	}
	alg, err := ocspSignatureAlgorithm(s.ocspSigner, opts.OCSPHash)
	if err != nil {
		return nil, err
	}
	s.ocspSigAlg = alg
	return s, nil
}

// ocspSignatureAlgorithm picks the signature algorithm for OCSP responses
// from the signer's key type and the requested hash.
func ocspSignatureAlgorithm(signer crypto.Signer, h crypto.Hash) (x509.SignatureAlgorithm, error) {
	if h == 0 {
		h = crypto.SHA256
	}
	if h != crypto.SHA256 && h != crypto.SHA1 {
		return 0, fmt.Errorf("revocation: OCSP signature hash %v is not supported (SHA-256 or SHA-1)", h)
	}
	if signer == nil {
		return 0, nil // OCSP off
	}
	switch signer.Public().(type) {
	case *rsa.PublicKey:
		if h == crypto.SHA1 {
			return x509.SHA1WithRSA, nil
		}
		return x509.SHA256WithRSA, nil
	case *ecdsa.PublicKey:
		if h == crypto.SHA1 {
			return 0, errors.New("revocation: SHA-1 OCSP signatures need an RSA OCSP key (RSA/SHA-1 is what relying parties requiring SHA-1, such as GSA EGMs, can verify)")
		}
		return x509.ECDSAWithSHA256, nil
	default:
		if h == crypto.SHA1 {
			return 0, fmt.Errorf("revocation: SHA-1 OCSP signatures need an RSA OCSP key, not %T", signer.Public())
		}
		return 0, nil // the key type's own algorithm (Ed25519)
	}
}

// OCSPSigner returns the public key OCSP responses are signed with, or nil
// if OCSP is off.
func (s *Service) OCSPSigner() crypto.PublicKey {
	if s.ocspSigner == nil {
		return nil
	}
	return s.ocspSigner.Public()
}

// OCSPSignatureAlgorithm is what OCSP responses are signed with (0 with
// OCSP off, or the key type's only algorithm).
func (s *Service) OCSPSignatureAlgorithm() x509.SignatureAlgorithm { return s.ocspSigAlg }

// CheckResponder verifies a delegated OCSP responder (RFC 6960 §4.2.2.2):
// issued by the CA, with the id-kp-OCSPSigning extended key usage, and
// signer holding its private key.
func CheckResponder(caCert, responder *x509.Certificate, signer crypto.Signer) error {
	if err := responder.CheckSignatureFrom(caCert); err != nil {
		return fmt.Errorf("revocation: OCSP responder certificate is not issued by the CA: %w", err)
	}
	hasOCSP := false
	for _, u := range responder.ExtKeyUsage {
		if u == x509.ExtKeyUsageOCSPSigning {
			hasOCSP = true
		}
	}
	if !hasOCSP {
		return errors.New("revocation: OCSP responder certificate lacks the OCSPSigning extended key usage")
	}
	pub, ok := responder.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(signer.Public()) {
		return errors.New("revocation: OCSP responder key does not match its certificate")
	}
	return nil
}

// OCSPEnabled reports whether the service can sign OCSP responses.
func (s *Service) OCSPEnabled() bool { return s.ocspSigner != nil }

// DefaultCRLRecheck is how long a CRL is served before the store is looked
// at again (see Options.CRLRecheck).
const DefaultCRLRecheck = 10 * time.Second

// Invalidate makes the next CRL request look at the store again, for a
// revocation this process just recorded.
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.crlStale = true
	s.mu.Unlock()
}

// cachedCRL returns the cached CRL if it may be served without a store
// scan: built, not invalidated, scanned less than crlRecheck ago, and less
// than half its validity old.
func (s *Service) cachedCRL(now time.Time) ([]byte, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.crl != nil && !s.crlStale && now.Before(s.crlChecked.Add(s.crlRecheck)) && now.Before(s.crlThis.Add(s.crlValidity/2)) {
		return s.crl, s.crlNext, true
	}
	return nil, time.Time{}, false
}

// CRL returns the current DER-encoded CRL and its nextUpdate.
//
// The CRL is cached. The store is scanned at most once per crlRecheck (or
// after Invalidate), one scan at a time however many requests arrive, and
// the CRL rebuilt only when the revocation set changed or half its
// validity has passed. Each rebuild gets a strictly larger CRL number (RFC
// 5280 §5.2.3): the current Unix time, or the previous number plus one if
// that is larger, so numbers keep increasing across restarts.
func (s *Service) CRL(ctx context.Context) ([]byte, time.Time, error) {
	if der, next, ok := s.cachedCRL(s.now()); ok {
		return der, next, nil
	}
	s.build.Lock()
	defer s.build.Unlock()
	// Another request may have refreshed it while this one waited.
	if der, next, ok := s.cachedCRL(s.now()); ok {
		return der, next, nil
	}
	s.mu.Lock()
	s.crlStale = false // revocations recorded from here on invalidate again
	s.mu.Unlock()
	scanned := s.now()

	all, err := s.store.ListRevocations(ctx)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("revocation: list revocations: %w", err)
	}
	// Only this CA's certificates: a CRL speaks for its issuer alone.
	revoked := all[:0:0]
	for _, r := range all {
		mine, err := s.issuedHere(ctx, r.Serial)
		if err != nil {
			return nil, time.Time{}, err
		}
		if mine {
			revoked = append(revoked, r)
		}
	}
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].Serial.Cmp(revoked[j].Serial) < 0 })
	content := digestRevocations(revoked)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.crlChecked = scanned
	now := s.now()
	if s.crl != nil && content == s.crlContent && now.Before(s.crlThis.Add(s.crlValidity/2)) {
		return s.crl, s.crlNext, nil
	}

	if s.crlGenerator != nil {
		// The backend's CA numbers and signs the CRL itself.
		der, err := s.crlGenerator.GenerateCRL(ctx, s.crlValidity)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("revocation: generate CRL: %w", err)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("revocation: parse generated CRL: %w", err)
		}
		s.crl, s.crlNumber, s.crlThis, s.crlNext, s.crlContent = der, crl.Number, crl.ThisUpdate, crl.NextUpdate, content
		slog.Info("revocation: published CRL", "number", crl.Number, "entries", len(crl.RevokedCertificateEntries), "next_update", crl.NextUpdate)
		return der, crl.NextUpdate, nil
	}

	number := big.NewInt(now.Unix())
	if s.crlNumber != nil && number.Cmp(s.crlNumber) <= 0 {
		number = new(big.Int).Add(s.crlNumber, big.NewInt(1))
	}
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   r.Serial,
			RevocationTime: r.RevokedAt.UTC(),
			ReasonCode:     r.ReasonCode,
		})
	}
	// Encoded times have one-second precision; use exactly what's encoded.
	this := now.UTC().Truncate(time.Second)
	next := this.Add(s.crlValidity)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    number,
		ThisUpdate:                this,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}, s.caCert, s.caSigner)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("revocation: create CRL: %w", err)
	}
	s.crl, s.crlNumber, s.crlThis, s.crlNext, s.crlContent = der, number, this, next, content
	slog.Info("revocation: published CRL", "number", number, "entries", len(entries), "next_update", next)
	return der, next, nil
}

// issuedHere reports whether estd's record of serial is a certificate this
// CA issued. Revocations are recorded only for certificates estd issued,
// so a missing record means "not ours". Results are cached: a stored
// certificate's issuer never changes.
func (s *Service) issuedHere(ctx context.Context, serial *big.Int) (bool, error) {
	key := serial.Text(16)
	s.mu.Lock()
	mine, ok := s.issued[key]
	s.mu.Unlock()
	if ok {
		return mine, nil
	}
	cert, err := s.store.GetCertificate(ctx, serial)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("revocation: look up %x: %w", serial, err)
	}
	mine = cert.CheckSignatureFrom(s.caCert) == nil
	s.mu.Lock()
	if s.issued == nil {
		s.issued = map[string]bool{}
	}
	s.issued[key] = mine
	s.mu.Unlock()
	return mine, nil
}

// ID identifies this service's CA in the /crl/<id> path: the first 8 bytes
// of the SHA-256 of its public key, in hex. Stable for the CA's lifetime.
func (s *Service) ID() string { return CAID(s.caCert) }

// CAID is the ID a Service for caCert has (see Service.ID), so estd can
// put the CRL URL in certificates before the service exists.
func CAID(caCert *x509.Certificate) string {
	sum := sha256.Sum256(caCert.RawSubjectPublicKeyInfo)
	return fmt.Sprintf("%x", sum[:8])
}

func digestRevocations(revoked []store.RevokedCertificate) [32]byte {
	h := sha256.New()
	for _, r := range revoked {
		fmt.Fprintf(h, "%x|%d|%d\n", r.Serial, r.RevokedAt.UnixNano(), r.ReasonCode)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// OCSPResponse answers a DER-encoded OCSP request. Malformed requests get
// a malformedRequest response and requests about another CA's
// certificates get unauthorized (both unsigned, per RFC 6960 §2.3).
// Otherwise the signed response says:
//
//   - revoked, with time and reason, for a certificate estd revoked;
//   - good, for a certificate estd issued and has not revoked;
//   - unknown, for a serial estd has no record of (e.g. a certificate the
//     operator CA issued outside estd).
//
// A nonce in the request is echoed in the signed response (RFC 6960
// §4.4.1); a malformed one, or one longer than 32 octets, makes the request
// malformed (RFC 8954 §2.1).
func (s *Service) OCSPResponse(ctx context.Context, reqDER []byte) ([]byte, error) {
	req, err := ocsp.ParseRequest(reqDER)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	nonce, err := requestNonce(reqDER)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	if !s.issuedBy(req) {
		return ocsp.UnauthorizedErrorResponse, nil
	}

	now := s.now().UTC().Truncate(time.Second)
	tmpl := ocsp.Response{
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   now.Add(s.ocspValidity),
		IssuerHash:   req.HashAlgorithm,
		Status:       ocsp.Unknown,
	}
	rev, err := s.store.Revocation(ctx, req.SerialNumber)
	if err != nil {
		return nil, fmt.Errorf("revocation: look up %x: %w", req.SerialNumber, err)
	}
	if rev != nil {
		// A serial revoked under another CA says nothing about this one's.
		mine, err := s.issuedHere(ctx, req.SerialNumber)
		if err != nil {
			return nil, err
		}
		if !mine {
			rev = nil
		}
	}
	switch {
	case rev != nil:
		tmpl.Status = ocsp.Revoked
		tmpl.RevokedAt = rev.RevokedAt.UTC()
		tmpl.RevocationReason = rev.ReasonCode
	default:
		cert, err := s.store.GetCertificate(ctx, req.SerialNumber)
		switch {
		case errors.Is(err, store.ErrNotFound):
			// unknown
		case err != nil:
			return nil, fmt.Errorf("revocation: look up %x: %w", req.SerialNumber, err)
		case cert.CheckSignatureFrom(s.caCert) == nil:
			tmpl.Status = ocsp.Good
		}
	}
	if s.ocspSigner == nil {
		return nil, errors.New("revocation: OCSP is not enabled")
	}
	if !s.ocspCert.Equal(s.caCert) {
		// A delegated responder's certificate must travel in the response
		// (RFC 6960 §4.2.2.2): relying parties check it was issued by the
		// CA for OCSP signing, then verify the signature with it.
		tmpl.Certificate = s.ocspCert
	}
	tmpl.SignatureAlgorithm = s.ocspSigAlg
	der, err := ocsp.CreateResponse(s.caCert, s.ocspCert, tmpl, s.ocspSigner)
	if err != nil {
		return nil, fmt.Errorf("revocation: create OCSP response: %w", err)
	}
	if nonce != nil {
		if der, err = addResponseNonce(der, nonce, s.ocspSigner, s.ocspSigAlg); err != nil {
			return nil, fmt.Errorf("revocation: OCSP nonce: %w", err)
		}
	}
	return der, nil
}

// issuedBy reports whether an OCSP request's CertID names this CA: the
// issuer name and key hashes, computed with the request's own hash
// algorithm, must match.
func (s *Service) issuedBy(req *ocsp.Request) bool {
	if !req.HashAlgorithm.Available() {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(s.caCert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false
	}
	h := req.HashAlgorithm.New()
	h.Write(s.caCert.RawSubject)
	nameHash := h.Sum(nil)
	h.Reset()
	h.Write(spki.PublicKey.RightAlign())
	keyHash := h.Sum(nil)
	return bytes.Equal(nameHash, req.IssuerNameHash) && bytes.Equal(keyHash, req.IssuerKeyHash)
}

// Handler serves the CRL and OCSP endpoints for this CA alone.
func (s *Service) Handler() http.Handler { return NewPublisher(s).Handler() }

// Publisher serves the CRLs and OCSP responses of several CAs from one
// listener: during a root key rollover, the old root's and the new one's.
type Publisher struct {
	crlDefault *Service
	services   []*Service
}

// Invalidate makes every service look at the store on its next CRL
// request (see Service.Invalidate).
func (p *Publisher) Invalidate() {
	for _, s := range p.services {
		s.Invalidate()
	}
}

// Services returns every CA's service, the /crl default first.
func (p *Publisher) Services() []*Service { return slices.Clone(p.services) }

// NewPublisher serves crlDefault's CRL at /crl and every service's CRL at
// /crl/<id>; OCSP requests go to the service their CertID names.
func NewPublisher(crlDefault *Service, others ...*Service) *Publisher {
	p := &Publisher{crlDefault: crlDefault, services: []*Service{crlDefault}}
	for _, o := range others {
		if o != nil && o != crlDefault {
			p.services = append(p.services, o)
		}
	}
	return p
}

// OCSPEnabled reports whether any service can sign OCSP responses.
func (p *Publisher) OCSPEnabled() bool {
	for _, s := range p.services {
		if s.OCSPEnabled() {
			return true
		}
	}
	return false
}

// OCSPResponse answers reqDER with the service whose CA the request names,
// or unauthorized if none does (or that one can't sign OCSP).
func (p *Publisher) OCSPResponse(ctx context.Context, reqDER []byte) ([]byte, error) {
	req, err := ocsp.ParseRequest(reqDER)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	for _, s := range p.services {
		if s.issuedBy(req) {
			if !s.OCSPEnabled() {
				return ocsp.UnauthorizedErrorResponse, nil
			}
			return s.OCSPResponse(ctx, reqDER)
		}
	}
	return ocsp.UnauthorizedErrorResponse, nil
}

// Handler serves the CRL and OCSP endpoints. It routes by hand rather than
// with http.ServeMux, whose path cleaning would redirect a GET OCSP request
// whose base64 contains "//".
func (p *Publisher) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		isCRL := path == "/crl" || strings.HasPrefix(path, "/crl/")
		isOCSP := path == "/ocsp" || strings.HasPrefix(path, "/ocsp/")
		readCRL := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case isCRL && readCRL:
			s := p.crlDefault
			if id, ok := strings.CutPrefix(path, "/crl/"); ok {
				s = nil
				for _, c := range p.services {
					if c.ID() == id {
						s = c
					}
				}
				if s == nil {
					http.NotFound(w, r)
					return
				}
			}
			s.handleCRL(w, r)
		case isOCSP && !p.OCSPEnabled():
			http.Error(w, "OCSP is not enabled", http.StatusNotFound)
		case path == "/ocsp" && r.Method == http.MethodPost:
			p.handleOCSPPost(w, r)
		case strings.HasPrefix(path, "/ocsp/") && r.Method == http.MethodGet:
			p.handleOCSPGet(w, r)
		case isCRL || isOCSP:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			http.NotFound(w, r)
		}
	})
}

func (s *Service) handleCRL(w http.ResponseWriter, r *http.Request) {
	der, next, err := s.CRL(r.Context())
	if err != nil {
		slog.Error("revocation: CRL", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	if maxAge := int(time.Until(next).Seconds()); maxAge > 0 {
		w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d, public, no-transform, must-revalidate", maxAge))
	}
	w.Write(der)
}

func (p *Publisher) handleOCSPPost(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "application/ocsp-request" {
		http.Error(w, "Content-Type must be application/ocsp-request", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	p.writeOCSP(w, r, body)
}

func (p *Publisher) handleOCSPGet(w http.ResponseWriter, r *http.Request) {
	// The request is base64 (standard alphabet) and URL-encoded; some
	// clients also leave '+' and '/' unescaped, which the path keeps.
	raw := strings.TrimPrefix(r.URL.EscapedPath(), "/ocsp/")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(ocsp.MalformedRequestErrorResponse)
		return
	}
	der, err := base64.StdEncoding.DecodeString(decoded)
	if err != nil {
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(ocsp.MalformedRequestErrorResponse)
		return
	}
	p.writeOCSP(w, r, der)
}

func (p *Publisher) writeOCSP(w http.ResponseWriter, r *http.Request, reqDER []byte) {
	resp, err := p.OCSPResponse(r.Context(), reqDER)
	if err != nil {
		slog.Error("revocation: OCSP", "err", err)
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(ocsp.InternalErrorErrorResponse)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Write(resp)
}
