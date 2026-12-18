// Package revocation publishes the revocations estd records, so relying
// parties other than estd — G2S hosts, anything that trusts the operator
// CA — can see them: a signed CRL (RFC 5280) and an OCSP responder
// (RFC 6960), served over plain HTTP.
//
// It works with the local CA backend, where estd holds the CA key and so
// signs CRLs and OCSP responses itself ("direct" signing: the CA is also
// the OCSP responder). The revocation records come from store.Store; what
// gets revoked, and when, is decided elsewhere (see internal/estapi).
//
// HTTP endpoints (Service.Handler):
//
//	GET  /crl                  the current CRL, DER (application/pkix-crl)
//	POST /ocsp                 OCSP request in the body (application/ocsp-request)
//	GET  /ocsp/<base64 req>    OCSP request in the URL (RFC 6960 Appendix A.1)
package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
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
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/ffbarrie/est/internal/store"
)

// Service builds CRLs and OCSP responses for one CA.
type Service struct {
	caCert *x509.Certificate
	signer crypto.Signer
	store  store.Store

	crlValidity  time.Duration
	ocspValidity time.Duration
	now          func() time.Time

	mu         sync.Mutex
	crl        []byte
	crlNumber  *big.Int
	crlThis    time.Time
	crlNext    time.Time
	crlContent [32]byte // digest of the revocation set the cached CRL was built from
}

// Options configures a Service.
type Options struct {
	// CRLValidity is the gap between a CRL's thisUpdate and nextUpdate.
	// A fresh CRL is built when the revocation set changes, or once half
	// of this has elapsed. Defaults to 24h.
	CRLValidity time.Duration

	// OCSPValidity is the gap between an OCSP response's thisUpdate and
	// nextUpdate. Defaults to 1h.
	OCSPValidity time.Duration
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

// New returns a Service that signs with the CA's own key.
func New(caCert *x509.Certificate, signer crypto.Signer, st store.Store, opts Options) *Service {
	if opts.CRLValidity <= 0 {
		opts.CRLValidity = 24 * time.Hour
	}
	if opts.OCSPValidity <= 0 {
		opts.OCSPValidity = time.Hour
	}
	return &Service{
		caCert: caCert, signer: signer, store: st,
		crlValidity: opts.CRLValidity, ocspValidity: opts.OCSPValidity,
		now: time.Now,
	}
}

// CRL returns the current DER-encoded CRL and its nextUpdate.
//
// The CRL is cached and rebuilt only when the revocation set changes or
// half its validity has passed. Each rebuild gets a strictly larger CRL
// number (RFC 5280 §5.2.3): the current Unix time, or the previous number
// plus one if that is larger, so numbers keep increasing across restarts.
func (s *Service) CRL(ctx context.Context) ([]byte, time.Time, error) {
	revoked, err := s.store.ListRevocations(ctx)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("revocation: list revocations: %w", err)
	}
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].Serial.Cmp(revoked[j].Serial) < 0 })
	content := digestRevocations(revoked)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.crl != nil && content == s.crlContent && now.Before(s.crlThis.Add(s.crlValidity/2)) {
		return s.crl, s.crlNext, nil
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
	}, s.caCert, s.signer)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("revocation: create CRL: %w", err)
	}
	s.crl, s.crlNumber, s.crlThis, s.crlNext, s.crlContent = der, number, this, next, content
	slog.Info("revocation: published CRL", "number", number, "entries", len(entries), "next_update", next)
	return der, next, nil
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
func (s *Service) OCSPResponse(ctx context.Context, reqDER []byte) ([]byte, error) {
	req, err := ocsp.ParseRequest(reqDER)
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
	der, err := ocsp.CreateResponse(s.caCert, s.caCert, tmpl, s.signer)
	if err != nil {
		return nil, fmt.Errorf("revocation: create OCSP response: %w", err)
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

// Handler serves the CRL and OCSP endpoints. It routes by hand rather than
// with http.ServeMux, whose path cleaning would redirect a GET OCSP request
// whose base64 contains "//".
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		switch {
		case path == "/crl" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.handleCRL(w, r)
		case path == "/ocsp" && r.Method == http.MethodPost:
			s.handleOCSPPost(w, r)
		case strings.HasPrefix(path, "/ocsp/") && r.Method == http.MethodGet:
			s.handleOCSPGet(w, r)
		case path == "/crl" || path == "/ocsp" || strings.HasPrefix(path, "/ocsp/"):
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

func (s *Service) handleOCSPPost(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "application/ocsp-request" {
		http.Error(w, "Content-Type must be application/ocsp-request", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.writeOCSP(w, r, body)
}

func (s *Service) handleOCSPGet(w http.ResponseWriter, r *http.Request) {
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
	s.writeOCSP(w, r, der)
}

func (s *Service) writeOCSP(w http.ResponseWriter, r *http.Request, reqDER []byte) {
	resp, err := s.OCSPResponse(r.Context(), reqDER)
	if err != nil {
		slog.Error("revocation: OCSP", "err", err)
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(ocsp.InternalErrorErrorResponse)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Write(resp)
}
