package estapi

import (
	"context"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/ca"
)

// slowCA never answers until its context ends.
type slowCA struct{ ca.CABackend }

func (c *slowCA) IssueCertificate(ctx context.Context, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// timeoutErr is a backend's own client timeout (net.Error), as EJBCA's
// HTTP client reports one.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "Client.Timeout exceeded" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type clientTimeoutCA struct{ ca.CABackend }

func (clientTimeoutCA) IssueCertificate(context.Context, *x509.CertificateRequest) (*x509.Certificate, error) {
	return nil, timeoutErr{}
}

// TestCATimeout: a CA backend that doesn't answer in time gets the client a
// 503 with Retry-After (RFC 7030 §4.2.3), promptly, and nothing is stored.
func TestCATimeout(t *testing.T) {
	for name, wrap := range map[string]func(ca.CABackend) ca.CABackend{
		"deadline":       func(b ca.CABackend) ca.CABackend { return &slowCA{CABackend: b} },
		"client timeout": func(b ca.CABackend) ca.CABackend { return clientTimeoutCA{b} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newVendorTestServerFull(t, true, nil, wrap, func(s *Server) { s.CATimeout = 50 * time.Millisecond })
			factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
			csr, _ := egmCSR(t, "AG-000123")
			start := time.Now()
			resp, err := clientFor(t, f.ts, factoryCert, factoryKey).Post(f.ts.URL+"/.well-known/est/simpleenroll", contentTypePKCS10, newBase64Reader(csr))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
				t.Errorf("status %d, Retry-After %q; want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			if prior, err := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000123"); err != nil || len(prior) != 0 {
				t.Errorf("stored after a timeout: %v %v", prior, err)
			}
		})
	}
}

func TestCATimeout_Default(t *testing.T) {
	if (&Server{}).caTimeout() != DefaultCATimeout || (&Server{CATimeout: time.Second}).caTimeout() != time.Second {
		t.Error("caTimeout")
	}
}
