package estapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/devices"
	"github.com/ffbarrie/est/internal/observe"
)

// writeVendorCRL writes acme's CRL file, revoking serials.
func writeVendorCRL(t *testing.T, path string, ca testCA, number int64, serials ...*big.Int) {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}
	for _, s := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: time.Now(), ReasonCode: 1})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().Add(time.Duration(number) * time.Second)
	_ = os.Chtimes(tmp, mt, mt)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// crlRegistry answers lookups from the fixture's registry and CRL checks
// from a registry with acme's CRL file, attached once the fixture exists.
type crlRegistry struct {
	devices.Registry
	crl *devices.FileRegistry
}

func (c *crlRegistry) HasFactoryCRL(vendorID string) bool { return c.crl.HasFactoryCRL(vendorID) }

func (c *crlRegistry) CheckFactoryChains(ctx context.Context, vendorID string, chains [][]*x509.Certificate) (*devices.FactoryRevocation, error) {
	return c.crl.CheckFactoryChains(ctx, vendorID, chains)
}

func TestBootstrap_FactoryCRL(t *testing.T) {
	crlPath := filepath.Join(t.TempDir(), "acme-crl.pem")
	wrapped := &crlRegistry{}
	hub := observe.NewHub(1000)
	f := newVendorTestServerFull(t, true, nil, nil, func(s *Server) {
		wrapped.Registry = s.Devices
		s.Devices = wrapped
		s.Observe = hub
	})
	crlStep := func() string {
		_, steps, _ := lastRequest(t, hub)
		for _, s := range steps {
			if strings.HasPrefix(s, "factory CRL:") {
				return s
			}
		}
		return ""
	}
	writeVendorCRL(t, crlPath, f.acme, 1)
	reg, err := devices.NewFileRegistry(map[string]devices.Source{
		"acme": {Path: f.acmeMeta, Profile: devices.ProfileGSAG2S, ManufacturerID: "ACM",
			Anchors: []*x509.Certificate{f.acme.cert}, CRLPath: crlPath},
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapped.crl = reg

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	cert1, key1 := f.acme.issueFactoryCert(t, "AG-000123")
	cert2, key2 := f.acme.issueFactoryCert(t, "AG-000124")

	// AG-000123 enrolls while nothing is revoked.
	csr, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert1, key1, csr); status != http.StatusOK {
		t.Fatalf("before revocation: %d", status)
	}
	if s := crlStep(); s != "factory CRL:ok" {
		t.Errorf("trace before revocation: %q", s)
	}

	// The vendor revokes both factory certificates.
	writeVendorCRL(t, crlPath, f.acme, 2, cert1.SerialNumber, cert2.SerialNumber)
	csr2, _ := egmCSR(t, "AG-000124")
	status, _, body := f.postRaw(t, cert2, key2, csr2)
	if status != http.StatusForbidden || !strings.Contains(body, "factory certificate was revoked by the vendor") {
		t.Errorf("revoked, never enrolled: %d %q", status, body)
	}
	if s := crlStep(); s != "factory CRL:fail" {
		t.Errorf("trace after revocation: %q", s)
	}
	if ids, _ := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000124"); len(ids) != 0 {
		t.Error("a certificate was issued with a revoked factory certificate")
	}

	// AG-000123 (already enrolled) can't bootstrap again; the log names it
	// and its operational certificate, which is not revoked.
	csr, _ = egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert1, key1, csr); status != http.StatusForbidden {
		t.Errorf("revoked, re-bootstrap: %d", status)
	}
	out := logs.String()
	if !strings.Contains(out, "factory certificate revoked by the vendor") || !strings.Contains(out, "device_serial=AG-000123") ||
		!strings.Contains(out, "operational_certificates=1") || !strings.Contains(out, "estd revoke -device acme/AG-000123") {
		t.Errorf("log:\n%s", out)
	}
	ids, _ := f.store.CertificatesForDevice(context.Background(), "acme", "AG-000123")
	if len(ids) != 1 {
		t.Fatalf("AG-000123 certificates: %d", len(ids))
	}
	if rev, _ := f.store.Revocation(context.Background(), ids[0]); rev != nil {
		t.Error("the operational certificate was revoked automatically")
	}
}

// errChecker is a registry whose CRL check fails.
type errChecker struct{ devices.Registry }

func (errChecker) HasFactoryCRL(string) bool { return true }

func (errChecker) CheckFactoryChains(context.Context, string, [][]*x509.Certificate) (*devices.FactoryRevocation, error) {
	return nil, errors.New("boom")
}

func TestBootstrap_FactoryCRLCheckError(t *testing.T) {
	f := newVendorTestServerFull(t, true, nil, nil, func(s *Server) { s.Devices = errChecker{s.Devices} })
	cert, key := f.acme.issueFactoryCert(t, "AG-000123")
	csr, _ := egmCSR(t, "AG-000123")
	if status, _ := f.post(t, "simpleenroll", cert, key, csr); status != http.StatusInternalServerError {
		t.Errorf("checker error: %d, want 500", status)
	}
}
