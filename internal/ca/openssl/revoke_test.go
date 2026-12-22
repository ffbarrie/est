package openssl

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func issueTestCert(t *testing.T, c *CA, cn string) *x509.Certificate {
	t.Helper()
	cert, err := c.IssueCertificate(context.Background(), genCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}))
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	return cert
}

func TestRevokeAndGenerateCRL(t *testing.T) {
	c := newTestCA(t)
	ctx := context.Background()
	keep := issueTestCert(t, c, "keep")
	gone := issueTestCert(t, c, "gone")
	stolen := issueTestCert(t, c, "stolen")

	der, err := c.GenerateCRL(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCRL (empty): %v", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 || crl.NextUpdate.Sub(crl.ThisUpdate) != 24*time.Hour {
		t.Errorf("empty CRL: %d entries, validity %v", len(crl.RevokedCertificateEntries), crl.NextUpdate.Sub(crl.ThisUpdate))
	}
	firstNumber := crl.Number

	if err := c.RevokeCertificate(ctx, gone, 4); err != nil {
		t.Fatalf("RevokeCertificate(superseded): %v", err)
	}
	if err := c.RevokeCertificate(ctx, stolen, 1); err != nil {
		t.Fatalf("RevokeCertificate(keyCompromise): %v", err)
	}
	// Idempotent: revoking again is fine.
	if err := c.RevokeCertificate(ctx, gone, 4); err != nil {
		t.Errorf("second RevokeCertificate: %v", err)
	}

	der, err = c.GenerateCRL(ctx, 90*time.Minute) // rounds up to whole hours
	if err != nil {
		t.Fatalf("GenerateCRL: %v", err)
	}
	crl, err = x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	if err := crl.CheckSignatureFrom(c.caCert); err != nil {
		t.Errorf("CRL signature: %v", err)
	}
	if crl.Number.Cmp(firstNumber) <= 0 {
		t.Errorf("CRL number %v not > %v", crl.Number, firstNumber)
	}
	if crl.NextUpdate.Sub(crl.ThisUpdate) != 2*time.Hour {
		t.Errorf("validity %v, want 2h", crl.NextUpdate.Sub(crl.ThisUpdate))
	}
	reasons := map[string]int{}
	for _, e := range crl.RevokedCertificateEntries {
		reasons[e.SerialNumber.Text(16)] = e.ReasonCode
	}
	if len(reasons) != 2 || reasons[gone.SerialNumber.Text(16)] != 4 || reasons[stolen.SerialNumber.Text(16)] != 1 {
		t.Errorf("CRL entries = %v", reasons)
	}
	if _, listed := reasons[keep.SerialNumber.Text(16)]; listed {
		t.Error("unrevoked certificate on the CRL")
	}

	// openssl's own database agrees.
	index, _ := os.ReadFile(filepath.Join(filepath.Dir(c.configFile), "index.txt"))
	if bytes.Count(index, []byte("\nR\t"))+bytes.Count(index[:1], []byte("R")) != 2 {
		t.Errorf("index.txt:\n%s", index)
	}
}

// TestRevokeCertificate_ForeignCertSkipped: a certificate another CA issued
// is not recorded in this CA's database (openssl would record it, and put
// it on this CA's CRL).
func TestRevokeCertificate_ForeignCertSkipped(t *testing.T) {
	c, other := newTestCA(t), newTestCA(t)
	foreign := issueTestCert(t, other, "elsewhere")
	if err := c.RevokeCertificate(context.Background(), foreign, 4); err != nil {
		t.Fatalf("foreign certificate: %v", err)
	}
	der, err := c.GenerateCRL(context.Background(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crl, _ := x509.ParseRevocationList(der)
	if len(crl.RevokedCertificateEntries) != 0 {
		t.Fatalf("foreign certificate on this CA's CRL: %d entries", len(crl.RevokedCertificateEntries))
	}
	if index, _ := os.ReadFile(filepath.Join(filepath.Dir(c.configFile), "index.txt")); bytes.Contains(index, []byte("elsewhere")) {
		t.Fatalf("foreign certificate in index.txt:\n%s", index)
	}
}

func TestRevokeCertificate_Errors(t *testing.T) {
	c := newTestCA(t)
	cert := issueTestCert(t, c, "x")
	if err := c.RevokeCertificate(context.Background(), cert, 99); err == nil {
		t.Error("unknown reason code: expected error")
	}
	broken := NewCA(c.opensslPath, filepath.Join(t.TempDir(), "missing.cnf"), c.caCert, c.extensionsSection)
	if err := broken.RevokeCertificate(context.Background(), cert, 0); err == nil {
		t.Error("missing openssl.cnf: expected error")
	}
	if _, err := broken.GenerateCRL(context.Background(), time.Hour); err == nil {
		t.Error("GenerateCRL with missing openssl.cnf: expected error")
	}
}

// TestRevoke_ConcurrentWithIssue: revocations and issuance interleave
// safely on one CA directory (index.txt is rewritten by both).
func TestRevoke_ConcurrentWithIssue(t *testing.T) {
	c := newTestCA(t)
	ctx := context.Background()
	var toRevoke []*x509.Certificate
	for i := 0; i < 4; i++ {
		toRevoke = append(toRevoke, issueTestCert(t, c, "r"))
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for _, cert := range toRevoke {
		wg.Add(2)
		go func(cert *x509.Certificate) {
			defer wg.Done()
			errs <- c.RevokeCertificate(ctx, cert, 5)
		}(cert)
		go func() {
			defer wg.Done()
			_, err := c.IssueCertificate(ctx, genCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "n"}}))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent op: %v", err)
		}
	}
	der, err := c.GenerateCRL(ctx, time.Hour)
	if err != nil {
		t.Fatalf("GenerateCRL: %v", err)
	}
	if crl, _ := x509.ParseRevocationList(der); len(crl.RevokedCertificateEntries) != 4 {
		t.Errorf("CRL has %d entries, want 4", len(crl.RevokedCertificateEntries))
	}
}
