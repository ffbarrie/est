//go:build estddev

package openssl

import (
	"context"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestForgetCertificates: a forgotten certificate leaves index.txt,
// newcerts/ and the next CRL; the others stay, and openssl keeps working.
func TestForgetCertificates(t *testing.T) {
	c := newTestCA(t)
	ctx := context.Background()
	// Serials with letters, to check the upper-case newcerts names.
	if err := os.WriteFile(filepath.Join(filepath.Dir(c.configFile), "serial"), []byte("ABCD00\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	keep := issueTestCert(t, c, "keep")
	gone := issueTestCert(t, c, "gone")
	goneRevoked := issueTestCert(t, c, "gone revoked")
	keepRevoked := issueTestCert(t, c, "keep revoked")
	for _, cert := range []*x509.Certificate{goneRevoked, keepRevoked} {
		if err := c.RevokeCertificate(ctx, cert, 4); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Dir(c.configFile)
	pem := func(cert *x509.Certificate) string {
		return filepath.Join(dir, "newcerts", strings.ToUpper(cert.SerialNumber.Text(16))+".pem")
	}
	for _, cert := range []*x509.Certificate{keep, gone} {
		if _, err := os.Stat(pem(cert)); err != nil {
			t.Fatalf("openssl's copy isn't where expected: %v", err)
		}
	}

	n, err := c.ForgetCertificates(ctx, []*big.Int{gone.SerialNumber, goneRevoked.SerialNumber, big.NewInt(0xdead)})
	if err != nil || n != 2 {
		t.Fatalf("ForgetCertificates: %d, %v", n, err)
	}
	index, _ := os.ReadFile(filepath.Join(dir, "index.txt"))
	if strings.Count(string(index), "\n") != 2 || strings.Contains(string(index), "/CN=gone") ||
		!strings.Contains(string(index), "/CN=keep\n") || !strings.Contains(string(index), "/CN=keep revoked") {
		t.Errorf("index.txt after:\n%s", index)
	}
	if _, err := os.Stat(pem(gone)); !os.IsNotExist(err) {
		t.Errorf("newcerts copy of a forgotten certificate: %v", err)
	}
	if _, err := os.Stat(pem(keep)); err != nil {
		t.Errorf("newcerts copy of a kept certificate: %v", err)
	}

	der, err := c.GenerateCRL(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(keepRevoked.SerialNumber) != 0 {
		t.Errorf("CRL after forgetting: %d entries", len(crl.RevokedCertificateEntries))
	}
	// openssl still issues and revokes with the edited database.
	again := issueTestCert(t, c, "gone")
	if err := c.RevokeCertificate(ctx, again, 4); err != nil {
		t.Errorf("revoke after forgetting: %v", err)
	}
	// Nothing to forget: no change, no error.
	if n, err := c.ForgetCertificates(ctx, []*big.Int{big.NewInt(1)}); n != 0 || err != nil {
		t.Errorf("unknown serial: %d, %v", n, err)
	}
	if n, err := c.ForgetCertificates(ctx, nil); n != 0 || err != nil {
		t.Errorf("no serials: %d, %v", n, err)
	}
}

func TestFilterIndex(t *testing.T) {
	in := "V\t271221000000Z\t\t1000\tunknown\t/CN=a\n" +
		"R\t271221000000Z\t261221000000Z,superseded\t00AB\tunknown\t/CN=b\n" +
		"V\t271221000000Z\t\t1002\tunknown\t/CN=c\n" +
		"not an index line\n"
	out, n, err := filterIndex([]byte(in), map[string]bool{"ab": true, "1002": true})
	if err != nil || n != 2 || string(out) != "V\t271221000000Z\t\t1000\tunknown\t/CN=a\nnot an index line\n" {
		t.Errorf("filterIndex: %d %v %q", n, err, out)
	}
}

func TestCAPaths(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "openssl.cnf")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, err := caPaths(write("# comment\n[ ca ]\ndefault_ca = my_ca # trailing\n\n[my_ca]\ndir = /ca\ndatabase = $dir/index.txt\nnew_certs_dir = ${dir}/new\n"))
	if err != nil || p.database != "/ca/index.txt" || p.newCerts != "/ca/new" {
		t.Errorf("$dir: %+v %v", p, err)
	}
	p, err = caPaths(write("[ca]\ndefault_ca = x\n[x]\ndatabase = db/index.txt\n"))
	if err != nil || p.database != filepath.Join(dir, "db/index.txt") || p.newCerts != "" {
		t.Errorf("relative: %+v %v", p, err)
	}
	for name, c := range map[string]struct{ cnf, want string }{
		"no default_ca": {"database = /i\n[x]\ndatabase = /i\n", "default_ca"},
		"no section":    {"[ca]\ndefault_ca = x\n", "default_ca"},
		"no database":   {"[ca]\ndefault_ca = x\n[x]\ndir = /ca\n", "no database"},
		"other var":     {"[ca]\ndefault_ca = x\n[x]\ndatabase = $ENV::HOME/i\n", "only $dir"},
	} {
		if _, err := caPaths(write(c.cnf)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := caPaths(filepath.Join(dir, "missing.cnf")); err == nil {
		t.Error("missing file accepted")
	}
}
