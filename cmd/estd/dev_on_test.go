//go:build estddev

package main

import (
	"context"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ffbarrie/est/internal/ca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/store"
)

type otherCA struct{}

func (otherCA) CACertificates(context.Context) ([]*x509.Certificate, error) { return nil, nil }
func (otherCA) IssueCertificate(context.Context, *x509.CertificateRequest) (*x509.Certificate, error) {
	return nil, nil
}

func TestSetupDev(t *testing.T) {
	if !devBuild {
		t.Fatal("devBuild false in the development build")
	}
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := &estapi.Server{Store: st, CA: &ca.LocalCA{}}
	mux := http.NewServeMux()
	setupDev(srv, mux)
	if srv.Faults == nil {
		t.Fatal("no fault injector")
	}
	for _, p := range []string{"/dev/faults", "/dev/devices"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 200 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	// Without an observation listener: faults on, nothing to manage them.
	srv2 := &estapi.Server{}
	setupDev(srv2, nil)
	if srv2.Faults == nil {
		t.Error("no fault injector without observe")
	}
}

func TestNewResetter(t *testing.T) {
	st, _ := store.NewFileStore(t.TempDir())
	ossl := opensslca.NewCA("openssl", "/nonexistent/openssl.cnf", nil, "x")
	for name, c := range map[string]struct {
		srv        *estapi.Server
		ca, unsupp bool
	}{
		"local":    {&estapi.Server{Store: st, CA: &ca.LocalCA{}}, false, false},
		"openssl":  {&estapi.Server{Store: st, CA: ossl}, true, false},
		"rollover": {&estapi.Server{Store: st, CA: &rolloverOpenSSL{CA: ossl, old: ossl}}, true, false},
		"other":    {&estapi.Server{Store: st, CA: otherCA{}}, false, true},
		"no store": {&estapi.Server{CA: &ca.LocalCA{}}, false, true},
	} {
		r := newResetter(c.srv)
		if (r.CA != nil) != c.ca || (r.Unsupported != "") != c.unsupp {
			t.Errorf("%s: CA %v, unsupported %q", name, r.CA, r.Unsupported)
		}
	}
	// After a rollover cutover, both openssl CAs forget.
	var cas []*opensslca.CA
	for _, serial := range []string{"0A", "0B"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "index.txt"), []byte("V\t271221000000Z\t\t"+serial+"\tunknown\t/CN=x\n"), 0o600)
		cnf := filepath.Join(dir, "openssl.cnf")
		os.WriteFile(cnf, []byte("[ca]\ndefault_ca = c\n[c]\ndir = "+dir+"\ndatabase = $dir/index.txt\n"), 0o600)
		cas = append(cas, opensslca.NewCA("openssl", cnf, nil, "x"))
	}
	ro := &rolloverOpenSSL{CA: cas[0], old: cas[1]}
	if n, err := ro.ForgetCertificates(context.Background(), []*big.Int{big.NewInt(10), big.NewInt(11)}); n != 2 || err != nil {
		t.Errorf("rollover forget: %d %v", n, err)
	}
	// Changed calls OnRevoke as it is at reset time.
	srv := &estapi.Server{Store: st, CA: &ca.LocalCA{}}
	r := newResetter(srv)
	called := false
	srv.OnRevoke = func() { called = true }
	r.Changed()
	if !called {
		t.Error("OnRevoke set after setup isn't called")
	}
}
