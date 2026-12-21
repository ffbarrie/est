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
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/ca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/devclock"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/faults"
	"github.com/ffbarrie/est/internal/observe"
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
	for _, p := range []string{"/dev/faults", "/dev/devices", "/dev/clock"} {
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

func TestUseClock(t *testing.T) {
	clock := &devclock.Clock{}
	clock.Set(400 * 24 * time.Hour)
	local := &ca.LocalCA{}
	srv := &estapi.Server{CA: local}
	if err := useClock(srv, clock); err != nil || local.Now == nil || srv.Clock == nil {
		t.Fatalf("local: %v", err)
	}
	if d := srv.Now().Sub(time.Now()); d < 399*24*time.Hour {
		t.Errorf("server clock: %v ahead", d)
	}
	dir := t.TempDir()
	cnf := filepath.Join(dir, "openssl.cnf")
	os.WriteFile(cnf, []byte("[ca]\ndefault_ca = c\n[c]\ndatabase = index.txt\ndefault_days = 10\n"), 0o600)
	ossl := opensslca.NewCA("openssl", cnf, nil, "x")
	if err := useClock(&estapi.Server{CA: ossl}, clock); err != nil || ossl.Dates == nil {
		t.Fatalf("openssl: %v", err)
	}
	if from, until := ossl.Dates(); until.Sub(from) != 10*24*time.Hour || from.Sub(time.Now()) < 399*24*time.Hour {
		t.Errorf("openssl dates: %v to %v", from, until)
	}
	newer := opensslca.NewCA("openssl", cnf, nil, "x")
	if err := useClock(&estapi.Server{CA: &rolloverOpenSSL{CA: newer, old: opensslca.NewCA("openssl", cnf, nil, "x")}}, clock); err != nil || newer.Dates == nil {
		t.Errorf("rollover: %v", err)
	}
	if err := useClock(&estapi.Server{CA: otherCA{}}, clock); err == nil {
		t.Error("another backend: no warning")
	}
}

// TestDevHooks: a request's trace says the clock is moved, and forced
// failures still apply.
func TestDevHooks(t *testing.T) {
	hub := observe.NewHub(100)
	clock := &devclock.Clock{}
	set := faults.NewSet()
	h := devHooks{faults: set, clock: clock}
	serve := func() {
		r := httptest.NewRequest("GET", "/.well-known/est/cacerts", nil)
		tr := hub.Begin(r, "cacerts")
		r = r.WithContext(observe.WithTrace(r.Context(), tr))
		if !h.Intercept(httptest.NewRecorder(), r, http.NotFoundHandler()) {
			tr.End(200, "")
		}
	}
	serve()
	clock.Set(25 * time.Hour)
	set.Add(faults.Rule{Action: faults.ActionStatus, Status: 503})
	serve()
	var steps []string
	for _, e := range hub.Since(0) {
		if e.Type == observe.TypeStep {
			steps = append(steps, e.Step+": "+e.Detail)
		}
	}
	if len(steps) != 2 || !strings.HasPrefix(steps[0], "clock: estd's clock is 1d1h0m0s ahead") || !strings.HasPrefix(steps[1], "forced failure:") {
		t.Errorf("steps: %q", steps)
	}
}
