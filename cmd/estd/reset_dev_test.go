//go:build estddev

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/devreset"
	"github.com/ffbarrie/est/internal/store"
)

func TestResetCLI(t *testing.T) {
	ctx := context.Background()
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for i, dev := range []string{"AG-000123", "AG-000123", "AG-000456"} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(0xa0 + i)), Subject: pkix.Name{CommonName: "ACM_" + dev[3:]},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err := st.PutCertificate(ctx, tmpl.SerialNumber, der, store.Metadata{Vendor: "acme", DeviceSerial: dev}); err != nil {
			t.Fatal(err)
		}
	}
	{ // the same serial at another vendor
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(0xb0), Subject: pkix.Name{CommonName: "Z"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		st.PutCertificate(ctx, tmpl.SerialNumber, der, store.Metadata{Vendor: "zeta", DeviceSerial: "AG-000123"})
	}
	st.Revoke(ctx, big.NewInt(0xa0), store.Revocation{RevokedAt: time.Now(), Reason: "superseded"})
	srv := httptest.NewServer(devreset.Handler(&devreset.Resetter{Store: st}))
	t.Cleanup(srv.Close)
	u := srv.URL

	code, out, _ := runResetT("list", "-url", u)
	if code != 0 || !strings.Contains(out, "acme    AG-000123  2             1") || !strings.Contains(out, "AG-000456") {
		t.Errorf("list: %d\n%s", code, out)
	}
	if code, _, errOut := runResetT("-device", "AG-000123", "-url", u); code != 1 || !strings.Contains(errOut, "acme, zeta") {
		t.Errorf("ambiguous: %d %q", code, errOut)
	}
	code, out, _ = runResetT("-device", "AG-000123", "-vendor", "acme", "-url", u)
	if code != 0 || !strings.Contains(out, "Would remove for acme/AG-000123") || !strings.Contains(out, "certificate a0 CN=ACM_000123 (revoked)") ||
		!strings.Contains(out, "add -yes") || strings.Contains(out, "CA's own records") {
		t.Errorf("dry run: %d\n%s", code, out)
	}
	if s, _ := st.CertificatesForDevice(ctx, "acme", "AG-000123"); len(s) != 2 {
		t.Fatal("dry run changed the store")
	}
	code, out, _ = runResetT("-device", "AG-000123", "-vendor", "acme", "-yes", "-url", u)
	if code != 0 || !strings.Contains(out, "Removed for acme/AG-000123") || !strings.Contains(out, "bootstrap again as if new") ||
		strings.Contains(out, "CA's database") {
		t.Errorf("reset: %d\n%s", code, out)
	}
	if s, _ := st.CertificatesForDevice(ctx, "acme", "AG-000123"); len(s) != 0 {
		t.Error("not removed")
	}
	if code, _, errOut := runResetT("-device", "AG-000123", "-vendor", "acme", "-yes", "-url", u); code != 1 || !strings.Contains(errOut, "no records of this device") {
		t.Errorf("again: %d %q", code, errOut)
	}
	runResetT("-device", "AG-000456", "-yes", "-url", u)
	runResetT("-device", "AG-000123", "-yes", "-url", u) // now only zeta's
	if code, out, _ := runResetT("list", "-url", u); code != 0 || !strings.Contains(out, "no records of any device") {
		t.Errorf("empty list: %d %q", code, out)
	}
}
