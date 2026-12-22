package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/ffbarrie/est/internal/store"
)

// TestPublisher_TwoCAs: after a root key rollover cutover one store holds
// certificates from two CAs. Each CA's CRL and OCSP answers cover only its
// own certificates, signed with its own key; /crl stays with the default
// CA (the old root, whose certificates already point there) and the other
// is at /crl/<id>.
func TestPublisher_TwoCAs(t *testing.T) {
	f := newFixture(t) // the old root: good (100) and revoked (200)
	ctx := context.Background()
	next := newCA(t, "Operator CA G2")
	newGood, newRevoked := next.issue(t, 400), next.issue(t, 500)
	for _, c := range []*x509.Certificate{newGood, newRevoked} {
		if err := f.st.PutCertificate(ctx, c.SerialNumber, c.Raw, store.Metadata{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.st.Revoke(ctx, newRevoked.SerialNumber, store.Revocation{RevokedAt: time.Now().Truncate(time.Second), ReasonCode: store.ReasonSuperseded}); err != nil {
		t.Fatal(err)
	}
	newSvc, err := New(next.cert, f.st, Options{CASigner: next.key})
	if err != nil {
		t.Fatal(err)
	}
	if newSvc.ID() == f.svc.ID() || len(newSvc.ID()) != 16 {
		t.Fatalf("IDs %q %q", newSvc.ID(), f.svc.ID())
	}
	srv := httptest.NewServer(NewPublisher(f.svc, newSvc).Handler())
	t.Cleanup(srv.Close)

	get := func(path string) (int, []byte) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	serials := func(crl *x509.RevocationList) []int64 {
		var out []int64
		for _, e := range crl.RevokedCertificateEntries {
			out = append(out, e.SerialNumber.Int64())
		}
		return out
	}

	_, der := get("/crl")
	if got := serials(parseCRL(t, der, f.ca.cert)); len(got) != 1 || got[0] != 200 {
		t.Errorf("/crl (old root) lists %v, want [200]", got)
	}
	_, der = get("/crl/" + f.svc.ID())
	if got := serials(parseCRL(t, der, f.ca.cert)); len(got) != 1 || got[0] != 200 {
		t.Errorf("/crl/<old id> lists %v", got)
	}
	_, der = get("/crl/" + newSvc.ID())
	if got := serials(parseCRL(t, der, next.cert)); len(got) != 1 || got[0] != 500 {
		t.Errorf("/crl/<new id> lists %v, want [500]", got)
	}
	if code, _ := get("/crl/0123456789abcdef"); code != http.StatusNotFound {
		t.Errorf("unknown CRL id: %d", code)
	}

	pub := NewPublisher(f.svc, newSvc)
	ask := func(cert, issuer *x509.Certificate) *ocsp.Response {
		t.Helper()
		req, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		der, err := pub.OCSPResponse(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ocsp.ParseResponseForCert(der, cert, issuer)
		if err != nil {
			t.Fatalf("OCSP for %d: %v", cert.SerialNumber, err)
		}
		return resp
	}
	for _, tc := range []struct {
		cert, issuer *x509.Certificate
		want         int
	}{
		{f.good, f.ca.cert, ocsp.Good},
		{f.revoked, f.ca.cert, ocsp.Revoked},
		{newGood, next.cert, ocsp.Good},
		{newRevoked, next.cert, ocsp.Revoked},
	} {
		if got := ask(tc.cert, tc.issuer); got.Status != tc.want {
			t.Errorf("serial %d: status %d, want %d", tc.cert.SerialNumber, got.Status, tc.want)
		}
	}

	// A CertID naming the new CA with an old-root serial that was revoked:
	// not this CA's certificate, so not "revoked" (and never "good").
	req, _ := ocsp.CreateRequest(f.revoked, next.cert, nil) // CertID: new CA's hashes, old serial
	der, _ = pub.OCSPResponse(ctx, req)
	if resp, err := ocsp.ParseResponse(der, next.cert); err != nil || resp.Status != ocsp.Unknown {
		t.Errorf("old serial asked of the new CA: %v, %v", resp, err)
	}

	// A third CA: unauthorized.
	stranger := newCA(t, "Stranger")
	req, _ = ocsp.CreateRequest(stranger.issue(t, 600), stranger.cert, nil)
	if der, _ := pub.OCSPResponse(ctx, req); !bytes.Equal(der, ocsp.UnauthorizedErrorResponse) {
		t.Error("request about a third CA not refused as unauthorized")
	}
}
