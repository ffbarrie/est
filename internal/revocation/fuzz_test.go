package revocation

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"golang.org/x/crypto/ocsp"
)

// checkOCSPAnswer asserts the property every OCSP answer must have, whatever
// the request: either one of the unsigned error responses (malformedRequest,
// unauthorized) or a response that verifies against the CA. Never a crash,
// never an unparseable blob.
func checkOCSPAnswer(t *testing.T, f *fixture, der []byte) {
	t.Helper()
	_, err := ocsp.ParseResponse(der, f.ca.cert)
	if err == nil {
		return
	}
	var re ocsp.ResponseError
	if errors.As(err, &re) && (re.Status == ocsp.Malformed || re.Status == ocsp.Unauthorized) {
		return
	}
	t.Fatalf("OCSP answer is neither a valid signed response nor a malformed/unauthorized error: %v (%x)", err, der)
}

// ocspSeeds are real requests (good, revoked and unknown certificates, SHA-1
// and SHA-256 CertIDs, another issuer) plus junk, so the fuzzer starts from
// realistic input.
func ocspSeeds(f *testing.F, fx *fixture) [][]byte {
	var seeds [][]byte
	for _, h := range []crypto.Hash{crypto.SHA1, crypto.SHA256} {
		for _, cert := range []*x509.Certificate{fx.good, fx.revoked, fx.unknown} {
			req, err := ocsp.CreateRequest(cert, fx.ca.cert, &ocsp.RequestOptions{Hash: h})
			if err != nil {
				f.Fatal(err)
			}
			seeds = append(seeds, req)
		}
	}
	other := newCA(f, "Other CA")
	foreign, err := ocsp.CreateRequest(other.issue(f, 100), other.cert, nil)
	if err != nil {
		f.Fatal(err)
	}
	return append(seeds, foreign, []byte{}, []byte{0x30, 0x00}, []byte("garbage"))
}

// FuzzOCSPResponse: OCSP requests arrive over plain HTTP from anyone.
func FuzzOCSPResponse(f *testing.F) {
	fx := newFixture(f)
	for _, s := range ocspSeeds(f, fx) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, req []byte) {
		der, err := fx.svc.OCSPResponse(context.Background(), req)
		if err != nil {
			t.Fatalf("OCSPResponse returned an error for client input: %v", err)
		}
		checkOCSPAnswer(t, fx, der)
	})
}

// FuzzOCSPGet: the GET form puts the request in the URL path
// (URL-escaped base64), which estd unescapes and decodes itself.
func FuzzOCSPGet(f *testing.F) {
	fx := newFixture(f)
	for _, s := range ocspSeeds(f, fx) {
		b64 := base64.StdEncoding.EncodeToString(s)
		f.Add(b64)
		f.Add(url.PathEscape(b64))
	}
	f.Add("%%%")
	f.Add("a//b")
	f.Add("..%2f..%2fcrl")
	h := fx.svc.Handler()

	f.Fuzz(func(t *testing.T, rest string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL = &url.URL{Path: "/ocsp/" + rest}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		resp := rec.Result()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/ocsp-response" {
			t.Fatalf("GET /ocsp/%q: status %d, Content-Type %q", rest, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		checkOCSPAnswer(t, fx, body)
	})
}
