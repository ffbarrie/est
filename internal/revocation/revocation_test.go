package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/ffbarrie/est/internal/store"
)

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCA(t testing.TB, cn string) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, SubjectKeyId: []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{cert: c, key: key}
}

func (ca testCA) issue(t testing.TB, serial int64) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "egm"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

type fixture struct {
	ca                     testCA
	st                     *store.FileStore
	svc                    *Service
	good, revoked, unknown *x509.Certificate
	revokedAt              time.Time
}

// newFixture: three certificates from the CA — one stored and good, one
// stored and revoked as superseded, one never stored (issued outside estd).
func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{ca: newCA(t, "Operator CA")}
	var err error
	if f.st, err = store.NewFileStore(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.good, f.revoked, f.unknown = f.ca.issue(t, 100), f.ca.issue(t, 200), f.ca.issue(t, 300)
	for _, c := range []*x509.Certificate{f.good, f.revoked} {
		if err := f.st.PutCertificate(ctx, c.SerialNumber, c.Raw, store.Metadata{}); err != nil {
			t.Fatal(err)
		}
	}
	f.revokedAt = time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := f.st.Revoke(ctx, f.revoked.SerialNumber, store.Revocation{
		RevokedAt: f.revokedAt, Reason: "superseded: device re-bootstrapped", ReasonCode: store.ReasonSuperseded,
	}); err != nil {
		t.Fatal(err)
	}
	var svcErr error
	f.svc, svcErr = New(f.ca.cert, f.st, Options{CASigner: f.ca.key, CRLValidity: 24 * time.Hour, OCSPValidity: time.Hour})
	if svcErr != nil {
		t.Fatal(svcErr)
	}
	return f
}

func parseCRL(t *testing.T, der []byte, ca *x509.Certificate) *x509.RevocationList {
	t.Helper()
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	if err := crl.CheckSignatureFrom(ca); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	return crl
}

func TestCRL(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	clock := time.Now()
	f.svc.now = func() time.Time { return clock }

	der, next, err := f.svc.CRL(ctx)
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	crl := parseCRL(t, der, f.ca.cert)
	if len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("entries = %d, want 1", len(crl.RevokedCertificateEntries))
	}
	e := crl.RevokedCertificateEntries[0]
	if e.SerialNumber.Cmp(f.revoked.SerialNumber) != 0 || e.ReasonCode != store.ReasonSuperseded || !e.RevocationTime.Equal(f.revokedAt) {
		t.Errorf("entry = serial %v reason %d time %v", e.SerialNumber, e.ReasonCode, e.RevocationTime)
	}
	if !crl.NextUpdate.Equal(next) || crl.NextUpdate.Sub(crl.ThisUpdate) != 24*time.Hour {
		t.Errorf("thisUpdate %v nextUpdate %v", crl.ThisUpdate, crl.NextUpdate)
	}
	first := crl.Number

	// Unchanged revocations: the cached CRL is served as-is.
	clock = clock.Add(time.Hour)
	again, _, _ := f.svc.CRL(ctx)
	if !bytes.Equal(again, der) {
		t.Error("CRL rebuilt although nothing changed")
	}

	// A revocation recorded by another process (estd revoke): the cached
	// CRL is served until the next look at the store, DefaultCRLRecheck
	// after the last one; then a new CRL with a larger number.
	if err := f.st.Revoke(ctx, f.good.SerialNumber, store.Revocation{RevokedAt: clock, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(DefaultCRLRecheck - time.Second)
	if cached, _, _ := f.svc.CRL(ctx); !bytes.Equal(cached, der) {
		t.Error("store scanned again before the recheck interval")
	}
	clock = clock.Add(time.Second)
	der2, _, _ := f.svc.CRL(ctx)
	crl2 := parseCRL(t, der2, f.ca.cert)
	if len(crl2.RevokedCertificateEntries) != 2 || crl2.Number.Cmp(first) <= 0 {
		t.Errorf("after revoke: %d entries, number %v (previous %v)", len(crl2.RevokedCertificateEntries), crl2.Number, first)
	}

	// A revocation recorded by this process (Invalidate): picked up at once.
	if err := f.st.Revoke(ctx, f.unknown.SerialNumber, store.Revocation{RevokedAt: clock, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	f.st.PutCertificate(ctx, f.unknown.SerialNumber, f.unknown.Raw, store.Metadata{}) // so it counts as this CA's
	f.svc.mu.Lock()
	delete(f.svc.issued, f.unknown.SerialNumber.Text(16))
	f.svc.mu.Unlock()
	f.svc.Invalidate()
	der2b, _, _ := f.svc.CRL(ctx)
	if crl := parseCRL(t, der2b, f.ca.cert); len(crl.RevokedCertificateEntries) != 3 {
		t.Errorf("after Invalidate: %d entries, want 3", len(crl.RevokedCertificateEntries))
	}
	crl2 = parseCRL(t, der2b, f.ca.cert)

	// Half the validity passes: refreshed, larger number again — even
	// within the same second (number = previous + 1).
	clock = clock.Add(13 * time.Hour)
	der3, _, _ := f.svc.CRL(ctx)
	crl3 := parseCRL(t, der3, f.ca.cert)
	if crl3.Number.Cmp(crl2.Number) <= 0 || !crl3.ThisUpdate.After(crl2.ThisUpdate) {
		t.Errorf("refresh: number %v (previous %v)", crl3.Number, crl2.Number)
	}
	f.svc.mu.Lock()
	f.svc.crlThis = time.Time{} // force a rebuild at the same clock reading
	f.svc.mu.Unlock()
	der4, _, _ := f.svc.CRL(ctx)
	if crl4 := parseCRL(t, der4, f.ca.cert); crl4.Number.Cmp(crl3.Number) <= 0 {
		t.Errorf("same-second rebuild: number %v not > %v", crl4.Number, crl3.Number)
	}
}

func TestCRL_Empty(t *testing.T) {
	ca := newCA(t, "Operator CA")
	st, _ := store.NewFileStore(t.TempDir())
	svc, err := New(ca.cert, st, Options{CASigner: ca.key})
	if err != nil {
		t.Fatal(err)
	}
	der, _, err := svc.CRL(context.Background())
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	if crl := parseCRL(t, der, ca.cert); len(crl.RevokedCertificateEntries) != 0 || crl.NextUpdate.Sub(crl.ThisUpdate) != 24*time.Hour {
		t.Errorf("empty CRL: %d entries, validity %v", len(crl.RevokedCertificateEntries), crl.NextUpdate.Sub(crl.ThisUpdate))
	}
}

func ocspStatus(t *testing.T, f *fixture, cert *x509.Certificate) *ocsp.Response {
	t.Helper()
	req, err := ocsp.CreateRequest(cert, f.ca.cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := f.svc.OCSPResponse(context.Background(), req)
	if err != nil {
		t.Fatalf("OCSPResponse: %v", err)
	}
	resp, err := ocsp.ParseResponseForCert(der, cert, f.ca.cert)
	if err != nil {
		t.Fatalf("parse OCSP response: %v", err)
	}
	return resp
}

func TestOCSP(t *testing.T) {
	f := newFixture(t)

	if r := ocspStatus(t, f, f.good); r.Status != ocsp.Good {
		t.Errorf("good cert: status %d", r.Status)
	} else if r.NextUpdate.Sub(r.ThisUpdate) != time.Hour {
		t.Errorf("validity %v, want 1h", r.NextUpdate.Sub(r.ThisUpdate))
	}
	r := ocspStatus(t, f, f.revoked)
	if r.Status != ocsp.Revoked || r.RevocationReason != ocsp.Superseded || !r.RevokedAt.Equal(f.revokedAt) {
		t.Errorf("revoked cert: status %d reason %d at %v", r.Status, r.RevocationReason, r.RevokedAt)
	}
	if r := ocspStatus(t, f, f.unknown); r.Status != ocsp.Unknown {
		t.Errorf("cert not issued through estd: status %d, want unknown", r.Status)
	}

	// SHA-256 CertIDs are recognized too.
	req, _ := ocsp.CreateRequest(f.good, f.ca.cert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	der, _ := f.svc.OCSPResponse(context.Background(), req)
	if resp, err := ocsp.ParseResponseForCert(der, f.good, f.ca.cert); err != nil || resp.Status != ocsp.Good {
		t.Errorf("SHA-256 CertID: %v, %v", resp, err)
	}

	// Another CA's certificate: unauthorized, unsigned.
	other := newCA(t, "Other CA")
	foreign := other.issue(t, 100) // same serial as f.good, different issuer
	req, _ = ocsp.CreateRequest(foreign, other.cert, nil)
	der, _ = f.svc.OCSPResponse(context.Background(), req)
	if !bytes.Equal(der, ocsp.UnauthorizedErrorResponse) {
		t.Errorf("foreign issuer: got %x, want unauthorized", der)
	}

	der, _ = f.svc.OCSPResponse(context.Background(), []byte("garbage"))
	if !bytes.Equal(der, ocsp.MalformedRequestErrorResponse) {
		t.Errorf("garbage: got %x, want malformedRequest", der)
	}
}

func TestHandler(t *testing.T) {
	f := newFixture(t)
	ts := httptest.NewServer(f.svc.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/crl")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/pkix-crl" || resp.Header.Get("Cache-Control") == "" {
		t.Errorf("GET /crl: %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
	}
	parseCRL(t, body, f.ca.cert)

	req, _ := ocsp.CreateRequest(f.revoked, f.ca.cert, nil)
	check := func(name string, resp *http.Response, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.Header.Get("Content-Type") != "application/ocsp-response" {
			t.Errorf("%s: Content-Type %q", name, resp.Header.Get("Content-Type"))
		}
		r, err := ocsp.ParseResponseForCert(body, f.revoked, f.ca.cert)
		if err != nil || r.Status != ocsp.Revoked {
			t.Errorf("%s: %v, %v", name, r, err)
		}
	}
	postResp, postErr := http.Post(ts.URL+"/ocsp", "application/ocsp-request", bytes.NewReader(req))
	check("POST", postResp, postErr)
	b64 := base64.StdEncoding.EncodeToString(req)
	getResp, getErr := http.Get(ts.URL + "/ocsp/" + url.PathEscape(b64))
	check("GET escaped", getResp, getErr)

	// A request whose base64 contains "//" must not be redirected.
	var slashy []byte
	for serial := int64(1); serial < 5000 && slashy == nil; serial++ {
		cert := f.ca.issue(t, serial)
		if r, _ := ocsp.CreateRequest(cert, f.ca.cert, nil); bytes.Contains([]byte(base64.StdEncoding.EncodeToString(r)), []byte("//")) {
			slashy = r
		}
	}
	if slashy != nil {
		resp, err := http.Get(ts.URL + "/ocsp/" + base64.StdEncoding.EncodeToString(slashy))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if _, err := ocsp.ParseResponse(body, f.ca.cert); err != nil {
			t.Errorf("GET with '//' in base64: %v", err)
		}
	}

	for name, tc := range map[string]struct {
		method, path, ct string
		wantStatus       int
		wantBody         []byte
	}{
		"POST wrong content type": {"POST", "/ocsp", "text/plain", 415, nil},
		"GET bad base64":          {"GET", "/ocsp/%%%", "", 200, ocsp.MalformedRequestErrorResponse},
		"GET not base64":          {"GET", "/ocsp/@@@@", "", 200, ocsp.MalformedRequestErrorResponse},
		"PUT /crl":                {"PUT", "/crl", "", 405, nil},
		"unknown path":            {"GET", "/other", "", 404, nil},
	} {
		r, _ := http.NewRequest(tc.method, ts.URL+tc.path, bytes.NewReader([]byte("x")))
		if r == nil {
			r, _ = http.NewRequest(tc.method, ts.URL, nil)
			r.URL.RawPath, r.URL.Path = tc.path, tc.path
		}
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.wantStatus || (tc.wantBody != nil && !bytes.Equal(body, tc.wantBody)) {
			t.Errorf("%s: %d %x", name, resp.StatusCode, body)
		}
	}
}

func TestCheckCA(t *testing.T) {
	if err := CheckCA(newCA(t, "OK CA").cert); err != nil {
		t.Errorf("CA with cRLSign: %v", err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "No CRL CA"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	c, _ := x509.ParseCertificate(der)
	if err := CheckCA(c); err == nil {
		t.Error("CA without cRLSign: expected error")
	}
}

// fakeGenerator stands in for the openssl backend: it signs CRLs with the
// CA key that estd itself doesn't hold, numbering them itself.
type fakeGenerator struct {
	ca    testCA
	st    store.Store
	calls int
}

func (g *fakeGenerator) GenerateCRL(ctx context.Context, validity time.Duration) ([]byte, error) {
	g.calls++
	revoked, _ := g.st.ListRevocations(ctx)
	var entries []x509.RevocationListEntry
	for _, r := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: r.Serial, RevocationTime: r.RevokedAt, ReasonCode: r.ReasonCode})
	}
	now := time.Now().UTC().Truncate(time.Second)
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(int64(1000 + g.calls)), ThisUpdate: now, NextUpdate: now.Add(validity),
		RevokedCertificateEntries: entries,
	}, g.ca.cert, g.ca.key)
}

func (ca testCA) responder(t *testing.T, eku []x509.ExtKeyUsage) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(9999), Subject: pkix.Name{CommonName: "OCSP Responder"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku,
	}, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

// TestOpenSSLStyle: no CA key in estd; the CRL comes from the generator
// and OCSP is signed by a delegated responder.
func TestOpenSSLStyle(t *testing.T) {
	f := newFixture(t)
	gen := &fakeGenerator{ca: f.ca, st: f.st}
	respCert, respKey := f.ca.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	svc, err := New(f.ca.cert, f.st, Options{CRLGenerator: gen, ResponderCert: respCert, ResponderSigner: respKey})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	der, next, err := svc.CRL(ctx)
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	crl := parseCRL(t, der, f.ca.cert)
	if crl.Number.Int64() != 1001 || !next.Equal(crl.NextUpdate) || len(crl.RevokedCertificateEntries) != 1 {
		t.Errorf("CRL number %v next %v entries %d", crl.Number, next, len(crl.RevokedCertificateEntries))
	}
	if again, _, _ := svc.CRL(ctx); !bytes.Equal(again, der) || gen.calls != 1 {
		t.Errorf("unchanged revocations: generator called %d times, want 1 (cached)", gen.calls)
	}
	if err := f.st.Revoke(ctx, f.good.SerialNumber, store.Revocation{RevokedAt: time.Now(), ReasonCode: 1}); err != nil {
		t.Fatal(err)
	}
	svc.Invalidate() // as estd does after recording a revocation itself
	if _, _, err := svc.CRL(ctx); err != nil || gen.calls != 2 {
		t.Errorf("after a revocation: generator called %d times, want 2 (err %v)", gen.calls, err)
	}

	// OCSP signed by the delegated responder; x/crypto/ocsp verifies the
	// responder was issued by the CA for OCSP signing.
	req, _ := ocsp.CreateRequest(f.revoked, f.ca.cert, nil)
	respDER, err := svc.OCSPResponse(ctx, req)
	if err != nil {
		t.Fatalf("OCSPResponse: %v", err)
	}
	resp, err := ocsp.ParseResponseForCert(respDER, f.revoked, f.ca.cert)
	if err != nil {
		t.Fatalf("parse OCSP response: %v", err)
	}
	if resp.Status != ocsp.Revoked || resp.Certificate == nil || !resp.Certificate.Equal(respCert) {
		t.Errorf("status %d, responder %v", resp.Status, resp.Certificate)
	}
}

func TestOCSPDisabled(t *testing.T) {
	f := newFixture(t)
	svc, err := New(f.ca.cert, f.st, Options{CRLGenerator: &fakeGenerator{ca: f.ca, st: f.st}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.OCSPEnabled() {
		t.Fatal("OCSP enabled without a signer")
	}
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	req, _ := ocsp.CreateRequest(f.good, f.ca.cert, nil)
	resp, err := http.Post(ts.URL+"/ocsp", "application/ocsp-request", bytes.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST /ocsp: %d, want 404", resp.StatusCode)
	}
	if crlResp, err := http.Get(ts.URL + "/crl"); err != nil || crlResp.StatusCode != 200 {
		t.Errorf("GET /crl: %v %v", crlResp, err)
	}
	if _, err := svc.OCSPResponse(context.Background(), req); err == nil {
		t.Error("OCSPResponse without a signer: expected error")
	}
}

func TestNew_Errors(t *testing.T) {
	f := newFixture(t)
	other := newCA(t, "Other CA")
	good, goodKey := f.ca.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	noEKU, noEKUKey := f.ca.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	foreign, foreignKey := other.responder(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	gen := &fakeGenerator{ca: f.ca, st: f.st}

	for name, opts := range map[string]Options{
		"no CRL source":      {},
		"cert without key":   {CRLGenerator: gen, ResponderCert: good},
		"key without cert":   {CRLGenerator: gen, ResponderSigner: goodKey},
		"no OCSPSigning EKU": {CRLGenerator: gen, ResponderCert: noEKU, ResponderSigner: noEKUKey},
		"issued by other CA": {CRLGenerator: gen, ResponderCert: foreign, ResponderSigner: foreignKey},
		"key doesn't match":  {CRLGenerator: gen, ResponderCert: good, ResponderSigner: noEKUKey},
	} {
		if _, err := New(f.ca.cert, f.st, opts); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Local backend with a delegated responder too.
	if svc, err := New(f.ca.cert, f.st, Options{CASigner: f.ca.key, ResponderCert: good, ResponderSigner: goodKey}); err != nil || !svc.OCSPEnabled() {
		t.Errorf("local + delegated responder: %v", err)
	}
}

// countingStore counts revocation scans.
type countingStore struct {
	store.Store
	mu    sync.Mutex
	scans int
}

func (c *countingStore) ListRevocations(ctx context.Context) ([]store.RevokedCertificate, error) {
	c.mu.Lock()
	c.scans++
	c.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // a slow scan, so concurrent requests overlap
	return c.Store.ListRevocations(ctx)
}

// TestCRL_ScansBounded: however many CRL requests arrive — at once or one
// after another — the store is scanned at most once per recheck interval.
func TestCRL_ScansBounded(t *testing.T) {
	f := newFixture(t)
	cs := &countingStore{Store: f.st}
	svc, err := New(f.ca.cert, cs, Options{CASigner: f.ca.key})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	var clockMu sync.Mutex
	svc.now = func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := svc.CRL(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 50; i++ {
		svc.CRL(ctx)
	}
	if cs.scans != 1 {
		t.Errorf("100 requests within the interval: %d scans, want 1", cs.scans)
	}
	clockMu.Lock()
	clock = clock.Add(DefaultCRLRecheck)
	clockMu.Unlock()
	for i := 0; i < 50; i++ {
		svc.CRL(ctx)
	}
	if cs.scans != 2 {
		t.Errorf("after the interval: %d scans, want 2", cs.scans)
	}
	svc.Invalidate()
	svc.CRL(ctx)
	svc.CRL(ctx)
	if cs.scans != 3 {
		t.Errorf("after Invalidate: %d scans, want 3", cs.scans)
	}
}
