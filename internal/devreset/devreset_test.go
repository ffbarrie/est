//go:build estddev

package devreset

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/store"
)

type fakeCA struct {
	forgot []*big.Int
	err    error
}

func (f *fakeCA) ForgetCertificates(_ context.Context, serials []*big.Int) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.forgot = append(f.forgot, serials...)
	return len(serials), nil
}

func newStore(t *testing.T) *store.FileStore {
	t.Helper()
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	put := func(serial int64, vendor, device string) {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: device},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutCertificate(context.Background(), tmpl.SerialNumber, der, store.Metadata{Vendor: vendor, DeviceSerial: device}); err != nil {
			t.Fatal(err)
		}
	}
	put(1, "acme", "AG-1")
	put(2, "acme", "AG-1")
	put(3, "acme", "AG-2")
	put(4, "zeta", "AG-2")
	return st
}

func TestReset(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	ca := &fakeCA{}
	changed := 0
	r := &Resetter{Store: st, CA: ca, Changed: func() { changed++ }}

	// Dry run: lists, changes nothing.
	rep, err := r.Reset(ctx, Request{Device: "AG-1", DryRun: true})
	if err != nil || !rep.DryRun || rep.Vendor != "acme" || len(rep.Certificates) != 2 || len(ca.forgot) != 0 || changed != 0 {
		t.Fatalf("dry run: %+v %v", rep, err)
	}
	if s, _ := st.CertificatesForDevice(ctx, "acme", "AG-1"); len(s) != 2 {
		t.Fatal("dry run removed records")
	}
	rep, err = r.Reset(ctx, Request{Device: "AG-1"})
	if err != nil || rep.DryRun || rep.CARecords != 2 || !rep.CAKeepsRecords || len(ca.forgot) != 2 || changed != 1 {
		t.Fatalf("reset: %+v %v (CA forgot %v)", rep, err, ca.forgot)
	}
	if s, _ := st.CertificatesForDevice(ctx, "acme", "AG-1"); len(s) != 0 {
		t.Error("records left")
	}
	if _, err := r.Reset(ctx, Request{Device: "AG-1"}); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("second reset: %v", err)
	}
	if _, err := r.Reset(ctx, Request{Vendor: "acme", Device: "AG-9"}); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("unknown device with vendor: %v", err)
	}
	// On record for two vendors: must say which.
	if _, err := r.Reset(ctx, Request{Device: "AG-2"}); err == nil || !strings.Contains(err.Error(), "acme, zeta") {
		t.Errorf("ambiguous: %v", err)
	}
	if _, err := r.Reset(ctx, Request{}); err == nil {
		t.Error("no device accepted")
	}
	// The CA fails: estd keeps every record.
	ca.err = errors.New("index locked")
	if _, err := r.Reset(ctx, Request{Vendor: "zeta", Device: "AG-2"}); err == nil || !strings.Contains(err.Error(), "index locked") {
		t.Errorf("CA failure: %v", err)
	}
	if s, _ := st.CertificatesForDevice(ctx, "zeta", "AG-2"); len(s) != 1 || changed != 1 {
		t.Error("store changed although the CA failed")
	}
	// No CA records (local CA), no Changed hook.
	r2 := &Resetter{Store: st}
	if rep, err := r2.Reset(ctx, Request{Vendor: "zeta", Device: "AG-2"}); err != nil || rep.CARecords != 0 || rep.CAKeepsRecords {
		t.Errorf("local: %+v %v", rep, err)
	}
	r3 := &Resetter{Store: st, Unsupported: "not with EJBCA"}
	if _, err := r3.Reset(ctx, Request{Vendor: "acme", Device: "AG-2"}); err == nil || err.Error() != "not with EJBCA" {
		t.Errorf("unsupported: %v", err)
	}
}

func TestHandler(t *testing.T) {
	st := newStore(t)
	srv := httptest.NewServer(Handler(&Resetter{Store: st, CA: &fakeCA{}}))
	t.Cleanup(srv.Close)
	call := func(method, path, ctype, origin, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, b.String()
	}
	code, body := call("GET", "/dev/devices", "", "", "")
	var list struct{ Devices []store.DeviceSummary }
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Devices) != 3 {
		t.Fatalf("devices: %d %s", code, body)
	}
	const js = "application/json"
	self := "http://" + strings.TrimPrefix(srv.URL, "http://")
	if code, body := call("POST", "/dev/reset", js, self, `{"vendor":"acme","device":"AG-1","dry_run":true}`); code != 200 ||
		!strings.Contains(body, `"dry_run":true`) || !strings.Contains(body, `"serial":"2"`) {
		t.Errorf("dry run: %d %s", code, body)
	}
	if code, body := call("POST", "/dev/reset", js, "", `{"vendor":"acme","device":"AG-1"}`); code != 200 || !strings.Contains(body, `"ca_records":2`) {
		t.Errorf("reset: %d %s", code, body)
	}
	for name, c := range map[string]struct {
		ctype, origin, body string
		want                int
	}{
		"unknown device": {js, "", `{"vendor":"acme","device":"AG-1"}`, 404},
		"ambiguous":      {js, "", `{"device":"AG-2"}`, 400},
		"cross-origin":   {js, "http://evil.example", `{"device":"AG-2","vendor":"acme"}`, 403},
		"form post":      {"text/plain", "", `{"device":"AG-2","vendor":"acme"}`, 415},
		"unknown field":  {js, "", `{"device":"AG-2","vendor":"acme","all":true}`, 400},
		"not json":       {js, "", `device=AG-2`, 400},
	} {
		if code, body := call("POST", "/dev/reset", c.ctype, c.origin, c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", name, code, body, c.want)
		}
	}
	if s, _ := st.CertificatesForDevice(context.Background(), "acme", "AG-2"); len(s) != 1 {
		t.Error("a refused request changed the store")
	}
	unsup := httptest.NewServer(Handler(&Resetter{Store: st, Unsupported: "not with EJBCA"}))
	t.Cleanup(unsup.Close)
	resp, err := http.Post(unsup.URL+"/dev/reset", js, strings.NewReader(`{"vendor":"acme","device":"AG-2"}`))
	if err != nil || resp.StatusCode != 409 {
		t.Errorf("unsupported backend: %v %v", resp.StatusCode, err)
	}
	resp, _ = http.Get(unsup.URL + "/dev/devices")
	var d struct{ Unsupported string }
	json.NewDecoder(resp.Body).Decode(&d)
	if d.Unsupported != "not with EJBCA" {
		t.Errorf("devices doesn't say the backend is unsupported: %+v", d)
	}
}
