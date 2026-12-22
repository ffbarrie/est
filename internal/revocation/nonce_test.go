package revocation

import (
	"bytes"
	"context"
	"crypto"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ocsp"
)

// withExtensions returns reqDER (from ocsp.CreateRequest, which writes no
// extensions) with requestExtensions holding exts, each {OID, extnValue}.
func withExtensions(t testing.TB, reqDER []byte, exts ...[2]any) []byte {
	t.Helper()
	in := cryptobyte.String(reqDER)
	var req, tbs cryptobyte.String
	if !in.ReadASN1(&req, cbasn1.SEQUENCE) || !req.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		t.Fatal("bad request")
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(tbs)
			b.AddASN1(cbasn1.Tag(2).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					for _, e := range exts {
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1ObjectIdentifier(e[0].(asn1.ObjectIdentifier))
							b.AddASN1OctetString(e[1].([]byte))
						})
					}
				})
			})
		})
		b.AddBytes(req) // optionalSignature, if any
	})
	return b.BytesOrPanic()
}

// nonceValue is a nonce extnValue: a DER OCTET STRING of n.
func nonceValue(n []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1OctetString(n)
	return b.BytesOrPanic()
}

// responseNonce returns the nonce extnValue in a successful OCSP
// response's responseExtensions, or nil.
func responseNonce(t testing.TB, der []byte) []byte {
	t.Helper()
	in := cryptobyte.String(der)
	var outer, rb, basicDER, basic, tbs cryptobyte.String
	var status int
	var typ asn1.ObjectIdentifier
	if !in.ReadASN1(&outer, cbasn1.SEQUENCE) || !outer.ReadASN1Enum(&status) ||
		!outer.ReadASN1(&rb, cbasn1.Tag(0).Constructed().ContextSpecific()) || !rb.ReadASN1(&rb, cbasn1.SEQUENCE) ||
		!rb.ReadASN1ObjectIdentifier(&typ) || !rb.ReadASN1(&basicDER, cbasn1.OCTET_STRING) ||
		!basicDER.ReadASN1(&basic, cbasn1.SEQUENCE) || !basic.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		t.Fatalf("not a successful OCSP response: %x", der)
	}
	var responderID cryptobyte.String
	var idTag cbasn1.Tag
	var exts cryptobyte.String
	var present bool
	// version [0]?, responderID ([1] byName or [2] byKey), producedAt, responses.
	if !tbs.SkipOptionalASN1(cbasn1.Tag(0).Constructed().ContextSpecific()) || !tbs.ReadAnyASN1(&responderID, &idTag) ||
		!tbs.SkipASN1(cbasn1.GeneralizedTime) || !tbs.SkipASN1(cbasn1.SEQUENCE) ||
		!tbs.ReadOptionalASN1(&exts, &present, cbasn1.Tag(1).Constructed().ContextSpecific()) || !present {
		return nil
	}
	var list cryptobyte.String
	exts.ReadASN1(&list, cbasn1.SEQUENCE)
	for !list.Empty() {
		var ext cryptobyte.String
		var id asn1.ObjectIdentifier
		var v []byte
		if !list.ReadASN1(&ext, cbasn1.SEQUENCE) || !ext.ReadASN1ObjectIdentifier(&id) || !ext.ReadASN1Bytes(&v, cbasn1.OCTET_STRING) {
			t.Fatal("bad response extension")
		}
		if id.Equal(oidOCSPNonce) {
			return v
		}
	}
	return nil
}

// TestOCSPNonce: a nonce in the request comes back in the signed response,
// which still verifies; no nonce, no nonce extension; RFC 8954's limits.
func TestOCSPNonce(t *testing.T) {
	f := newFixture(t)
	rsaCert, rsaKey := f.ca.rsaResponder(t)
	other := asn1.ObjectIdentifier{1, 2, 3, 4}
	for name, svc := range map[string]*Service{
		"CA key (ECDSA)":         f.svc,
		"responder, RSA/SHA-1":   mustService(t, f, Options{CASigner: f.ca.key, ResponderCert: rsaCert, ResponderSigner: rsaKey, OCSPHash: crypto.SHA1}),
		"responder, RSA/SHA-256": mustService(t, f, Options{CASigner: f.ca.key, ResponderCert: rsaCert, ResponderSigner: rsaKey}),
	} {
		t.Run(name, func(t *testing.T) {
			plain, _ := ocsp.CreateRequest(f.revoked, f.ca.cert, nil)
			ctx := context.Background()
			for _, n := range [][]byte{{0x42}, bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{9}, maxNonceLength)} {
				req := withExtensions(t, plain, [2]any{other, []byte{5, 0}}, [2]any{oidOCSPNonce, nonceValue(n)})
				der, err := svc.OCSPResponse(ctx, req)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := ocsp.ParseResponseForCert(der, f.revoked, f.ca.cert)
				if err != nil || resp.Status != ocsp.Revoked {
					t.Fatalf("%d-octet nonce: response doesn't verify: %v", len(n), err)
				}
				if got := responseNonce(t, der); !bytes.Equal(got, nonceValue(n)) {
					t.Errorf("%d-octet nonce: echoed %x, want %x", len(n), got, nonceValue(n))
				}
			}
			der, _ := svc.OCSPResponse(ctx, plain)
			if responseNonce(t, der) != nil {
				t.Error("nonce extension in the response to a request without one")
			}
			for bad, req := range map[string][]byte{
				"empty nonce":    withExtensions(t, plain, [2]any{oidOCSPNonce, nonceValue(nil)}),
				"33-octet nonce": withExtensions(t, plain, [2]any{oidOCSPNonce, nonceValue(bytes.Repeat([]byte{1}, 33))}),
				"not DER":        withExtensions(t, plain, [2]any{oidOCSPNonce, []byte{1, 2, 3}}),
				"an INTEGER":     withExtensions(t, plain, [2]any{oidOCSPNonce, []byte{2, 1, 5}}),
				"trailing bytes": withExtensions(t, plain, [2]any{oidOCSPNonce, []byte{4, 1, 0x42, 0}}),
				"two nonces":     withExtensions(t, plain, [2]any{oidOCSPNonce, nonceValue([]byte{1})}, [2]any{oidOCSPNonce, nonceValue([]byte{2})}),
			} {
				der, err := svc.OCSPResponse(ctx, req)
				if err != nil || !bytes.Equal(der, ocsp.MalformedRequestErrorResponse) {
					t.Errorf("%s: %v %x, want malformedRequest", bad, err, der)
				}
			}
		})
	}
}

func mustService(t *testing.T, f *fixture, opts Options) *Service {
	t.Helper()
	svc, err := New(f.ca.cert, f.st, opts)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// TestOCSPNonce_OpenSSL: openssl, as a real OCSP client, sends its own
// -nonce request; estd's RSA/SHA-1 response must pass openssl's signature
// and nonce checks.
func TestOCSPNonce_OpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	f := newFixture(t)
	rsaCert, rsaKey := f.ca.rsaResponder(t)
	svc := mustService(t, f, Options{CASigner: f.ca.key, ResponderCert: rsaCert, ResponderSigner: rsaKey, OCSPHash: crypto.SHA1})
	dir := t.TempDir()
	path := func(n string) string { return filepath.Join(dir, n) }
	os.WriteFile(path("ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.cert.Raw}), 0o600)
	os.WriteFile(path("cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.revoked.Raw}), 0o600)
	if out, err := exec.Command(bin, "ocsp", "-issuer", path("ca.pem"), "-cert", path("cert.pem"), "-nonce", "-reqout", path("req.der")).CombinedOutput(); err != nil {
		t.Fatalf("openssl ocsp -reqout: %v\n%s", err, out)
	}
	reqDER, _ := os.ReadFile(path("req.der"))
	der, err := svc.OCSPResponse(context.Background(), reqDER)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path("resp.der"), der, 0o600)
	check := func(reqFile string) string {
		// No -cert/-issuer: with them openssl builds a new request (with a
		// new nonce) instead of checking against -reqin.
		out, err := exec.Command(bin, "ocsp", "-reqin", path(reqFile), "-respin", path("resp.der"), "-CAfile", path("ca.pem"),
			"-resp_text").CombinedOutput()
		if err != nil {
			t.Logf("openssl ocsp -reqin %s: %v", reqFile, err)
		}
		return string(out)
	}
	if out := check("req.der"); !strings.Contains(out, "Response verify OK") || strings.Contains(out, "Nonce Verify error") ||
		strings.Contains(out, "WARNING: no nonce") || !strings.Contains(out, "Cert Status: revoked") || !strings.Contains(out, "sha1WithRSAEncryption") {
		t.Errorf("openssl rejected the response or its nonce:\n%s", out)
	}
	// The oracle notices a wrong nonce: check the same response against
	// another -nonce request.
	exec.Command(bin, "ocsp", "-issuer", path("ca.pem"), "-cert", path("cert.pem"), "-nonce", "-reqout", path("req2.der")).Run()
	if out := check("req2.der"); !strings.Contains(strings.ToLower(out), "nonce verify error") {
		t.Errorf("openssl didn't notice a mismatched nonce:\n%s", out)
	}
}
