package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// fakeEST serves /cacerts for a fresh operator CA, over TLS with a server
// certificate from that CA. It returns the URL and the CA's fingerprint.
func fakeEST(t *testing.T) (string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Casino Operator CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "est"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, srvKey.Public(), caKey)

	var b cryptobyte.Builder
	b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
		b.AddASN1(casn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {})
				b.AddASN1(casn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
				})
				b.AddASN1(casn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) { b.AddBytes(ca.Raw) })
				b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {})
			})
		})
	})
	body := base64.StdEncoding.EncodeToString(b.BytesOrPanic())

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		w.Write([]byte(body))
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}}}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	sum := sha256.Sum256(ca.Raw)
	return ts.URL, hex.EncodeToString(sum[:])
}

func TestCACertsCLI(t *testing.T) {
	url, fp := fakeEST(t)

	cmd := func(stdin string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(args, strings.NewReader(stdin), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	t.Run("technician declines", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "m")
		code, out, errOut := cmd("no\n", "cacerts", "-dir", dir, "-server", url)
		if code != 1 || !strings.Contains(out, "SHA-256:") || !strings.Contains(errOut, "not confirmed") {
			t.Errorf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("technician confirms", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "m")
		if code, out, errOut := cmd("yes\n", "cacerts", "-dir", dir, "-server", url); code != 0 || !strings.Contains(out, "Commissioned") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
		if code, _, errOut := cmd("yes\n", "cacerts", "-dir", dir, "-server", url); code != 1 || !strings.Contains(errOut, "already commissioned") {
			t.Errorf("second commissioning: code=%d err=%q", code, errOut)
		}
	})
	t.Run("published fingerprint matches", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "m")
		if code, _, errOut := cmd("", "cacerts", "-dir", dir, "-server", url, "-fingerprint", fp); code != 0 {
			t.Errorf("code=%d err=%q", code, errOut)
		}
	})
	t.Run("published fingerprint differs", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "m")
		wrong := strings.Repeat("00", 32)
		code, _, errOut := cmd("", "cacerts", "-dir", dir, "-server", url, "-fingerprint", wrong)
		if code != 1 || !strings.Contains(errOut, "do NOT proceed") {
			t.Errorf("code=%d err=%q", code, errOut)
		}
	})
	t.Run("usage errors", func(t *testing.T) {
		if code, _, _ := cmd("", "cacerts", "-dir", "x"); code != 2 {
			t.Errorf("missing -server: code=%d", code)
		}
		if code, _, _ := cmd("", "cacerts", "-dir", t.TempDir(), "-server", "http://plain"); code != 1 {
			t.Errorf("http URL: code=%d", code)
		}
	})
}
