package estclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// certsOnly builds a degenerate PKCS#7 SignedData, as an EST server does.
func certsOnly(certs ...*x509.Certificate) []byte {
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
				b.AddASN1(casn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					for _, c := range certs {
						b.AddBytes(c.Raw)
					}
				})
				b.AddASN1(casn1.SET, func(b *cryptobyte.Builder) {})
			})
		})
	})
	return b.BytesOrPanic()
}

// serverCert issues a TLS server certificate for 127.0.0.1/localhost.
func (ca testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	return ca.serverCertOU(t, nil)
}

// serverCertOU is serverCert with the given subject OUs.
func (ca testCA) serverCertOU(t *testing.T, ou []string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "est.casino.test", OrganizationalUnit: ou},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

// estServer serves /cacerts with body, over TLS with cert.
func estServer(t *testing.T, cert tls.Certificate, status int, contentType string, body []byte) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/est/cacerts" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		w.Write(body)
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL
}

// b64 encodes base64 wrapped at 76 columns with CRLF, as estd used to:
// RFC 8951 §3.1 asks receivers to tolerate line breaks, so egm must still
// accept them (estd now sends a single line).
func b64(der []byte) []byte {
	s := base64.StdEncoding.EncodeToString(der)
	var out strings.Builder
	for i := 0; i < len(s); i += 76 {
		end := min(i+76, len(s))
		out.WriteString(s[i:end] + "\r\n")
	}
	return []byte(out.String())
}

const pkcs7CT = "application/pkcs7-mime; smime-type=certs-only"

func TestCommissioning(t *testing.T) {
	op := newCA(t, nil) // operator CA: issues the EST server's TLS cert and is served by /cacerts
	url := estServer(t, op.serverCert(t), 200, pkcs7CT, b64(certsOnly(op.cert)))

	cc, err := FetchCACertsProvisional(context.Background(), url)
	if err != nil {
		t.Fatalf("FetchCACertsProvisional: %v", err)
	}
	if len(cc.Candidates) != 1 || !cc.Candidates[0].Equal(op.cert) || len(cc.ServerChain) == 0 || cc.ServerHost != "127.0.0.1" {
		t.Fatalf("CACerts = %+v", cc)
	}
	fp := Fingerprint(cc.Candidates[0])
	if len(fp) != 95 || strings.Count(fp, ":") != 31 || fp != strings.ToUpper(fp) {
		t.Errorf("fingerprint %q not in openssl format", fp)
	}

	m := openTest(t.TempDir())
	if a, err := m.OperatorTrustAnchor(); a != nil || err != nil {
		t.Errorf("before install: %v, %v", a, err)
	}

	// The technician types the published fingerprint in lowercase groups.
	typed := strings.ToLower(strings.ReplaceAll(fp, ":", " "))
	if err := m.InstallOperatorTrust(cc, typed); err != nil {
		t.Fatalf("InstallOperatorTrust: %v", err)
	}
	a, err := m.OperatorTrustAnchor()
	if err != nil || a == nil || !a.Equal(op.cert) {
		t.Errorf("OperatorTrustAnchor = %v, %v", a, err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, OperatorDir, OperatorCACertsFile)); err != nil {
		t.Errorf("cacerts.pem not written: %v", err)
	}
	if err := m.InstallOperatorTrust(cc, fp); !errors.Is(err, ErrExists) {
		t.Errorf("second install err = %v, want ErrExists", err)
	}
}

func TestCommissioning_Refusals(t *testing.T) {
	op := newCA(t, nil)
	impostor := newCA(t, nil)

	t.Run("fingerprint mismatch", func(t *testing.T) {
		// An impostor EST server serves its own CA; the technician compares
		// against the operator's published fingerprint.
		url := estServer(t, impostor.serverCert(t), 200, pkcs7CT, b64(certsOnly(impostor.cert)))
		cc, err := FetchCACertsProvisional(context.Background(), url)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		m := openTest(t.TempDir())
		if err := m.InstallOperatorTrust(cc, Fingerprint(op.cert)); !errors.Is(err, ErrFingerprintMismatch) {
			t.Errorf("err = %v, want ErrFingerprintMismatch", err)
		}
		if a, _ := m.OperatorTrustAnchor(); a != nil {
			t.Error("anchor stored despite mismatch")
		}
	})

	t.Run("server cert not from the served anchor", func(t *testing.T) {
		// A man in the middle relays the real /cacerts but terminates TLS
		// with its own certificate: the fingerprint matches, the server
		// doesn't verify against it.
		url := estServer(t, impostor.serverCert(t), 200, pkcs7CT, b64(certsOnly(op.cert)))
		cc, err := FetchCACertsProvisional(context.Background(), url)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		m := openTest(t.TempDir())
		if err := m.InstallOperatorTrust(cc, Fingerprint(op.cert)); !errors.Is(err, ErrServerNotTrusted) {
			t.Errorf("err = %v, want ErrServerNotTrusted", err)
		}
		if a, _ := m.OperatorTrustAnchor(); a != nil {
			t.Error("anchor stored despite untrusted server")
		}
	})

	t.Run("wrong host name", func(t *testing.T) {
		url := estServer(t, op.serverCert(t), 200, pkcs7CT, b64(certsOnly(op.cert)))
		cc, err := FetchCACertsProvisional(context.Background(), url)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		cc.ServerHost = "other.casino.test"
		if err := openTest(t.TempDir()).InstallOperatorTrust(cc, Fingerprint(op.cert)); !errors.Is(err, ErrServerNotTrusted) {
			t.Errorf("err = %v, want ErrServerNotTrusted", err)
		}
	})

	leaf, _ := x509.ParseCertificate(op.serverCert(t).Certificate[0])
	second := newCA(t, nil)
	for _, tc := range []struct {
		name   string
		status int
		ct     string
		body   []byte
	}{
		{"HTTP error", 500, "text/plain", []byte("boom")},
		{"wrong content type", 200, "text/html", b64(certsOnly(op.cert))},
		{"not base64", 200, pkcs7CT, []byte("@@@")},
		{"not pkcs7", 200, pkcs7CT, b64([]byte{0x30, 0x00})},
		{"no self-signed CA", 200, pkcs7CT, b64(certsOnly(leaf))},
		{"three roots", 200, pkcs7CT, b64(certsOnly(op.cert, second.cert, newCA(t, nil).cert))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := estServer(t, op.serverCert(t), tc.status, tc.ct, tc.body)
			if _, err := FetchCACertsProvisional(context.Background(), url); err == nil {
				t.Error("expected error")
			}
		})
	}
	for _, bad := range []string{"http://est.casino.test", "est.casino.test", "https://"} {
		if _, err := FetchCACertsProvisional(context.Background(), bad); err == nil {
			t.Errorf("URL %q: expected error", bad)
		}
	}
}

func TestFingerprintsEqual(t *testing.T) {
	fp := "AB:CD:EF:01"
	for _, other := range []string{"ab:cd:ef:01", "ABCDEF01", "ab cd ef 01", "sha256 Fingerprint=AB:CD:EF:01", "AB-CD-EF-01"} {
		if !FingerprintsEqual(fp, other) {
			t.Errorf("%q should equal %q", other, fp)
		}
	}
	for _, other := range []string{"AB:CD:EF:02", "", "ABCDEF"} {
		if FingerprintsEqual(fp, other) {
			t.Errorf("%q should not equal %q", other, fp)
		}
	}
}
