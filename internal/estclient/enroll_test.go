package estclient

import (
	"bytes"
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
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeEST is a stand-in for the operator's EST server: TLS with a server
// certificate from the operator CA, /cacerts serving that CA, and
// /simpleenroll requiring a client certificate from the vendor root.
type fakeEST struct {
	url    string
	op     testCA // operator CA
	vendor testCA // vendor root the server trusts for bootstrap

	mu   sync.Mutex
	mode string // "", "refuse", "pending", "wrong-key", "wrong-serial", "foreign-ca", "wrong-role", "wrong-cn", "cacerts-down", "adds-dc"
	hits int

	extraCACerts []*x509.Certificate // served after op.cert from /cacerts (rollover)

	// After cutover (see cutover): the CA issuing certificates, what
	// /cacerts serves instead of op.cert + extraCACerts, the TLS
	// certificate, and the extra root trusted for client certificates.
	issuer     *testCA
	cacerts    []*x509.Certificate
	tlsCert    tls.Certificate
	clientRoot *x509.Certificate

	reenrollPeers []*x509.Certificate // client certificates seen on /simplereenroll
}

func newFakeEST(t *testing.T, vendorRoot testCA) *fakeEST {
	t.Helper()
	f := &fakeEST{op: newCA(t, nil), vendor: vendorRoot}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		mode, served := f.mode, append([]*x509.Certificate{f.op.cert}, f.extraCACerts...)
		if f.cacerts != nil {
			served = f.cacerts
		}
		f.mu.Unlock()
		if mode == "cacerts-down" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", pkcs7CT)
		w.Write(b64(certsOnly(served...)))
	})
	enroll := func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		mode := f.mode
		f.hits++
		f.mu.Unlock()

		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Content-Type") != "application/pkcs10" {
			http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
			return
		}
		body, _ := io.ReadAll(r.Body)
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		if err != nil {
			http.Error(w, "bad base64", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "bad CSR", http.StatusBadRequest)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		if csr.Subject.SerialNumber != peer.Subject.SerialNumber {
			http.Error(w, "CSR serial does not match client certificate", http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/simplereenroll") {
			// Renewal: only an operator-issued certificate, same identity.
			f.mu.Lock()
			clientRoot := f.clientRoot
			f.mu.Unlock()
			if peer.CheckSignatureFrom(f.op.cert) != nil && (clientRoot == nil || peer.CheckSignatureFrom(clientRoot) != nil) {
				http.Error(w, "re-enrollment requires an operator-issued certificate", http.StatusForbidden)
				return
			}
			if csr.Subject.CommonName != peer.Subject.CommonName {
				http.Error(w, "CSR identity does not match", http.StatusForbidden)
				return
			}
			if mode == "adds-dc" && !bytes.Equal(csr.RawSubject, peer.RawSubject) {
				// Like estd, which compares every attribute.
				http.Error(w, "CSR subject does not match", http.StatusForbidden)
				return
			}
			f.mu.Lock()
			f.reenrollPeers = append(f.reenrollPeers, peer)
			f.mu.Unlock()
		}
		switch mode {
		case "refuse":
			http.Error(w, "device is not registered with this operator", http.StatusForbidden)
			return
		case "pending":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusAccepted)
			return
		}

		pub, serial, issuer := csr.PublicKey, csr.Subject.SerialNumber, f.op
		f.mu.Lock()
		if f.issuer != nil {
			issuer = *f.issuer
		}
		f.mu.Unlock()
		switch mode {
		case "wrong-key":
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			pub = other.Public()
		case "wrong-serial":
			serial = "SOMEONE-ELSE"
		case "foreign-ca":
			issuer = newCA(t, nil)
		}
		cn, ou := csr.Subject.CommonName, csr.Subject.OrganizationalUnit
		switch mode {
		case "wrong-role":
			ou = []string{"G2S_host"}
		case "wrong-cn":
			cn = "TST_SOMEONE-ELSE"
		}
		subject := pkix.Name{CommonName: cn, OrganizationalUnit: ou, SerialNumber: serial}
		if mode == "adds-dc" {
			// The CA adds an element (GSA allows that) of a type pkix.Name
			// has no field for: domainComponent.
			subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, Value: "casino"}}
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      subject,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		certDER, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, pub, issuer.key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cert, _ := x509.ParseCertificate(certDER)
		w.Header().Set("Content-Type", pkcs7CT)
		w.Write(b64(certsOnly(cert)))
	}
	mux.HandleFunc("/.well-known/est/simpleenroll", enroll)
	mux.HandleFunc("/.well-known/est/simplereenroll", enroll)

	ts := httptest.NewUnstartedServer(mux)
	f.tlsCert = f.op.serverCert(t)
	ts.TLS = &tls.Config{
		// Rebuilt per connection so cutover can change the server
		// certificate and the trusted client roots mid-test.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			pool := x509.NewCertPool()
			pool.AddCert(vendorRoot.cert)
			pool.AddCert(f.op.cert)
			if f.clientRoot != nil {
				pool.AddCert(f.clientRoot)
			}
			return &tls.Config{
				Certificates: []tls.Certificate{f.tlsCert},
				ClientAuth:   tls.VerifyClientCertIfGiven,
				ClientCAs:    pool,
			}, nil
		},
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f.url = ts.URL
	return f
}

func (f *fakeEST) setMode(m string) { f.mu.Lock(); f.mode = m; f.mu.Unlock() }

// cutover switches the fake server to issuing from next, as estd does in
// the cutover phase of a root rollover: /cacerts serves next, the old
// root and both links, the TLS certificate comes from next with NewWithOld in its chain
// (if withNWO), and certificates from either root may renew.
func (f *fakeEST) cutover(t *testing.T, next testCA, withNWO bool) {
	t.Helper()
	nwo, own := linkCert(t, next, f.op), linkCert(t, f.op, next)
	tc := next.serverCert(t)
	tc.Certificate = tc.Certificate[:1]
	if withNWO {
		tc.Certificate = append(tc.Certificate, nwo.Raw)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuer, f.clientRoot, f.tlsCert = &next, next.cert, tc
	f.cacerts = []*x509.Certificate{next.cert, f.op.cert, nwo, own}
}

// factoryMachine creates a machine with a factory identity from a
// two-tier vendor PKI (root -> issuing -> machine).
func factoryMachine(t *testing.T, vendorRoot testCA, serial string) *Device {
	t.Helper()
	issuing := newCA(t, &vendorRoot)
	m := openTest(filepath.Join(t.TempDir(), serial))
	csrPEM, err := m.FactoryCSR(serial, map[string]string{testIDFile: "TST_" + serial})
	if err != nil {
		t.Fatalf("FactoryCSR: %v", err)
	}
	if err := m.InstallFactoryCert(issuing.signCSR(t, csrPEM, leafOpts{serial: serial}), vendorRoot.cert); err != nil {
		t.Fatalf("InstallFactoryCert: %v", err)
	}
	return m
}

func commission(t *testing.T, m *Device, est *fakeEST) {
	t.Helper()
	cc, err := FetchCACertsProvisional(context.Background(), est.url)
	if err != nil {
		t.Fatalf("FetchCACertsProvisional: %v", err)
	}
	if err := m.InstallOperatorTrust(cc, Fingerprint(est.op.cert)); err != nil {
		t.Fatalf("InstallOperatorTrust: %v", err)
	}
}

func TestBootstrapEnroll(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := factoryMachine(t, vendor, "AG-000123")
	commission(t, m, est)

	if u, err := m.OperatorServerURL(); err != nil || u != est.url {
		t.Fatalf("remembered server URL = %q, %v; want %q", u, err, est.url)
	}

	cert, err := m.BootstrapEnroll(context.Background(), "")
	if err != nil {
		t.Fatalf("BootstrapEnroll: %v", err)
	}
	// The G2S EGM identity: CN = EGM ID, OU = the role, plus the serial.
	if ou := cert.Subject.OrganizationalUnit; cert.Subject.SerialNumber != "AG-000123" || cert.Subject.CommonName != "TST_AG-000123" || len(ou) != 1 || ou[0] != RoleOU {
		t.Errorf("subject = %q", cert.Subject)
	}
	if err := cert.CheckSignatureFrom(est.op.cert); err != nil {
		t.Errorf("not issued by the operator CA: %v", err)
	}

	stored, err := m.OperatorCertificate()
	if err != nil || stored == nil || !stored.Equal(cert) {
		t.Fatalf("OperatorCertificate = %v, %v", stored, err)
	}
	opSE, err := OpenFileSecureElement(m.OperatorKeyPath())
	if err != nil {
		t.Fatalf("open operator key: %v", err)
	}
	if !cert.PublicKey.(*ecdsa.PublicKey).Equal(opSE.Public()) {
		t.Error("operator cert is not for the operator key")
	}
	factorySE, _ := m.SecureElement()
	if opSE.Public().(*ecdsa.PublicKey).Equal(factorySE.Public()) {
		t.Error("operator key must be a new key, not the factory key")
	}
	if _, err := os.Stat(m.OperatorChainPath()); err != nil {
		t.Errorf("chain not stored: %v", err)
	}
	// The stored identity loads as a TLS client credential.
	if _, err := tls.LoadX509KeyPair(m.OperatorChainPath(), m.OperatorKeyPath()); err != nil {
		t.Errorf("operator chain + key don't load as a TLS key pair: %v", err)
	}

	if _, err := m.BootstrapEnroll(context.Background(), ""); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Errorf("second enroll err = %v, want ErrAlreadyEnrolled", err)
	}
}

func TestBootstrapEnroll_Preconditions(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)

	m := factoryMachine(t, vendor, "AG-1")
	if _, err := m.BootstrapEnroll(context.Background(), est.url); !errors.Is(err, ErrNotCommissioned) {
		t.Errorf("uncommissioned err = %v, want ErrNotCommissioned", err)
	}

	bare := openTest(t.TempDir())
	if _, err := bare.FactoryCSR("AG-2", map[string]string{testIDFile: "TST_" + "AG-2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bare.BootstrapEnroll(context.Background(), est.url); !errors.Is(err, ErrNoFactoryIdentity) {
		t.Errorf("no factory cert err = %v, want ErrNoFactoryIdentity", err)
	}
	if est.hits != 0 {
		t.Errorf("server contacted %d times despite unmet preconditions", est.hits)
	}
}

func TestBootstrapEnroll_RefusedThenRetried(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := factoryMachine(t, vendor, "AG-1")
	commission(t, m, est)

	est.setMode("refuse")
	_, err := m.BootstrapEnroll(context.Background(), "")
	var ee *EnrollError
	if !errors.As(err, &ee) || ee.Status != http.StatusForbidden || !strings.Contains(ee.Body, "not registered") {
		t.Fatalf("err = %v, want EnrollError 403", err)
	}
	if c, _ := m.OperatorCertificate(); c != nil {
		t.Fatal("certificate stored after refusal")
	}
	keyBefore, _ := os.ReadFile(m.OperatorKeyPath())

	// The vendor ships the machine; the retry reuses the operator key.
	est.setMode("")
	if _, err := m.BootstrapEnroll(context.Background(), ""); err != nil {
		t.Fatalf("retry: %v", err)
	}
	keyAfter, _ := os.ReadFile(m.OperatorKeyPath())
	if string(keyBefore) != string(keyAfter) {
		t.Error("operator key replaced on retry")
	}
}

func TestBootstrapEnroll_Pending(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := factoryMachine(t, vendor, "AG-1")
	commission(t, m, est)
	est.setMode("pending")

	_, err := m.BootstrapEnroll(context.Background(), "")
	var pe *PendingError
	if !errors.As(err, &pe) || pe.RetryAfter != 120*time.Second {
		t.Fatalf("err = %v, want PendingError(120s)", err)
	}
}

func TestBootstrapEnroll_BadResponses(t *testing.T) {
	for _, mode := range []string{"wrong-key", "wrong-serial", "foreign-ca", "wrong-role", "wrong-cn"} {
		t.Run(mode, func(t *testing.T) {
			vendor := newCA(t, nil)
			est := newFakeEST(t, vendor)
			m := factoryMachine(t, vendor, "AG-1")
			commission(t, m, est)
			est.setMode(mode)
			if _, err := m.BootstrapEnroll(context.Background(), ""); !errors.Is(err, ErrBadEnrollResponse) {
				t.Errorf("err = %v, want ErrBadEnrollResponse", err)
			}
			if c, _ := m.OperatorCertificate(); c != nil {
				t.Error("unacceptable certificate was stored")
			}
		})
	}
}

func TestBootstrapEnroll_ImpostorServer(t *testing.T) {
	vendor := newCA(t, nil)
	real := newFakeEST(t, vendor)
	impostor := newFakeEST(t, vendor) // different operator CA
	m := factoryMachine(t, vendor, "AG-1")
	commission(t, m, real)

	// Pointed at a server whose certificate doesn't chain to the
	// commissioned anchor, the machine refuses at the TLS layer — the
	// factory identity is never presented to it.
	_, err := m.BootstrapEnroll(context.Background(), impostor.url)
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Errorf("err = %v, want TLS trust failure", err)
	}
	if impostor.hits != 0 {
		t.Errorf("impostor reached %d times", impostor.hits)
	}
}

func TestBootstrapEnroll_BadURL(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := factoryMachine(t, vendor, "AG-1")
	commission(t, m, est)
	if _, err := m.BootstrapEnroll(context.Background(), "http://plain.example"); err == nil {
		t.Error("http URL: expected error")
	}
}

// TestESTServerWithGSARole: the certificate service is not a GSA end
// entity. An EST server whose certificate carries a GSA role (here the G2S
// host role) is refused at commissioning and on every later connection.
func TestESTServerWithGSARole(t *testing.T) {
	op := newCA(t, nil)
	host := op.serverCertOU(t, []string{"G2S_host"})

	url := estServer(t, host, 200, pkcs7CT, b64(certsOnly(op.cert)))
	cc, err := FetchCACertsProvisional(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	if err := openTest(t.TempDir()).InstallOperatorTrust(cc, Fingerprint(op.cert)); err == nil || !strings.Contains(err.Error(), "GSA role") {
		t.Fatalf("commissioning against a G2S host certificate: %v", err)
	}

	// Commissioned against a proper server; later the server presents a
	// G2S host certificate from the same operator CA.
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	est.mu.Lock()
	est.tlsCert = est.op.serverCertOU(t, []string{"G2S_host"})
	est.mu.Unlock()
	if _, err := m.UpdateOperatorTrust(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "GSA role") {
		t.Fatalf("connecting to a server with a G2S host certificate: %v", err)
	}
}
