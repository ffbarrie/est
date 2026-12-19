package estapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/ffbarrie/est/internal/devices"
)

// TestBootstrap_GSAProfile: a machine of a gsa-g2s vendor bootstrapping
// with its factory certificate gets exactly the G2S EGM identity its vendor
// registered — CN = EGM ID, OU = G2S_egm, plus its serial — or nothing.
// estd checks rather than rewrites (the CA must not change CN or OU, GSA
// §2.6.4.2).
func TestBootstrap_GSAProfile(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	ou := []string{devices.OUG2SEGM}

	refused := map[string]pkix.Name{
		"CN is the serial, not the EGM ID": {CommonName: "AG-000123", OrganizationalUnit: ou, SerialNumber: "AG-000123"},
		"another machine's EGM ID":         {CommonName: "ACM_AG-000124", OrganizationalUnit: ou, SerialNumber: "AG-000123"},
		"EGM ID differing in case":         {CommonName: "acm_AG-000123", OrganizationalUnit: ou, SerialNumber: "AG-000123"},
		"no OU":                            {CommonName: "ACM_AG-000123", SerialNumber: "AG-000123"},
		"G2S host role":                    {CommonName: "ACM_AG-000123", OrganizationalUnit: []string{"G2S_host"}, SerialNumber: "AG-000123"},
		"G2S EGM plus PUI role":            {CommonName: "ACM_AG-000123", OrganizationalUnit: []string{devices.OUG2SEGM, "PUI_egm"}, SerialNumber: "AG-000123"},
		"extra attribute (O)":              {CommonName: "ACM_AG-000123", OrganizationalUnit: ou, Organization: []string{"Acme"}, SerialNumber: "AG-000123"},
		"two CNs": {OrganizationalUnit: ou, SerialNumber: "AG-000123",
			ExtraNames: []pkix.AttributeTypeAndValue{{Type: oidCommonName, Value: "ACM_AG-000123"}, {Type: oidCommonName, Value: "ACM_X"}}},
	}
	for name, subject := range refused {
		t.Run(name, func(t *testing.T) {
			csr, _ := csrWithSubject(t, subject)
			if status, _ := f.post(t, "simpleenroll", factoryCert, factoryKey, csr); status != http.StatusForbidden {
				t.Fatalf("status %d, want 403", status)
			}
		})
	}

	t.Run("SANs requested", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:     pkix.Name{CommonName: "ACM_AG-000123", OrganizationalUnit: ou, SerialNumber: "AG-000123"},
			IPAddresses: []net.IP{net.ParseIP("10.0.0.9")},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := f.post(t, "simpleenroll", factoryCert, factoryKey, der); status != http.StatusForbidden {
			t.Fatalf("status %d, want 403", status)
		}
	})

	// The right identity is issued as asked.
	csr, opKey := egmCSR(t, "AG-000123")
	status, cert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if cert.Subject.CommonName != "ACM_AG-000123" || len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != devices.OUG2SEGM {
		t.Errorf("subject %s", cert.Subject)
	}

	// A renewal can't change the role, even keeping the EGM ID.
	host, _ := csrWithSubject(t, pkix.Name{CommonName: "ACM_AG-000123", OrganizationalUnit: []string{"G2S_host"}, SerialNumber: "AG-000123"})
	if status, _ := f.post(t, "simplereenroll", cert, opKey, host); status != http.StatusForbidden {
		t.Errorf("renewal into the G2S host role: status %d, want 403", status)
	}
	noOU, _ := csrWithSubject(t, pkix.Name{CommonName: "ACM_AG-000123", SerialNumber: "AG-000123"})
	if status, _ := f.post(t, "simplereenroll", cert, opKey, noOU); status != http.StatusForbidden {
		t.Errorf("renewal dropping the OU: status %d, want 403", status)
	}
}

// TestBootstrap_GenericProfile: a generic vendor's device gets the CN its
// record names (or its serial) and no OU — never a GSA role, never anything
// it asks for itself.
func TestBootstrap_GenericProfile(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.other.issueFactoryCert(t, "OT-1")
	refused := map[string]pkix.Name{
		"CN is the serial, not the registered common_name": {CommonName: "OT-1", SerialNumber: "OT-1"},
		"a CN of its choosing":                             {CommonName: "admin", SerialNumber: "OT-1"},
		"an OU":                                            {CommonName: "device-OT-1", OrganizationalUnit: []string{"Kiosks"}, SerialNumber: "OT-1"},
		"a GSA role":                                       {CommonName: "device-OT-1", OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: "OT-1"},
		"no serialNumber":                                  {CommonName: "device-OT-1"},
	}
	for name, subject := range refused {
		t.Run(name, func(t *testing.T) {
			csr, _ := csrWithSubject(t, subject)
			if status, _ := f.post(t, "simpleenroll", factoryCert, factoryKey, csr); status != http.StatusForbidden {
				t.Fatalf("status %d, want 403", status)
			}
		})
	}
	csr, _ := egmCSR(t, "OT-1")
	status, cert := f.post(t, "simpleenroll", factoryCert, factoryKey, csr)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if cert.Subject.CommonName != "device-OT-1" || len(cert.Subject.OrganizationalUnit) != 0 || cert.Subject.SerialNumber != "OT-1" {
		t.Errorf("subject %s", cert.Subject)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("EKU %v, want client auth (the default)", cert.ExtKeyUsage)
	}
}

// TestDeviceIdentity_DefaultsToSerial: without a common_name the generic CN
// is the serial number.
func TestDeviceIdentity_DefaultsToSerial(t *testing.T) {
	dev := &devices.Device{SerialNumber: "K-9", Profile: devices.ProfileGeneric}
	csr, _ := csrWithSubject(t, pkix.Name{CommonName: "K-9", SerialNumber: "K-9"})
	parsed, _ := x509.ParseCertificateRequest(csr)
	if err := checkBootstrapSubject(parsed, dev); err != nil {
		t.Errorf("serial as CN refused: %v", err)
	}
	// The subject must carry the serialNumber, even checked on its own.
	csr, _ = csrWithSubject(t, pkix.Name{CommonName: "K-9"})
	parsed, _ = x509.ParseCertificateRequest(csr)
	if err := checkBootstrapSubject(parsed, dev); err == nil {
		t.Error("CSR without serialNumber accepted")
	}
}

func TestCheckKeyPolicy(t *testing.T) {
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		pub crypto.PublicKey
		ok  bool
	}{
		"RSA-1024": {rsa1024.Public(), false},
		"RSA-2048": {rsa2048.Public(), true},
		"P-224":    {p224.Public(), false},
		"P-384":    {p384.Public(), true},
		"Ed25519":  {edPub, false},
	} {
		if err := checkKeyPolicy(tc.pub); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestKeyPolicy_Enforced: a weak key is refused before the CA backend sees
// it, on every enrollment path.
func TestKeyPolicy_Enforced(t *testing.T) {
	f := newVendorTestServer(t, true)
	factoryCert, factoryKey := f.acme.issueFactoryCert(t, "AG-000123")
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ACM_AG-000123", OrganizationalUnit: []string{devices.OUG2SEGM}, SerialNumber: "AG-000123"},
	}, weak)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := f.post(t, "simpleenroll", factoryCert, factoryKey, der); status != http.StatusBadRequest {
		t.Fatalf("RSA-1024 CSR: status %d, want 400", status)
	}
}

// TestCheckNotGSAEndEntity: estd's own certificate may not carry any GSA
// role OU (estd applies this when a vendor uses the gsa-g2s profile).
func TestCheckNotGSAEndEntity(t *testing.T) {
	for _, ou := range [][]string{{"G2S_host"}, {"G2S_egmProxy"}, {"S2S_system"}, {"IT", "PUI_host"}} {
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: "est.casino.test", OrganizationalUnit: ou}}
		if err := CheckNotGSAEndEntity(cert); err == nil || !strings.Contains(err.Error(), "not a GSA end entity") {
			t.Errorf("OU %v: %v", ou, err)
		}
	}
	for _, ou := range [][]string{nil, {"Certificate Services"}, {"g2s_host"}} {
		if err := CheckNotGSAEndEntity(&x509.Certificate{Subject: pkix.Name{OrganizationalUnit: ou}}); err != nil {
			t.Errorf("OU %v refused: %v", ou, err)
		}
	}
}
