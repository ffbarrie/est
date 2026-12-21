package vendorpki

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readCRLBundle splits a CRL file into its certificates and CRLs.
func readCRLBundle(t *testing.T, path string) ([]*x509.Certificate, []*x509.RevocationList) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	var crls []*x509.RevocationList
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		switch b.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			certs = append(certs, c)
		case "X509 CRL":
			c, err := x509.ParseRevocationList(b.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			crls = append(crls, c)
		default:
			t.Fatalf("block %q", b.Type)
		}
	}
	return certs, crls
}

func TestRevokeAndWriteCRL(t *testing.T) {
	pki := initPKI(t)
	issueSerials(t, pki, "AG-1", "AG-2")
	out := filepath.Join(t.TempDir(), "acme-crl.pem")
	root, _, _ := loadCA(pki, rootCertFile, rootKeyFile)
	issuing, _, _ := loadCA(pki, issuingCertFile, issuingKeyFile)

	// Nothing revoked yet: both CRLs empty, number 1.
	info, err := WriteCRL(pki, out, 0)
	if err != nil || info.Number != 1 || info.Revoked != 0 || info.NextUpdate.Sub(time.Now()) < DefaultCRLValidity-time.Minute {
		t.Fatalf("first CRL: %+v %v", info, err)
	}
	certs, crls := readCRLBundle(t, out)
	if len(certs) != 1 || !certs[0].Equal(issuing) || len(crls) != 2 {
		t.Fatalf("bundle: %d certs, %d CRLs", len(certs), len(crls))
	}
	if err := crls[0].CheckSignatureFrom(issuing); err != nil {
		t.Errorf("first CRL isn't the issuing CA's: %v", err)
	}
	if err := crls[1].CheckSignatureFrom(root); err != nil {
		t.Errorf("second CRL isn't the root's: %v", err)
	}

	// Revoke AG-2: its factory certificate's serial, with the reason.
	rec, err := Revoke(pki, "AG-2", RevocationReasons["keyCompromise"])
	if err != nil {
		t.Fatal(err)
	}
	ag2 := readCert(t, filepath.Join(pki, issuedDirName, "AG-2.crt"))
	if rec.CertSerial != ag2.SerialNumber.Text(16) || rec.Reason != 1 {
		t.Errorf("record %+v", rec)
	}
	if _, err := Revoke(pki, "AG-2", 1); !errors.Is(err, ErrAlreadyRevoked) {
		t.Errorf("second revocation: %v", err)
	}
	for _, bad := range []string{"AG-9", "../x", ""} {
		if _, err := Revoke(pki, bad, 1); err == nil {
			t.Errorf("Revoke(%q): accepted", bad)
		}
	}
	list, _ := RevokedFactoryCerts(pki)
	if len(list) != 1 || list[0].DeviceSerial != "AG-2" {
		t.Errorf("on record: %+v", list)
	}

	info, err = WriteCRL(pki, out, time.Hour)
	if err != nil || info.Number != 2 || info.Revoked != 1 || info.NextUpdate.Sub(time.Now()) > time.Hour {
		t.Fatalf("second CRL: %+v %v", info, err)
	}
	_, crls = readCRLBundle(t, out)
	e := crls[0].RevokedCertificateEntries
	if len(e) != 1 || e[0].SerialNumber.Cmp(ag2.SerialNumber) != 0 || e[0].ReasonCode != 1 || crls[0].Number.Int64() != 2 || crls[1].Number.Int64() != 2 {
		t.Errorf("issuing CRL entries %+v, numbers %v %v", e, crls[0].Number, crls[1].Number)
	}
	if len(crls[1].RevokedCertificateEntries) != 0 {
		t.Error("the root CRL revokes something")
	}

	// Revoking another adds to the list; numbers keep going up.
	if _, err := Revoke(pki, "AG-1", RevocationReasons["cessationOfOperation"]); err != nil {
		t.Fatal(err)
	}
	if info, err := WriteCRL(pki, out, 0); err != nil || info.Number != 3 || info.Revoked != 2 {
		t.Errorf("third CRL: %+v %v", info, err)
	}
	if _, err := WriteCRL(t.TempDir(), out, 0); err == nil || !strings.Contains(err.Error(), "root") {
		t.Error("WriteCRL on a non-PKI: accepted")
	}
}
