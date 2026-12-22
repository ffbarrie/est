package estapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/ffbarrie/est/internal/devices"
)

var (
	oidCommonName   = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrgUnit      = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidSerialNumber = asn1.ObjectIdentifier{2, 5, 4, 5}
)

// checkBootstrapSubject: a device bootstrapping with its factory
// certificate gets exactly the identity its vendor registered, never what
// it asks for. The CSR subject must be exactly the CN and OUs of
// dev.Identity() (its vendor's identity profile: by default CN = the
// record's common_name or serial and no OU; with gsa-g2s CN = EGM ID,
// OU = G2S_egm) plus the serialNumber, with no other attributes, and the
// CSR must request no extensions (no SANs, nothing a CA that copies
// extensions would pass through). estd checks rather than rewrites the
// identity: some profiles (GSA) forbid the CA to change it.
func checkBootstrapSubject(csr *x509.CertificateRequest, dev *devices.Device) error {
	wantCN, wantOUs := dev.Identity()
	var cns, ous []string
	sn := 0
	for _, a := range csr.Subject.Names {
		v, _ := a.Value.(string)
		switch {
		case a.Type.Equal(oidCommonName):
			cns = append(cns, v)
		case a.Type.Equal(oidOrgUnit):
			ous = append(ous, v)
		case a.Type.Equal(oidSerialNumber):
			sn++ // value already checked against the factory certificate
		default:
			return fmt.Errorf("CSR subject attribute %s is not allowed (%s)", a.Type, describeIdentity(wantCN, wantOUs))
		}
	}
	if len(cns) != 1 || cns[0] != wantCN {
		return fmt.Errorf("CSR CN %q: this device's registered identity is %s", cns, describeIdentity(wantCN, wantOUs))
	}
	sort.Strings(ous)
	want := slices.Clone(wantOUs)
	sort.Strings(want)
	if !slices.Equal(ous, want) {
		return fmt.Errorf("CSR OU %q: this device's registered identity is %s", ous, describeIdentity(wantCN, wantOUs))
	}
	if sn != 1 {
		return errors.New("CSR subject must have exactly one serialNumber")
	}
	if len(csr.Extensions) > 0 {
		return errors.New("CSR must not request extensions (no SANs): the certificate's identity is its registered subject")
	}
	return nil
}

func describeIdentity(cn string, ous []string) string {
	d := fmt.Sprintf("CN=%q", cn)
	for _, ou := range ous {
		d += fmt.Sprintf(", OU=%q", ou)
	}
	return d + ", serialNumber"
}

// checkKeyPolicy refuses weak or unexpected key types before a CSR reaches
// any CA backend: RSA of at least 2048 bits (the usual floor, NIST's 112-bit
// security strength; also the GSA minimum) up to 8192, or ECDSA on P-256,
// P-384 or P-521.
func checkKeyPolicy(pub any) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 || n > 8192 {
			return fmt.Errorf("RSA key of %d bits: must be 2048 to 8192", n)
		}
		return nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		}
		return fmt.Errorf("ECDSA curve %s is not allowed (P-256, P-384, P-521)", k.Curve.Params().Name)
	default:
		return fmt.Errorf("key type %T is not allowed (RSA 2048+ or ECDSA P-256/P-384/P-521)", pub)
	}
}
