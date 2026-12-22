package egm

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
)

// TestProfile: a slot machine requests CN = its EGM ID, OU = G2S_egm.
func TestProfile(t *testing.T) {
	d := Open(t.TempDir())
	if _, err := FactoryCSR(d, "AG-000123", "ACM_000123 "); err != nil { // a trailing space is valid
		t.Fatal(err)
	}
	cn, ous, err := d.Profile.Identity(d)
	if err != nil || cn != "ACM_000123 " || len(ous) != 1 || ous[0] != RoleOU {
		t.Fatalf("identity %q %v, %v", cn, ous, err)
	}
	if id, err := EGMID(d); err != nil || id != "ACM_000123 " {
		t.Errorf("EGMID %q, %v", id, err)
	}
}

func TestFactoryCSR_EGMID(t *testing.T) {
	for _, bad := range []string{"", "ACM", "acm_1", "AC_1", "ACM_" + strings.Repeat("x", 29), "ACM_\t"} {
		if _, err := FactoryCSR(Open(t.TempDir()), "AG-1", bad); err == nil {
			t.Errorf("EGM ID %q accepted", bad)
		}
	}
}

func TestEGMID_Missing(t *testing.T) {
	d := Open(t.TempDir())
	if _, err := d.FactoryCSR("AG-1", nil); err != nil { // a device without an EGM ID
		t.Fatal(err)
	}
	if _, _, err := d.Profile.Identity(d); err == nil {
		t.Error("identity without an EGM ID")
	}
}

func TestCheckNotGSARole(t *testing.T) {
	for _, ou := range [][]string{{"G2S_host"}, {"PUI_host"}, {"IT", "S2S_system"}} {
		if CheckNotGSARole(&x509.Certificate{Subject: pkix.Name{OrganizationalUnit: ou}}) == nil {
			t.Errorf("OU %v accepted", ou)
		}
	}
	for _, ou := range [][]string{nil, {"Certificate Services"}, {"g2s_host"}} {
		if err := CheckNotGSARole(&x509.Certificate{Subject: pkix.Name{OrganizationalUnit: ou}}); err != nil {
			t.Errorf("OU %v: %v", ou, err)
		}
	}
	if Profile.CheckServer == nil {
		t.Error("the EGM profile doesn't check the EST server")
	}
}
