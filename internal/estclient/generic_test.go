package estclient

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// genericDevice: a generic-profile device with a factory identity from a
// two-tier vendor PKI, the line programming files (e.g. common-name).
func genericDevice(t *testing.T, vendorRoot testCA, serial string, files map[string]string) *Device {
	t.Helper()
	issuing := newCA(t, &vendorRoot)
	d := Open(filepath.Join(t.TempDir(), serial))
	csrPEM, err := d.FactoryCSR(serial, files)
	if err != nil {
		t.Fatalf("FactoryCSR: %v", err)
	}
	if err := d.InstallFactoryCert(issuing.signCSR(t, csrPEM, leafOpts{serial: serial}), vendorRoot.cert); err != nil {
		t.Fatalf("InstallFactoryCert: %v", err)
	}
	return d
}

// TestGenericProfile: a generic device requests and accepts exactly CN =
// its factory common name (or its serial) with no OU, through bootstrap and
// renewal.
func TestGenericProfile(t *testing.T) {
	for name, tc := range map[string]struct {
		files  map[string]string
		wantCN string
	}{
		"serial as CN":     {nil, "K-1"},
		"factory-set name": {map[string]string{CommonNameFile: "kiosk-1.floor"}, "kiosk-1.floor"},
	} {
		t.Run(name, func(t *testing.T) {
			vendor := newCA(t, nil)
			est := newFakeEST(t, vendor)
			d := genericDevice(t, vendor, "K-1", tc.files)
			if d.Profile.Name != "device" {
				t.Fatalf("profile %q", d.Profile.Name)
			}
			commission(t, d, est)
			cert, err := d.BootstrapEnroll(context.Background(), "")
			if err != nil {
				t.Fatalf("BootstrapEnroll: %v", err)
			}
			if cert.Subject.CommonName != tc.wantCN || len(cert.Subject.OrganizationalUnit) != 0 || cert.Subject.SerialNumber != "K-1" {
				t.Errorf("issued %s", cert.Subject)
			}
			res, err := d.Reenroll(context.Background(), "")
			if err != nil || res.Renewed.Subject.CommonName != tc.wantCN {
				t.Fatalf("Reenroll: %v", err)
			}
		})
	}
}

// TestGenericProfile_RefusesOtherIdentity: an issued certificate with an
// OU, or another CN, isn't this device's.
func TestGenericProfile_RefusesOtherIdentity(t *testing.T) {
	for _, mode := range []string{"wrong-role", "wrong-cn"} {
		t.Run(mode, func(t *testing.T) {
			vendor := newCA(t, nil)
			est := newFakeEST(t, vendor)
			d := genericDevice(t, vendor, "K-1", nil)
			commission(t, d, est)
			est.setMode(mode)
			if _, err := d.BootstrapEnroll(context.Background(), ""); !errors.Is(err, ErrBadEnrollResponse) {
				t.Fatalf("err = %v, want ErrBadEnrollResponse", err)
			}
		})
	}
}

// TestGenericProfile_NoGSARules: GSA's EST-server role check belongs to the
// GSA profile; a generic device doesn't apply it.
func TestGenericProfile_NoGSARules(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	est.mu.Lock()
	est.tlsCert = est.op.serverCertOU(t, []string{"G2S_host"})
	est.mu.Unlock()
	d := genericDevice(t, vendor, "K-1", nil)
	commission(t, d, est)
	if _, err := d.BootstrapEnroll(context.Background(), ""); err != nil {
		t.Fatalf("BootstrapEnroll: %v", err)
	}
}

func TestCheckCommonName(t *testing.T) {
	for _, ok := range []string{"K-1", "kiosk 1 (east)", strings.Repeat("x", 64)} {
		if err := CheckCommonName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " lead", "trail ", strings.Repeat("x", 65), "tab\there", "kiоsk"} {
		if err := CheckCommonName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestFactoryCSR_FileNames: the line's extra factory files can't collide
// with the device's own.
func TestFactoryCSR_FileNames(t *testing.T) {
	for _, name := range []string{"", "a/b", `a\b`, SerialFile, FactoryKeyFile, "idevid-other"} {
		if _, err := Open(t.TempDir()).FactoryCSR("K-1", map[string]string{name: "x"}); err == nil {
			t.Errorf("file name %q accepted", name)
		}
	}
}

// TestNoProfile: a Device without a profile can't enroll.
func TestNoProfile(t *testing.T) {
	d := &Device{Dir: t.TempDir()}
	if _, _, err := d.identity(); err == nil {
		t.Error("identity without a profile")
	}
}
