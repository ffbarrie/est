//go:build estddev

package store

import (
	"context"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestForgetDevice(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	fs, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fs.ListDevices(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	put := func(serial int64, vendor, device string) {
		c := genTestCert(t, serial)
		if err := fs.PutCSR(ctx, c.SerialNumber, []byte("csr"), Metadata{}); err != nil {
			t.Fatal(err)
		}
		if err := fs.PutCertificate(ctx, c.SerialNumber, c.Raw, Metadata{Vendor: vendor, DeviceSerial: device}); err != nil {
			t.Fatal(err)
		}
	}
	put(1, "acme", "AG-1")
	put(2, "acme", "AG-1")
	put(3, "acme", "AG-2")
	put(4, "zeta", "AG-1")
	if err := fs.Revoke(ctx, big.NewInt(1), Revocation{RevokedAt: time.Now(), Reason: "superseded"}); err != nil {
		t.Fatal(err)
	}
	if err := fs.Revoke(ctx, big.NewInt(3), Revocation{RevokedAt: time.Now(), Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []ApprovalRequest{
		{Vendor: "acme", DeviceSerial: "AG-1", KeySHA256: "01", State: ApprovalPending},
		{Vendor: "acme", DeviceSerial: "AG-1", KeySHA256: "02", State: ApprovalDenied},
		{Vendor: "acme", DeviceSerial: "AG-3", KeySHA256: "03", State: ApprovalPending}, // approvals only
		{Vendor: "zeta", DeviceSerial: "AG-1", KeySHA256: "04", State: ApprovalPending},
	} {
		if err := fs.CreateApprovalRequest(ctx, a); err != nil {
			t.Fatal(err)
		}
	}

	got, err := fs.ListDevices(ctx)
	want := []DeviceSummary{
		{Vendor: "acme", Device: "AG-1", Certificates: 2, Revoked: 1, Approvals: 2},
		{Vendor: "acme", Device: "AG-2", Certificates: 1, Revoked: 1},
		{Vendor: "acme", Device: "AG-3", Approvals: 1},
		{Vendor: "zeta", Device: "AG-1", Certificates: 1, Approvals: 1},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ListDevices:\n got %+v\nwant %+v (%v)", got, want, err)
	}

	recs, err := fs.DeviceRecords(ctx, "acme", "AG-1")
	if err != nil || len(recs.Certificates) != 2 || len(recs.ApprovalIDs) != 2 ||
		!recs.Certificates[0].Revoked || recs.Certificates[1].Revoked ||
		recs.Certificates[0].Subject != "CN=store-test" || recs.Certificates[0].SerialHex != "1" {
		t.Fatalf("DeviceRecords: %+v %v", recs, err)
	}
	if s := recs.Serials(); len(s) != 2 || s[0].Int64() != 1 || s[1].Int64() != 2 {
		t.Errorf("Serials: %v", s)
	}
	if err := fs.ForgetDevice(ctx, recs); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"csrs", "certs", "revoked"} {
		for _, n := range []int64{1, 2} {
			matches, _ := filepath.Glob(filepath.Join(dir, p, serialHex(big.NewInt(n))+"*"))
			if len(matches) != 0 {
				t.Errorf("left behind: %v", matches)
			}
		}
	}
	got, _ = fs.ListDevices(ctx)
	if !reflect.DeepEqual(got, want[1:]) {
		t.Errorf("after the reset:\n got %+v\nwant %+v", got, want[1:])
	}
	// The others are untouched.
	if _, err := fs.GetCertificate(ctx, big.NewInt(4)); err != nil {
		t.Errorf("other vendor's certificate: %v", err)
	}
	if r, _ := fs.Revocation(ctx, big.NewInt(3)); r == nil {
		t.Error("other device's revocation went")
	}
	if recs, err := fs.DeviceRecords(ctx, "acme", "AG-1"); err != nil || !recs.Empty() {
		t.Errorf("records after reset: %+v %v", recs, err)
	}
	// Again: nothing left, no error. A device with approvals only.
	if err := fs.ForgetDevice(ctx, recs); err != nil {
		t.Errorf("second forget: %v", err)
	}
	recs3, err := fs.DeviceRecords(ctx, "acme", "AG-3")
	if err != nil || len(recs3.ApprovalIDs) != 1 || len(recs3.Certificates) != 0 || recs3.Empty() {
		t.Fatalf("approvals only: %+v %v", recs3, err)
	}
	if err := fs.ForgetDevice(ctx, recs3); err != nil {
		t.Fatal(err)
	}
	if a, _ := fs.ListApprovalRequests(ctx); len(a) != 1 || a[0].Vendor != "zeta" {
		t.Errorf("approvals left: %+v", a)
	}

	// Names that aren't a store's.
	for _, v := range []string{"../x", "", "Acme", "a/b"} {
		if _, err := fs.DeviceRecords(ctx, v, "AG-1"); err == nil {
			t.Errorf("vendor %q accepted", v)
		}
		if err := fs.ForgetDevice(ctx, &DeviceRecords{Vendor: v, Device: "AG-1"}); err == nil {
			t.Errorf("forget vendor %q accepted", v)
		}
	}
	if _, err := fs.DeviceRecords(ctx, "acme", ""); err == nil {
		t.Error("empty device accepted")
	}
	if err := fs.ForgetDevice(ctx, &DeviceRecords{Vendor: "acme", Device: "AG-9", ApprovalIDs: []string{"../../x"}}); err == nil {
		t.Error("bad approval ID accepted")
	}
	// Strays in devices/ are skipped.
	os.WriteFile(filepath.Join(dir, "devices", "acme", "not-hex.tmp-1"), nil, 0o600)
	os.MkdirAll(filepath.Join(dir, "devices", "BAD"), 0o700)
	os.WriteFile(filepath.Join(dir, "devices", "BAD", "41472d31"), []byte(serialHex(big.NewInt(4))+"\n"), 0o600)
	if got, err := fs.ListDevices(ctx); err != nil || len(got) != 2 {
		t.Errorf("with strays: %+v %v", got, err)
	}
}
