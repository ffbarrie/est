package estclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// enrolledMachine is a commissioned, enrolled machine for est.
func enrolledMachine(t *testing.T, est *fakeEST, vendor testCA) *Device {
	t.Helper()
	m := factoryMachine(t, vendor, "AG-000123")
	commission(t, m, est)
	if _, err := m.BootstrapEnroll(context.Background(), ""); err != nil {
		t.Fatalf("BootstrapEnroll: %v", err)
	}
	return m
}

func TestReenroll(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	keyBefore, _ := os.ReadFile(m.OperatorKeyPath())

	res, err := m.Reenroll(context.Background(), "")
	if err != nil {
		t.Fatalf("Reenroll: %v", err)
	}
	old, renewed := res.Old, res.Renewed
	if old.Equal(renewed) || renewed.Subject.String() != old.Subject.String() {
		t.Errorf("old=%q renewed=%q, want a new certificate for the same subject", old.Subject, renewed.Subject)
	}

	// The machine authenticated with its operator certificate, not the
	// factory one.
	if len(est.reenrollPeers) != 1 || !est.reenrollPeers[0].Equal(old) {
		t.Errorf("reenroll authenticated with %v, want the old operator certificate", est.reenrollPeers)
	}

	// New key, installed with the renewed certificate; no pending key left.
	keyAfter, _ := os.ReadFile(m.OperatorKeyPath())
	if string(keyBefore) == string(keyAfter) {
		t.Error("operator key not rotated")
	}
	se, _ := OpenFileSecureElement(m.OperatorKeyPath())
	if !renewed.PublicKey.(*ecdsa.PublicKey).Equal(se.Public()) {
		t.Error("installed key doesn't match the renewed certificate")
	}
	if stored, _ := m.OperatorCertificate(); !stored.Equal(renewed) {
		t.Error("renewed certificate not installed")
	}
	if _, err := tls.LoadX509KeyPair(m.OperatorChainPath(), m.OperatorKeyPath()); err != nil {
		t.Errorf("renewed chain + key don't load as a TLS pair: %v", err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, OperatorDir, pendingOperatorKeyFile)); !os.IsNotExist(err) {
		t.Error("pending key left behind after a successful renewal")
	}

	// And the renewed identity renews again.
	if _, err := m.Reenroll(context.Background(), ""); err != nil {
		t.Errorf("second Reenroll: %v", err)
	}
}

// TestReenroll_KeepsWholeSubject: a renewal asks for exactly the current
// subject, including attributes the CA added that pkix.Name has no field
// for (here domainComponent); re-encoding old.Subject would drop them and
// the server would refuse the changed identity.
func TestReenroll_KeepsWholeSubject(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	est.setMode("adds-dc")
	m := enrolledMachine(t, est, vendor)
	for i := 0; i < 2; i++ {
		res, err := m.Reenroll(context.Background(), "")
		if err != nil {
			t.Fatalf("Reenroll %d: %v", i+1, err)
		}
		if len(res.Renewed.Subject.Names) != 4 {
			t.Errorf("renewed subject %s has %d attributes, want 4", res.Renewed.Subject, len(res.Renewed.Subject.Names))
		}
	}
}

func TestReenroll_FailureKeepsCurrentIdentity(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	certBefore, _ := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorCertFile))
	keyBefore, _ := os.ReadFile(m.OperatorKeyPath())
	pending := filepath.Join(m.Dir, OperatorDir, pendingOperatorKeyFile)

	for _, mode := range []string{"refuse", "wrong-key", "pending"} {
		est.setMode(mode)
		if _, err := m.Reenroll(context.Background(), ""); err == nil {
			t.Fatalf("%s: expected error", mode)
		}
		certNow, _ := os.ReadFile(filepath.Join(m.Dir, OperatorDir, OperatorCertFile))
		keyNow, _ := os.ReadFile(m.OperatorKeyPath())
		if string(certNow) != string(certBefore) || string(keyNow) != string(keyBefore) {
			t.Fatalf("%s: current identity changed by a failed renewal", mode)
		}
	}
	pendingKey, err := os.ReadFile(pending)
	if err != nil {
		t.Fatalf("pending key not kept for retry: %v", err)
	}

	est.setMode("")
	res, err := m.Reenroll(context.Background(), "")
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	renewed := res.Renewed
	if keyNow, _ := os.ReadFile(m.OperatorKeyPath()); string(keyNow) != string(pendingKey) {
		t.Error("retry did not reuse the pending key")
	}
	if renewed == nil {
		t.Fatal("no renewed certificate")
	}
}

func TestReenroll_Preconditions(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := factoryMachine(t, vendor, "AG-1")
	commission(t, m, est)
	if _, err := m.Reenroll(context.Background(), ""); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("err = %v, want ErrNotEnrolled", err)
	}
}

// TestRAMClear: operator state is erased, the factory identity survives,
// and the machine can be re-commissioned and re-enrolled.
func TestRAMClear(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	factoryBefore, _ := os.ReadFile(m.FactoryChainPath())
	factoryKeyBefore, _ := os.ReadFile(m.FactoryKeyPath())
	oldOp, _ := m.OperatorCertificate()

	if err := m.RAMClear(); err != nil {
		t.Fatalf("RAMClear: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(m.Dir, OperatorDir))
	if err != nil || len(entries) != 0 {
		t.Errorf("operator/ after RAM clear: %v entries, err %v; want empty", len(entries), err)
	}
	if a, _ := m.OperatorTrustAnchor(); a != nil {
		t.Error("trust anchor survived RAM clear")
	}
	if c, _ := m.OperatorCertificate(); c != nil {
		t.Error("operator certificate survived RAM clear")
	}
	if u, _ := m.OperatorServerURL(); u != "" {
		t.Error("EST server URL survived RAM clear")
	}
	factoryAfter, _ := os.ReadFile(m.FactoryChainPath())
	factoryKeyAfter, _ := os.ReadFile(m.FactoryKeyPath())
	if string(factoryAfter) != string(factoryBefore) || string(factoryKeyAfter) != string(factoryKeyBefore) {
		t.Error("factory identity changed by RAM clear")
	}

	if _, err := m.BootstrapEnroll(context.Background(), est.url); !errors.Is(err, ErrNotCommissioned) {
		t.Errorf("enroll right after RAM clear: err = %v, want ErrNotCommissioned", err)
	}
	commission(t, m, est)
	newOp, err := m.BootstrapEnroll(context.Background(), "")
	if err != nil {
		t.Fatalf("re-enroll after RAM clear: %v", err)
	}
	if newOp.Equal(oldOp) {
		t.Error("same operator certificate after RAM clear")
	}
}

func TestRAMClear_RefusesNonMachine(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, OperatorDir, "important.txt")
	if err := os.MkdirAll(filepath.Dir(keep), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := openTest(dir).RAMClear(); err == nil {
		t.Error("expected error for a directory without a factory serial")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error("RAMClear deleted files in a non-machine directory")
	}
}
