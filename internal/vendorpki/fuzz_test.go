package vendorpki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// FuzzSign: the factory CA signing a request from a machine on the line,
// with the serial the line says it's programming. A tampered machine
// controls the CSR bytes; the serial also names a file in the PKI
// directory. Anything issued must be for exactly that serial, never a CA,
// and recorded inside <pki>/issued/ — never anywhere else.
func FuzzSign(f *testing.F) {
	pki := filepath.Join(f.TempDir(), "pki")
	if err := Init(pki, "Acme Gaming", "ACM"); err != nil {
		f.Fatal(err)
	}
	key := newP256(f)
	good := deviceCSR(f, key, pkix.Name{SerialNumber: "AG-000123"})
	f.Add(good, "AG-000123")
	f.Add(good, "AG-000124")   // serial mismatch
	f.Add(good, "../../etc/x") // path-like serial
	f.Add(good[:len(good)/2], "AG-000123")
	f.Add([]byte("junk"), "AG-1")
	f.Add([]byte{}, "")

	var n atomic.Int64 // a fresh EGM ID per attempt, so only the serial and CSR decide
	f.Fuzz(func(t *testing.T, csrDER []byte, serial string) {
		id := fmt.Sprintf("ACM_%d", n.Add(1))
		chain, err := Sign(pki, csrDER, SignOptions{Serial: serial, EGMID: id})
		if err != nil {
			return
		}
		leaf := chain[0]
		if leaf.Subject.SerialNumber != serial || leaf.IsCA || leaf.NotAfter != FactoryCertNotAfter {
			t.Fatalf("issued outside the factory profile: subject %q IsCA %v", leaf.Subject, leaf.IsCA)
		}
		if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
			t.Fatalf("issued with EKU %v", leaf.ExtKeyUsage)
		}
		rec := filepath.Join(pki, "issued", serial+".crt")
		if filepath.Dir(rec) != filepath.Join(pki, "issued") {
			t.Fatalf("issuance record %q is outside issued/", rec)
		}
		if _, err := os.Stat(rec); err != nil {
			t.Fatalf("issuance not recorded at %s: %v", rec, err)
		}
	})
}
