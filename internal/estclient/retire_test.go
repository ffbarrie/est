package estclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// rootValid is a self-signed root valid from notBefore to notAfter.
func rootValid(t *testing.T, notBefore, notAfter time.Time) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{cert: c, key: crypto.Signer(key)}
}

// leafOf is an operator certificate issued by ca.
func leafOf(t *testing.T, ca testCA) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := pem.Decode(ca.signKey(t, key.Public(), leafOpts{serial: "AG-1"}))
	c, _ := x509.ParseCertificate(b.Bytes)
	return c
}

// serverChainOf is the chain a server with a certificate from ca presents.
func serverChainOf(t *testing.T, ca testCA, extra ...*x509.Certificate) []*x509.Certificate {
	t.Helper()
	tc := ca.serverCert(t)
	leaf, err := x509.ParseCertificate(tc.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return append([]*x509.Certificate{leaf}, extra...)
}

func certNames(cs []*x509.Certificate, names map[*x509.Certificate]string) []string {
	var out []string
	for _, c := range cs {
		for k, n := range names {
			if k.Equal(c) {
				out = append(out, n)
			}
		}
	}
	return out
}

// TestRetiredAnchors: which operator roots a machine stops trusting, given
// what an authenticated /cacerts offers.
func TestRetiredAnchors(t *testing.T) {
	now := time.Now()
	old, next := newCA(t, nil), newCA(t, nil)
	expired := rootValid(t, now.Add(-2*time.Hour), now.Add(-time.Minute))
	fromOld, fromNext, fromExpired := leafOf(t, old), leafOf(t, next), leafOf(t, expired)
	names := map[*x509.Certificate]string{old.cert: "old", next.cert: "next", expired.cert: "expired"}
	tlsFromOld, tlsFromNext := serverChainOf(t, old), serverChainOf(t, next)
	tlsFromNextWithNWO := serverChainOf(t, next, linkCert(t, next, old))
	issuing := newCA(t, &next)
	tlsViaIntermediate := serverChainOf(t, issuing, issuing.cert)
	for _, tc := range []struct {
		name        string
		anchors     []*x509.Certificate
		offered     []*x509.Certificate
		current     *x509.Certificate
		serverChain []*x509.Certificate
		dropped     []string
	}{
		{"retired, server certificate from the new root", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromNext, tlsFromNext, []string{"old"}},
		{"retired, server still carries NewWithOld", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromNext, tlsFromNextWithNWO, []string{"old"}},
		{"retired, server certificate via an intermediate", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromNext, tlsViaIntermediate, []string{"old"}},
		{"retired, but server certificate still from the old root", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromNext, tlsFromOld, nil},
		{"cutover: both offered", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert, old.cert}, fromNext, nil, nil},
		{"retired: old no longer offered", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromNext, nil, []string{"old"}},
		{"retired, not enrolled yet", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, nil, nil, []string{"old"}},
		{"retired, but current cert still from old", []*x509.Certificate{old.cert, next.cert}, []*x509.Certificate{next.cert}, fromOld, nil, nil},
		{"expired root, though still offered", []*x509.Certificate{expired.cert, next.cert}, []*x509.Certificate{next.cert, expired.cert}, fromNext, nil, []string{"expired"}},
		{"expired root issued the (expired) current cert", []*x509.Certificate{expired.cert, next.cert}, []*x509.Certificate{next.cert}, fromExpired, nil, []string{"expired"}},
		{"nothing we trust offered: keep all", []*x509.Certificate{old.cert}, []*x509.Certificate{next.cert}, fromOld, nil, nil},
		{"only expired roots offered: keep all", []*x509.Certificate{old.cert, expired.cert}, []*x509.Certificate{expired.cert}, nil, nil, nil},
		{"empty /cacerts: keep all", []*x509.Certificate{old.cert, next.cert}, nil, fromNext, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keep, drop := retiredAnchors(tc.anchors, tc.offered, tc.current, tc.serverChain, now)
			if got := certNames(drop, names); len(got) != len(tc.dropped) || (len(got) > 0 && got[0] != tc.dropped[0]) {
				t.Errorf("dropped %v, want %v", got, tc.dropped)
			}
			if len(keep)+len(drop) != len(tc.anchors) || len(keep) == 0 {
				t.Errorf("kept %d + dropped %d of %d anchors", len(keep), len(drop), len(tc.anchors))
			}
		})
	}
}

// retire switches the fake server to the state after the operator retires
// the old root: /cacerts serves only the new root.
func (f *fakeEST) retire(next testCA) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cacerts = []*x509.Certificate{next.cert}
}

// TestRetirement_EndToEnd: prepare, cutover, renewal from the new root,
// then retirement: the machine stops trusting the old root, keeps renewing.
func TestRetirement_EndToEnd(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	old, next := est.op, newCA(t, nil)
	est.cutover(t, next, true)
	if res, err := m.Reenroll(context.Background(), ""); err != nil || len(res.AdoptedAnchors) != 1 || len(res.DroppedAnchors) != 0 {
		t.Fatalf("renewal after cutover: %v, adopted %d dropped %d", err, len(res.AdoptedAnchors), len(res.DroppedAnchors))
	}

	// The next renewal notices the retirement, drops the old root, and
	// renews from the new one.
	est.retire(next)
	res, err := m.Reenroll(context.Background(), "")
	if err != nil || len(res.AdoptedAnchors) != 0 || len(res.DroppedAnchors) != 1 || !res.DroppedAnchors[0].Equal(old.cert) {
		t.Fatalf("renewal at retirement: %v, adopted %d, dropped %v", err, len(res.AdoptedAnchors), res.DroppedAnchors)
	}
	anchors, _ := m.OperatorTrustAnchors()
	if len(anchors) != 1 || !anchors[0].Equal(next.cert) {
		t.Fatalf("anchors after retirement: %d", len(anchors))
	}
	// Renewal works with the new root alone, and nothing more changes.
	if res, err = m.Reenroll(context.Background(), ""); err != nil || res.Renewed.CheckSignatureFrom(next.cert) != nil || len(res.AdoptedAnchors)+len(res.DroppedAnchors) != 0 {
		t.Fatalf("renewal after retirement: %v", err)
	}
	if up, err := m.UpdateOperatorTrust(context.Background(), ""); err != nil || len(up.Adopted)+len(up.Dropped) != 0 {
		t.Fatalf("trust update after retirement: %v, %+v", err, up)
	}
}

// TestRetirement_KeepsIssuerOfCurrentCert: the operator retired the old
// root before this machine renewed; it adopts the new root but keeps the
// old one, which its current certificate still chains to.
func TestRetirement_KeepsIssuerOfCurrentCert(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	old, next := est.op, newCA(t, nil)
	est.cutover(t, next, true)
	est.mu.Lock()
	est.cacerts = []*x509.Certificate{next.cert, linkCert(t, next, old)} // old root gone, NewWithOld still there
	est.mu.Unlock()
	up, err := m.UpdateOperatorTrust(context.Background(), "")
	if err != nil || len(up.Adopted) != 1 || len(up.Dropped) != 0 {
		t.Fatalf("%v, %+v", err, up)
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 2 {
		t.Fatalf("anchors: %d, want old and new", len(anchors))
	}
}

// TestRetirement_SleptThroughRollover: a machine that trusts only the old
// root meets a server that no longer offers it nor a link to the new one.
// It can't adopt anything, and it doesn't drop the only root it has.
func TestRetirement_SleptThroughRollover(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	old, next := est.op, newCA(t, nil)
	est.cutover(t, next, true) // TLS chain still has NewWithOld, so it connects
	est.retire(next)
	up, err := m.UpdateOperatorTrust(context.Background(), "")
	if err != nil || len(up.Adopted)+len(up.Dropped) != 0 {
		t.Fatalf("%v, %+v", err, up)
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 1 || !anchors[0].Equal(old.cert) {
		t.Fatal("the only root was dropped")
	}
}

// TestRetirement_ServerCertStillFromOldRoot: the operator retired the old
// root but estd's TLS certificate still comes from it. Dropping the old
// root would lock the machine out at its next connection, so it keeps it.
func TestRetirement_ServerCertStillFromOldRoot(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	old, next := est.op, newCA(t, nil)
	est.cutover(t, next, true)
	if _, err := m.Reenroll(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	est.retire(next)
	est.mu.Lock()
	est.tlsCert = old.serverCert(t)
	est.mu.Unlock()
	up, err := m.UpdateOperatorTrust(context.Background(), "")
	if err != nil || len(up.Dropped) != 0 {
		t.Fatalf("%v, dropped %d", err, len(up.Dropped))
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 2 {
		t.Fatalf("anchors: %d, want both", len(anchors))
	}
	// Once estd's certificate comes from the new root, the old one goes.
	est.mu.Lock()
	est.tlsCert = next.serverCert(t)
	est.mu.Unlock()
	if up, err = m.UpdateOperatorTrust(context.Background(), ""); err != nil || len(up.Dropped) != 1 || !up.Dropped[0].Equal(old.cert) {
		t.Fatalf("after reissuing the server certificate: %v, %+v", err, up)
	}
}
