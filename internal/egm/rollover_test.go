package egm

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// linkCert certifies subject's exact name and key as a CA, signed by
// issuer: NewWithOld is linkCert(newRoot, oldRoot), OldWithNew is
// linkCert(oldRoot, newRoot). Built inline because egm must not import
// estd's internal/ca.
func linkCert(t testing.TB, subject, issuer testCA) *x509.Certificate {
	t.Helper()
	return linkCertValid(t, subject, issuer, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func linkCertValid(t testing.TB, subject, issuer testCA, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		RawSubject:            subject.cert.RawSubject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.cert, subject.cert.PublicKey, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// renamedLink is a link carrying subject's key under a different name.
func renamedLink(t testing.TB, subject, issuer testCA, cn string) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}, issuer.cert, subject.cert.PublicKey, issuer.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestFindNewAnchors(t *testing.T) {
	old, next, attacker := newCA(t, nil), newCA(t, nil), newCA(t, nil)
	nwo := linkCert(t, next, old)         // genuine: old vouches for next
	forged := linkCert(t, next, attacker) // next's name and key, signed by someone else
	attackerLink := linkCert(t, attacker, old)
	anchors := []*x509.Certificate{old.cert}
	now := time.Now()

	for _, tc := range []struct {
		name  string
		certs []*x509.Certificate
		want  *x509.Certificate
	}{
		{"linked new root", []*x509.Certificate{old.cert, next.cert, nwo}, next.cert},
		{"new root, no link", []*x509.Certificate{old.cert, next.cert}, nil},
		{"link signed by another root", []*x509.Certificate{old.cert, next.cert, forged, attacker.cert}, nil},
		// The link names a different root than the one offered: it vouches
		// for attacker's key, not next's.
		{"link for another root's key", []*x509.Certificate{old.cert, next.cert, attackerLink}, nil},
		{"link alone, no new root", []*x509.Certificate{old.cert, nwo}, nil},
		// Right key, but vouched for under another name: the link must
		// certify the root's exact subject, as RFC 7030 §4.1.3 defines.
		{"link under another name", []*x509.Certificate{old.cert, next.cert, renamedLink(t, next, old, "Some Other CA")}, nil},
		{"only the current root", []*x509.Certificate{old.cert}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := findNewAnchors(tc.certs, anchors, now)
			if tc.want == nil {
				if len(got) != 0 {
					t.Fatalf("adopted %d roots, want none", len(got))
				}
				return
			}
			if len(got) != 1 || !got[0].Equal(tc.want) {
				t.Fatalf("adopted %v, want the linked root", got)
			}
		})
	}

	// Already trusted: nothing new. Expired link: nothing.
	if got := findNewAnchors([]*x509.Certificate{old.cert, next.cert, nwo}, []*x509.Certificate{old.cert, next.cert}, now); len(got) != 0 {
		t.Error("re-adopted a root already trusted")
	}
	// The roots are still valid; only the link has expired.
	expired := linkCertValid(t, next, old, now.Add(-2*time.Hour), now.Add(-time.Minute))
	if got := findNewAnchors([]*x509.Certificate{old.cert, next.cert, expired}, anchors, now); len(got) != 0 {
		t.Error("adopted through an expired link")
	}
}

// rolloverEST is a fake EST server mid-rollover: /cacerts offers the old
// root, the new root, and both links. The TLS certificate still comes from
// the old root, as it does until cutover.
func rolloverEST(t *testing.T) (est *fakeEST, vendor, next testCA) {
	vendor = newCA(t, nil)
	est = newFakeEST(t, vendor)
	next = newCA(t, nil)
	est.extraCACerts = []*x509.Certificate{next.cert, linkCert(t, next, est.op), linkCert(t, est.op, next)}
	return est, vendor, next
}

func TestReenroll_AdoptsRolloverRoot(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor) // commissioned before the rollover started

	next := newCA(t, nil)
	est.mu.Lock()
	est.extraCACerts = []*x509.Certificate{next.cert, linkCert(t, next, est.op), linkCert(t, est.op, next)}
	est.mu.Unlock()

	res, err := m.Reenroll(context.Background(), "")
	if err != nil {
		t.Fatalf("Reenroll: %v", err)
	}
	if res.TrustUpdateErr != nil || len(res.AdoptedAnchors) != 1 || !res.AdoptedAnchors[0].Equal(next.cert) {
		t.Fatalf("adopted %v (err %v), want the new root", res.AdoptedAnchors, res.TrustUpdateErr)
	}
	anchors, _ := m.OperatorTrustAnchors()
	if len(anchors) != 2 || !anchors[0].Equal(est.op.cert) || !anchors[1].Equal(next.cert) {
		t.Fatalf("anchors after adoption: %d", len(anchors))
	}
	if a, _ := m.OperatorTrustAnchor(); !a.Equal(est.op.cert) {
		t.Error("the commissioned anchor changed")
	}

	// Idempotent: the next renewal (or cacerts-update) adopts nothing.
	res, err = m.Reenroll(context.Background(), "")
	if err != nil || len(res.AdoptedAnchors) != 0 {
		t.Fatalf("second renewal: adopted %d, err %v", len(res.AdoptedAnchors), err)
	}
	if adopted, err := m.UpdateOperatorTrust(context.Background(), ""); err != nil || len(adopted) != 0 {
		t.Fatalf("UpdateOperatorTrust after adoption: %d, %v", len(adopted), err)
	}
}

func TestUpdateOperatorTrust_RefusesUnlinkedRoot(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	impostor, attacker := newCA(t, nil), newCA(t, nil)
	est.mu.Lock()
	// A new root vouched for only by a root the machine doesn't trust.
	est.extraCACerts = []*x509.Certificate{impostor.cert, linkCert(t, impostor, attacker), attacker.cert}
	est.mu.Unlock()

	adopted, err := m.UpdateOperatorTrust(context.Background(), "")
	if err != nil || len(adopted) != 0 {
		t.Fatalf("adopted %d, err %v", len(adopted), err)
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 1 {
		t.Fatalf("anchors changed: %d", len(anchors))
	}
}

func TestReenroll_TrustUpdateFailureDoesNotBlockRenewal(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	est.setMode("cacerts-down")

	res, err := m.Reenroll(context.Background(), "")
	if err != nil {
		t.Fatalf("renewal blocked by the rollover check: %v", err)
	}
	if res.TrustUpdateErr == nil || res.Renewed == nil {
		t.Fatalf("TrustUpdateErr %v, renewed %v", res.TrustUpdateErr, res.Renewed)
	}
}

func TestCommissioning_DuringRollover(t *testing.T) {
	est, _, next := rolloverEST(t)

	install := func(t *testing.T, fp string) []*x509.Certificate {
		t.Helper()
		m := Open(t.TempDir())
		cc, err := FetchCACertsProvisional(context.Background(), est.url)
		if err != nil {
			t.Fatal(err)
		}
		if len(cc.Candidates) != 2 {
			t.Fatalf("%d candidates, want old and new root", len(cc.Candidates))
		}
		if err := m.InstallOperatorTrust(cc, fp); err != nil {
			t.Fatalf("InstallOperatorTrust: %v", err)
		}
		anchors, _ := m.OperatorTrustAnchors()
		return anchors
	}

	// Confirming either root works: each vouches for the other, and the
	// confirmed one comes first. The server (TLS from the old root)
	// verifies in both cases.
	if a := install(t, Fingerprint(est.op.cert)); len(a) != 2 || !a[0].Equal(est.op.cert) || !a[1].Equal(next.cert) {
		t.Errorf("confirming the old root: anchors %d", len(a))
	}
	if a := install(t, Fingerprint(next.cert)); len(a) != 2 || !a[0].Equal(next.cert) || !a[1].Equal(est.op.cert) {
		t.Errorf("confirming the new root: anchors %d", len(a))
	}

	// A second root nobody vouches for is ignored, not trusted.
	est.mu.Lock()
	est.extraCACerts = []*x509.Certificate{newCA(t, nil).cert}
	est.mu.Unlock()
	if a := install(t, Fingerprint(est.op.cert)); len(a) != 1 || !a[0].Equal(est.op.cert) {
		t.Errorf("unlinked second root: anchors %d", len(a))
	}
	if err := Open(t.TempDir()).InstallOperatorTrust(&CACerts{Candidates: []*x509.Certificate{est.op.cert}}, "00:11"); err == nil {
		t.Error("wrong fingerprint accepted")
	}
}

func TestUpdateOperatorTrust_NotCommissioned(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, OperatorDir), 0o750)
	if _, err := Open(dir).UpdateOperatorTrust(context.Background(), "https://est.casino.test"); err != ErrNotCommissioned {
		t.Fatalf("err = %v, want ErrNotCommissioned", err)
	}
}

// TestCutover_MachineThatNeverAdopted: the operator cut over before this
// machine adopted the new root. It still trusts only the old root, yet its
// next renewal must adopt the new root (via NewWithOld in estd's TLS chain
// and /cacerts) and accept a certificate issued by it.
func TestCutover_MachineThatNeverAdopted(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	old := est.op
	next := newCA(t, nil)
	est.cutover(t, next, true)

	res, err := m.Reenroll(context.Background(), "")
	if err != nil {
		t.Fatalf("Reenroll after cutover: %v", err)
	}
	if len(res.AdoptedAnchors) != 1 || !res.AdoptedAnchors[0].Equal(next.cert) {
		t.Fatalf("adopted %v (err %v), want the new root", res.AdoptedAnchors, res.TrustUpdateErr)
	}
	if res.Renewed.CheckSignatureFrom(next.cert) != nil {
		t.Fatal("renewed certificate is not from the new root")
	}
	// It authenticated with its pre-cutover certificate, from the old root.
	if peers := est.reenrollPeers; len(peers) != 1 || peers[0].CheckSignatureFrom(old.cert) != nil {
		t.Fatal("renewal did not authenticate with the old-root certificate")
	}

	// And it renews again with the new-root certificate.
	if _, err := m.Reenroll(context.Background(), ""); err != nil {
		t.Fatalf("second renewal: %v", err)
	}
}

// TestCutover_ServerChainWithoutNewWithOld shows why estd refuses to start
// with such a TLS certificate: a machine that trusts only the old root
// can't authenticate the server, so it can neither adopt nor renew. It
// fails safely: nothing about its identity changes.
func TestCutover_ServerChainWithoutNewWithOld(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	before, _ := m.OperatorCertificate()
	est.cutover(t, newCA(t, nil), false)

	res, err := m.Reenroll(context.Background(), "")
	if err == nil {
		t.Fatal("renewal succeeded against a server the machine can't authenticate")
	}
	if res == nil || res.TrustUpdateErr == nil || len(res.AdoptedAnchors) != 0 {
		t.Fatalf("result %+v", res)
	}
	if after, _ := m.OperatorCertificate(); !after.Equal(before) {
		t.Fatal("operator certificate changed")
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 1 {
		t.Fatalf("anchors: %d", len(anchors))
	}
}

// TestCutover_MachineThatAdopted needs nothing from the server chain: it
// already trusts the new root.
func TestCutover_MachineThatAdopted(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	m := enrolledMachine(t, est, vendor)
	next := newCA(t, nil)
	est.mu.Lock()
	est.extraCACerts = []*x509.Certificate{next.cert, linkCert(t, next, est.op), linkCert(t, est.op, next)}
	est.mu.Unlock()
	if adopted, err := m.UpdateOperatorTrust(context.Background(), ""); err != nil || len(adopted) != 1 {
		t.Fatalf("prepare phase: adopted %d, %v", len(adopted), err)
	}

	est.cutover(t, next, false)
	res, err := m.Reenroll(context.Background(), "")
	if err != nil || len(res.AdoptedAnchors) != 0 || res.Renewed.CheckSignatureFrom(next.cert) != nil {
		t.Fatalf("renewal after cutover: %+v, %v", res, err)
	}
}

// TestCutover_CommissionedAfterwards: /cacerts offers both roots until the
// old one is retired. The technician confirms the new root (the published
// fingerprint after cutover); the old one is trusted too, because the new
// root vouches for it (OldWithNew). The machine enrolls under the new root.
func TestCutover_CommissionedAfterwards(t *testing.T) {
	vendor := newCA(t, nil)
	est := newFakeEST(t, vendor)
	next := newCA(t, nil)
	est.cutover(t, next, true)

	m := factoryMachine(t, vendor, "AG-000123")
	cc, err := FetchCACertsProvisional(context.Background(), est.url)
	if err != nil {
		t.Fatal(err)
	}
	if len(cc.Candidates) != 2 {
		t.Fatalf("%d candidates, want the new and the old root", len(cc.Candidates))
	}
	if err := m.InstallOperatorTrust(cc, Fingerprint(next.cert)); err != nil {
		t.Fatal(err)
	}
	if anchors, _ := m.OperatorTrustAnchors(); len(anchors) != 2 || !anchors[0].Equal(next.cert) || !anchors[1].Equal(est.op.cert) {
		t.Fatalf("anchors: %d, want the new root first, then the old", len(anchors))
	}
	cert, err := m.BootstrapEnroll(context.Background(), "")
	if err != nil || cert.CheckSignatureFrom(next.cert) != nil {
		t.Fatalf("enroll after cutover: %v", err)
	}
}
