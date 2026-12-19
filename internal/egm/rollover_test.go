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
