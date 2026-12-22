package devices

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testSigner is a vendor root and a metadata signer under it.
type testSigner struct {
	root    *x509.Certificate
	rootKey crypto.Signer
	leaf    *x509.Certificate
	key     crypto.Signer
	alg     string
}

var serialCounter int64 = 100

func mkCert(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	serialCounter++
	tmpl.SerialNumber = big.NewInt(serialCounter)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newRoot(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Acme Device Root CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, nil, k.Public(), k), k
}

// signerTemplate is a valid metadata signer's certificate template.
func signerTemplate() *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: "Acme Metadata Signer"}, KeyUsage: x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDDocumentSigning}, BasicConstraintsValid: true}
}

func newTestSigner(t *testing.T, alg string, edit func(*x509.Certificate)) testSigner {
	t.Helper()
	root, rootKey := newRoot(t)
	var key crypto.Signer
	switch alg {
	case "ES256":
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		key, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ES512":
		key, _ = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "RS256", "PS256":
		key, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	tmpl := signerTemplate()
	if edit != nil {
		edit(tmpl)
	}
	return testSigner{root: root, rootKey: rootKey, leaf: mkCert(t, tmpl, root, key.Public(), rootKey), key: key, alg: alg}
}

// sign makes a signed metadata file of payload (any JSON value).
func (s testSigner) sign(t *testing.T, payload any) []byte {
	t.Helper()
	return s.signWith(t, map[string]any{"alg": s.alg, "typ": SignedMetadataType, "x5c": []string{base64.StdEncoding.EncodeToString(s.leaf.Raw)}}, payload)
}

func (s testSigner) signWith(t *testing.T, header map[string]any, payload any) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding
	h, _ := json.Marshal(header)
	var p []byte
	if raw, ok := payload.([]byte); ok {
		p = raw
	} else {
		p, _ = json.Marshal(payload)
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sig := jwsSign(t, s.alg, s.key, []byte(input))
	out, _ := json.Marshal(map[string]string{"protected": b64.EncodeToString(h), "payload": b64.EncodeToString(p), "signature": b64.EncodeToString(sig)})
	return out
}

func jwsSign(t *testing.T, alg string, key crypto.Signer, input []byte) []byte {
	t.Helper()
	var h crypto.Hash
	var digest []byte
	switch alg {
	case "ES256", "RS256", "PS256":
		s := sha256.Sum256(input)
		h, digest = crypto.SHA256, s[:]
	case "ES384":
		s := sha512.Sum384(input)
		h, digest = crypto.SHA384, s[:]
	case "ES512":
		s := sha512.Sum512(input)
		h, digest = crypto.SHA512, s[:]
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		sig := make([]byte, 2*size)
		r.FillBytes(sig[:size])
		s.FillBytes(sig[size:])
		return sig
	case *rsa.PrivateKey:
		var opts crypto.SignerOpts = h
		if alg == "PS256" {
			opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
		}
		sig, err := k.Sign(rand.Reader, digest, opts)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	t.Fatalf("key %T", key)
	return nil
}

func payload(seq uint64, devices ...map[string]any) map[string]any {
	if devices == nil {
		devices = []map[string]any{}
	}
	return map[string]any{"operator": "dev-casino", "sequence": seq, "issued_at": time.Now().UTC().Add(-time.Minute), "devices": devices}
}

func acmeDevice(serial string) map[string]any {
	return map[string]any{"serial_number": serial, "egm_id": "ACM_" + serial}
}

func TestVerifySignedMetadata_Algorithms(t *testing.T) {
	for _, alg := range []string{"ES256", "ES384", "ES512", "RS256", "PS256"} {
		s := newTestSigner(t, alg, nil)
		sm, err := VerifySignedMetadata(s.sign(t, payload(7, acmeDevice("AG-1"))), []*x509.Certificate{s.root}, "dev-casino", time.Now())
		if err != nil {
			t.Errorf("%s: %v", alg, err)
			continue
		}
		if sm.Operator != "dev-casino" || sm.Sequence != 7 || len(sm.Devices) != 1 || sm.Devices[0].SerialNumber != "AG-1" ||
			len(sm.Digest) != 64 || !sm.Signer.Equal(s.leaf) {
			t.Errorf("%s: %+v", alg, sm)
		}
	}
}

func TestVerifySignedMetadata_Refusals(t *testing.T) {
	s := newTestSigner(t, "ES256", nil)
	anchors := []*x509.Certificate{s.root}
	good := s.sign(t, payload(1))
	b64 := base64.RawURLEncoding
	var jws map[string]string
	_ = json.Unmarshal(good, &jws)
	reassemble := func(edit func(m map[string]string)) []byte {
		m := map[string]string{}
		for k, v := range jws {
			m[k] = v
		}
		edit(m)
		out, _ := json.Marshal(m)
		return out
	}
	x5c := []string{base64.StdEncoding.EncodeToString(s.leaf.Raw)}
	otherRoot, _ := newRoot(t)

	for name, tc := range map[string]struct {
		data    []byte
		anchors []*x509.Certificate
		want    string
	}{
		"payload swapped": {reassemble(func(m map[string]string) {
			p, _ := json.Marshal(payload(9))
			m["payload"] = b64.EncodeToString(p)
		}), nil, "bad signature"},
		"signature cut":      {reassemble(func(m map[string]string) { m["signature"] = m["signature"][:20] }), nil, "bad signature"},
		"padded base64":      {reassemble(func(m map[string]string) { m["signature"] += "=" }), nil, "base64url"},
		"unprotected header": {reassemble(func(m map[string]string) { m["header"] = "x" }), nil, "unknown field"},
		"trailing data":      {append(append([]byte{}, good...), []byte(` {}`)...), nil, "trailing"},
		"other operator": {s.sign(t, map[string]any{"operator": "other-casino", "sequence": 1, "issued_at": time.Now(), "devices": []any{}}),
			nil, `for operator "other-casino"`},
		"no operator":    {s.sign(t, map[string]any{"sequence": 1, "issued_at": time.Now(), "devices": []any{}}), nil, "no operator"},
		"sequence 0":     {s.sign(t, payload(0)), nil, "no sequence"},
		"no issued_at":   {s.sign(t, map[string]any{"operator": "dev-casino", "sequence": 1, "devices": []any{}}), nil, "no issued_at"},
		"future":         {s.sign(t, map[string]any{"operator": "dev-casino", "sequence": 1, "issued_at": time.Now().Add(time.Hour), "devices": []any{}}), nil, "future"},
		"no devices":     {s.sign(t, map[string]any{"operator": "dev-casino", "sequence": 1, "issued_at": time.Now()}), nil, "no devices"},
		"unknown member": {s.sign(t, map[string]any{"operator": "dev-casino", "sequence": 1, "issued_at": time.Now(), "devices": []any{}, "x": 1}), nil, "unknown field"},
		"other root":     {good, []*x509.Certificate{otherRoot}, "trust anchors"},
		"no anchors":     {good, []*x509.Certificate{}, "no trust anchors"},
		"wrong typ":      {s.signWith(t, map[string]any{"alg": "ES256", "typ": "JWT", "x5c": x5c}, payload(1)), nil, "typ"},
		"no x5c":         {s.signWith(t, map[string]any{"alg": "ES256"}, payload(1)), nil, "x5c"},
		"alg mismatch":   {s.signWith(t, map[string]any{"alg": "ES384", "x5c": x5c}, payload(1)), nil, "doesn't fit"},
		"alg none":       {s.signWith(t, map[string]any{"alg": "none", "x5c": x5c}, payload(1)), nil, "doesn't fit"},
		"x5c too long":   {s.signWith(t, map[string]any{"alg": "ES256", "x5c": []string{x5c[0], x5c[0], x5c[0], x5c[0], x5c[0]}}, payload(1)), nil, "1 to 4"},
		"too large":      {append(append([]byte{}, good...), make([]byte, maxSignedMetadataSize)...), nil, "too large"},
		"header crit":    {s.signWith(t, map[string]any{"alg": "ES256", "x5c": x5c, "crit": []string{"exp"}}, payload(1)), nil, "unknown field"},
	} {
		if tc.anchors == nil {
			tc.anchors = anchors
		}
		_, err := VerifySignedMetadata(tc.data, tc.anchors, "dev-casino", time.Now())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestVerifySignedMetadata_Signer(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*x509.Certificate)
		want string
	}{
		"no documentSigning": {func(c *x509.Certificate) { c.UnknownExtKeyUsage = nil }, "documentSigning"},
		"also clientAuth": {func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
			"also for TLS"},
		"also serverAuth": {func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
			"also for TLS"},
		"anyEKU": {func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, "also for TLS"},
		"CA": {func(c *x509.Certificate) {
			c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature
		}, "is a CA"},
		"no digitalSignature": {func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }, "digitalSignature"},
		"expired": {func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
		}, "trust anchors"},
	} {
		s := newTestSigner(t, "ES256", tc.edit)
		_, err := VerifySignedMetadata(s.sign(t, payload(1)), []*x509.Certificate{s.root}, "dev-casino", time.Now())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}

	// Verification is at the given time: after the signer expires, refused.
	s := newTestSigner(t, "ES256", nil)
	if _, err := VerifySignedMetadata(s.sign(t, payload(1)), []*x509.Certificate{s.root}, "dev-casino", time.Now().Add(48*time.Hour)); err == nil {
		t.Error("verified after the signer's expiry")
	}

	// A tampered RSA signature is refused, for both RSA algorithms.
	for _, alg := range []string{"RS256", "PS256"} {
		rs := newTestSigner(t, alg, nil)
		var jws map[string]string
		_ = json.Unmarshal(rs.sign(t, payload(1)), &jws)
		sig, _ := base64.RawURLEncoding.DecodeString(jws["signature"])
		sig[10] ^= 1
		jws["signature"] = base64.RawURLEncoding.EncodeToString(sig)
		data, _ := json.Marshal(jws)
		if _, err := VerifySignedMetadata(data, []*x509.Certificate{rs.root}, "dev-casino", time.Now()); err == nil || !strings.Contains(err.Error(), "bad signature") {
			t.Errorf("%s tampered: %v", alg, err)
		}
	}

	// A signer through an intermediate CA, sent in x5c, is fine.
	root, rootKey := newRoot(t)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	inter := mkCert(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Acme Signing CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, root, ik.Public(), rootKey)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s = testSigner{root: root, leaf: mkCert(t, signerTemplate(), inter, lk.Public(), ik), key: lk, alg: "ES256"}
	data := s.signWith(t, map[string]any{"alg": "ES256", "x5c": []string{
		base64.StdEncoding.EncodeToString(s.leaf.Raw), base64.StdEncoding.EncodeToString(inter.Raw)}}, payload(1))
	if _, err := VerifySignedMetadata(data, []*x509.Certificate{root}, "dev-casino", time.Now()); err != nil {
		t.Errorf("via intermediate: %v", err)
	}

	// RSA under 2048 bits is refused even when it chains.
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	ws := testSigner{root: root, leaf: mkCert(t, signerTemplate(), root, weak.Public(), rootKey), key: weak, alg: "RS256"}
	if _, err := VerifySignedMetadata(ws.sign(t, payload(1)), []*x509.Certificate{root}, "dev-casino", time.Now()); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("RSA-1024 signer: %v", err)
	}
}

// memSequences is an in-memory SequenceStore.
type memSequences struct {
	mu   sync.Mutex
	seq  map[string]uint64
	dig  map[string]string
	fail error
}

func newMemSequences() *memSequences {
	return &memSequences{seq: map[string]uint64{}, dig: map[string]string{}}
}

func (m *memSequences) MetadataSequence(_ context.Context, v string) (uint64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq[v], m.dig[v], nil
}

func (m *memSequences) SetMetadataSequence(_ context.Context, v string, s uint64, d string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.seq[v], m.dig[v] = s, d
	return nil
}

// replace writes data to path atomically with a new modification time, so
// the registry notices it.
func replace(t *testing.T, path string, data []byte, n int) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().Add(time.Duration(n) * time.Second)
	if err := os.Chtimes(tmp, mt, mt); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestFileRegistry_SignedMetadata(t *testing.T) {
	s := newTestSigner(t, "ES256", nil)
	seqs := newMemSequences()
	path := filepath.Join(t.TempDir(), "acme.json")
	src := Source{Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM", Anchors: []*x509.Certificate{s.root},
		RequireSigned: true, Operator: "dev-casino", Sequences: seqs}
	ctx := context.Background()

	// Required: a plain file doesn't load.
	replace(t, path, []byte(`{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}]}`), 0)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "must be signed") {
		t.Fatalf("plain file with RequireSigned: %v", err)
	}

	replace(t, path, s.sign(t, payload(5, acmeDevice("AG-1"))), 1)
	r, err := NewFileRegistry(map[string]Source{"acme": src})
	if err != nil {
		t.Fatalf("signed file: %v", err)
	}
	if _, err := r.Lookup(ctx, "acme", "AG-1"); err != nil {
		t.Fatalf("AG-1: %v", err)
	}
	if seqs.seq["acme"] != 5 {
		t.Errorf("recorded sequence %d, want 5", seqs.seq["acme"])
	}

	// Newer list: AG-2 added, AG-1 removed (unshipped).
	seq6 := s.sign(t, payload(6, acmeDevice("AG-2")))
	replace(t, path, seq6, 2)
	if _, err := r.Lookup(ctx, "acme", "AG-1"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("AG-1 after unship: %v", err)
	}
	// The old list put back is refused; the newer one stays in effect.
	replace(t, path, s.sign(t, payload(5, acmeDevice("AG-1"))), 3)
	if _, err := r.Lookup(ctx, "acme", "AG-1"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("rolled-back list revived AG-1: %v", err)
	}
	// Same sequence, other content: refused.
	replace(t, path, s.sign(t, payload(6, acmeDevice("AG-9"))), 4)
	if _, err := r.Lookup(ctx, "acme", "AG-9"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("same-sequence substitute accepted: %v", err)
	}
	// A plain file is refused at reload too.
	replace(t, path, []byte(`{"devices": [{"serial_number": "AG-9", "egm_id": "ACM_AG-9"}]}`), 5)
	if _, err := r.Lookup(ctx, "acme", "AG-9"); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("plain file accepted at reload: %v", err)
	}
	if _, err := r.Lookup(ctx, "acme", "AG-2"); err != nil {
		t.Errorf("AG-2 lost after refused reloads: %v", err)
	}

	// After a restart the recorded sequence still applies.
	replace(t, path, s.sign(t, payload(5, acmeDevice("AG-1"))), 6)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); !errors.Is(err, ErrMetadataRollback) {
		t.Errorf("rollback at startup: %v", err)
	}
	// The file last accepted loads again (a plain restart)...
	replace(t, path, seq6, 7)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err != nil {
		t.Errorf("restart with the accepted file: %v", err)
	}
	// ...but not another list with its sequence.
	replace(t, path, s.sign(t, payload(6, acmeDevice("AG-2"))), 7)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); !errors.Is(err, ErrMetadataRollback) {
		t.Errorf("same sequence, different content at startup: %v", err)
	}

	// Device rules apply inside signed lists, and a refused list isn't recorded.
	replace(t, path, s.sign(t, payload(10, map[string]any{"serial_number": "AG-3", "egm_id": "OTH_AG-3"})), 8)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "manufacturer ID") {
		t.Errorf("wrong EGM ID prefix in a signed list: %v", err)
	}
	if seqs.seq["acme"] != 6 {
		t.Errorf("a refused list moved the sequence to %d", seqs.seq["acme"])
	}

	// If the sequence can't be recorded, the list isn't used.
	seqs.fail = errors.New("disk full")
	replace(t, path, s.sign(t, payload(11, acmeDevice("AG-4"))), 9)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("unrecordable sequence: %v", err)
	}
}

func TestFileRegistry_SignedOptional(t *testing.T) {
	s := newTestSigner(t, "ES256", nil)
	path := filepath.Join(t.TempDir(), "acme.json")
	src := Source{Path: path, Profile: ProfileGSAG2S, ManufacturerID: "ACM", Anchors: []*x509.Certificate{s.root}, Operator: "dev-casino"}

	// Not required: plain loads, and a signed file is still verified.
	replace(t, path, []byte(`{"devices": [{"serial_number": "AG-1", "egm_id": "ACM_AG-1"}]}`), 0)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err != nil {
		t.Fatalf("plain, not required: %v", err)
	}
	other := newTestSigner(t, "ES256", nil)
	replace(t, path, other.sign(t, payload(1, acmeDevice("AG-1"))), 1)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "trust anchors") {
		t.Errorf("signed by another vendor's signer: %v", err)
	}
	// A signed file needs an operator to check against.
	src.Operator = ""
	replace(t, path, s.sign(t, payload(1, acmeDevice("AG-1"))), 2)
	if _, err := NewFileRegistry(map[string]Source{"acme": src}); err == nil || !strings.Contains(err.Error(), "operator_id") {
		t.Errorf("signed file, no operator: %v", err)
	}
	// RequireSigned without anchors is a configuration error.
	if _, err := NewFileRegistry(map[string]Source{"acme": {Path: path, RequireSigned: true, Operator: "x"}}); err == nil || !strings.Contains(err.Error(), "no trust anchors given") {
		t.Error("RequireSigned without anchors accepted")
	}
}
