package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Root CA key rollover (RFC 7030 §4.1.3, after RFC 4210 §4.4).
//
// Replacing the operator's root key without re-commissioning every machine
// takes four certificates in /cacerts while the change is under way:
//
//   - OldWithOld: the current root (what /cacerts already serves).
//   - NewWithNew: the new root, self-signed.
//   - NewWithOld: the new root's subject and key, signed by the old key.
//     A machine that trusts only the old root uses it to learn the new one.
//   - OldWithNew: the old root's subject and key, signed by the new key.
//     A machine that trusts only the new root uses it to validate
//     certificates still issued under the old one.
//
// Rollover is the extra three. estd serves them from config (ca_rollover);
// `estd rollover` creates them. It runs in two phases, told apart by which
// root ca_cert_file names:
//
//   - Prepare: ca_cert_file is still the old root. estd issues with the old
//     key and serves the new root and both links, so machines adopt the new
//     root (CheckRollover).
//   - Cutover: ca_cert_file is the new root. estd issues with the new key
//     and serves the old root and the two links after it: NewWithOld lets
//     machines that haven't adopted the new root yet still validate it,
//     OldWithNew lets anyone validate certificates issued before the
//     cutover (CheckCutover). The old root (OldWithOld) stays in /cacerts
//     until it is retired, as RFC 7030 §4.1.3 recommends.

// Rollover holds the three certificates estd adds to /cacerts during a
// root key rollover.
type Rollover struct {
	NewWithNew *x509.Certificate
	NewWithOld *x509.Certificate
	OldWithNew *x509.Certificate

	// OldWithOld is the old root itself. In the prepare phase it is the
	// current CA; after cutover it comes from config, so it can still be
	// served and sign revocations for certificates issued under it.
	OldWithOld *x509.Certificate
}

// Certificates returns the rollover certificates in the order estd serves
// them after the current root: the new root, then the two links.
func (r *Rollover) Certificates() []*x509.Certificate {
	return []*x509.Certificate{r.NewWithNew, r.NewWithOld, r.OldWithNew}
}

// RolloverPhase is the phase a configured rollover is in.
type RolloverPhase int

const (
	RolloverPrepare RolloverPhase = iota + 1 // still issuing with the old key
	RolloverCutover                          // issuing with the new key
)

func (p RolloverPhase) String() string {
	switch p {
	case RolloverPrepare:
		return "prepare"
	case RolloverCutover:
		return "cutover"
	}
	return "unknown"
}

// CheckRolloverPhase works out the phase from the configured current CA —
// the new root means cutover, anything else prepare — and checks r for
// that phase.
func CheckRolloverPhase(current *x509.Certificate, r *Rollover) (RolloverPhase, error) {
	if r != nil && r.NewWithNew != nil && current != nil && r.NewWithNew.Equal(current) {
		return RolloverCutover, CheckCutover(current, r)
	}
	return RolloverPrepare, CheckRollover(current, r)
}

// Served returns what estd adds to /cacerts after the CA backend's own
// certificate in phase p: the new root and both links while preparing;
// after cutover the backend already serves the new root, so the old root
// (if known) and both links.
func (r *Rollover) Served(p RolloverPhase) []*x509.Certificate {
	if p == RolloverCutover {
		var out []*x509.Certificate
		if r.OldWithOld != nil {
			out = append(out, r.OldWithOld)
		}
		return append(out, r.NewWithOld, r.OldWithNew)
	}
	return r.Certificates()
}

// CheckCutover verifies r against current, the new root estd now issues
// with. The old root isn't needed: OldWithNew carries its name and key.
// OldWithNew must be a CA certificate signed by current for a different
// key, and NewWithOld must carry exactly current's subject and key, signed
// by that old key.
func CheckCutover(current *x509.Certificate, r *Rollover) error {
	if r == nil || r.NewWithNew == nil || r.NewWithOld == nil || r.OldWithNew == nil {
		return errors.New("ca: rollover: all three certificates are required")
	}
	if err := checkRoot(current, "current CA (the new root)"); err != nil {
		return err
	}
	if !r.NewWithNew.Equal(current) {
		return errors.New("ca: rollover: cutover: the current CA is not the rollover's new root")
	}
	own := r.OldWithNew
	if !own.BasicConstraintsValid || !own.IsCA {
		return errors.New("ca: rollover: OldWithNew is not a CA certificate")
	}
	if publicKeysEqual(own.PublicKey, current.PublicKey) {
		return errors.New("ca: rollover: OldWithNew carries the new root's own key")
	}
	if err := own.CheckSignatureFrom(current); err != nil {
		return fmt.Errorf("ca: rollover: OldWithNew is not signed by the current CA %q: %w", current.Subject, err)
	}
	if now := time.Now(); now.Before(own.NotBefore) || now.After(own.NotAfter) {
		return fmt.Errorf("ca: rollover: OldWithNew is not valid now (%s to %s)", own.NotBefore.UTC(), own.NotAfter.UTC())
	}
	// NewWithOld: the current root's name and key, signed by the old key,
	// which OldWithNew carries.
	if !bytes.Equal(r.NewWithOld.RawIssuer, own.RawSubject) {
		return fmt.Errorf("ca: rollover: NewWithOld is issued by %q, not the old root %q", r.NewWithOld.Issuer, own.Subject)
	}
	if err := checkLink("NewWithOld", r.NewWithOld, current, own); err != nil {
		return err
	}
	// With the old root itself, the whole set gets the prepare-phase check
	// too: OldWithNew must carry exactly that root's name and key.
	if r.OldWithOld != nil {
		if err := CheckRollover(r.OldWithOld, r); err != nil {
			return fmt.Errorf("%w (checking against the old root)", err)
		}
	}
	return nil
}

// IsOldRoot reports whether c has the old root's exact subject and key,
// as OldWithNew records them: the old root itself, or OldWithNew.
func (r *Rollover) IsOldRoot(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, r.OldWithNew.RawSubject) && publicKeysEqual(c.PublicKey, r.OldWithNew.PublicKey)
}

// IsNewRoot reports whether c has the new root's exact subject and key.
func (r *Rollover) IsNewRoot(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, r.NewWithNew.RawSubject) && publicKeysEqual(c.PublicKey, r.NewWithNew.PublicKey)
}

// NewRollover creates a new root key of the same kind as the old one, the
// self-signed new root (CommonName cn, valid for validity) and both link
// certificates. old must be a self-signed root CA and oldKey its key.
func NewRollover(old *x509.Certificate, oldKey crypto.Signer, cn string, validity time.Duration) (*Rollover, crypto.Signer, error) {
	if err := checkRoot(old, "current CA"); err != nil {
		return nil, nil, err
	}
	if !publicKeysEqual(old.PublicKey, oldKey.Public()) {
		return nil, nil, errors.New("ca: rollover: the CA key does not match the CA certificate")
	}
	if cn == "" {
		return nil, nil, errors.New("ca: rollover: new root CommonName is required")
	}
	newKey, err := sameKindKey(oldKey)
	if err != nil {
		return nil, nil, err
	}
	newSKID, err := subjectKeyID(newKey.Public())
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Truncate(time.Second)

	// The new root keeps the old root's subject apart from the CommonName,
	// so the two are told apart by name as well as by key.
	newSubject := old.Subject
	newSubject.CommonName = cn
	newSubject.Names, newSubject.ExtraNames = nil, nil
	usage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature

	rootTmpl, err := caTemplate(newSubject, newSKID, usage, now.Add(-time.Minute), now.Add(validity))
	if err != nil {
		return nil, nil, err
	}
	newWithNew, err := sign(rootTmpl, rootTmpl, newKey.Public(), newKey)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: rollover: create new root: %w", err)
	}

	// NewWithOld can't outlive the old root that vouches for it.
	nwoTmpl, err := caTemplate(newSubject, newSKID, usage, now.Add(-time.Minute), minTime(old.NotAfter, newWithNew.NotAfter))
	if err != nil {
		return nil, nil, err
	}
	newWithOld, err := sign(nwoTmpl, old, newKey.Public(), oldKey)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: rollover: create NewWithOld: %w", err)
	}

	// OldWithNew covers the old root's lifetime: it validates certificates
	// issued under the old key for as long as those can exist.
	owNTmpl, err := caTemplate(old.Subject, old.SubjectKeyId, old.KeyUsage, now.Add(-time.Minute), old.NotAfter)
	if err != nil {
		return nil, nil, err
	}
	// The old root's subject byte for byte: re-encoding the parsed name
	// can change string types (OpenSSL writes UTF8String where Go would
	// choose PrintableString), and then the link wouldn't name the old
	// root exactly.
	owNTmpl.RawSubject = old.RawSubject
	if len(owNTmpl.SubjectKeyId) == 0 {
		if owNTmpl.SubjectKeyId, err = subjectKeyID(old.PublicKey); err != nil {
			return nil, nil, err
		}
	}
	oldWithNew, err := sign(owNTmpl, newWithNew, old.PublicKey, newKey)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: rollover: create OldWithNew: %w", err)
	}

	r := &Rollover{NewWithNew: newWithNew, NewWithOld: newWithOld, OldWithNew: oldWithNew}
	if err := CheckRollover(old, r); err != nil {
		return nil, nil, fmt.Errorf("ca: rollover: generated certificates fail their own check: %w", err)
	}
	return r, newKey, nil
}

// CheckRollover verifies that r is a well-formed rollover from the root
// old: the new root is a self-signed CA with a different key, NewWithOld
// carries exactly the new root's subject and key and is signed by the old
// key, and OldWithNew carries exactly the old root's subject and key and
// is signed by the new key. estd runs it at startup so a misconfigured
// ca_rollover is refused, not served to the fleet.
func CheckRollover(old *x509.Certificate, r *Rollover) error {
	if r == nil || r.NewWithNew == nil || r.NewWithOld == nil || r.OldWithNew == nil {
		return errors.New("ca: rollover: all three certificates are required")
	}
	if err := checkRoot(old, "current CA"); err != nil {
		return err
	}
	nwn, nwo, own := r.NewWithNew, r.NewWithOld, r.OldWithNew
	if err := checkRoot(nwn, "new root (NewWithNew)"); err != nil {
		return err
	}
	if publicKeysEqual(nwn.PublicKey, old.PublicKey) {
		return errors.New("ca: rollover: the new root has the same key as the current CA")
	}
	if nwn.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("ca: rollover: the new root lacks cRLSign (estd needs it to sign CRLs after cutover)")
	}

	if err := checkLink("NewWithOld", nwo, nwn, old); err != nil {
		return err
	}
	return checkLink("OldWithNew", own, old, nwn)
}

// checkLink checks that link certifies subject's exact name and key, as a
// CA, signed by issuer's key.
func checkLink(name string, link, subject, issuer *x509.Certificate) error {
	if !bytes.Equal(link.RawSubject, subject.RawSubject) {
		return fmt.Errorf("ca: rollover: %s subject %q is not %q", name, link.Subject, subject.Subject)
	}
	if !publicKeysEqual(link.PublicKey, subject.PublicKey) {
		return fmt.Errorf("ca: rollover: %s does not carry the key of %q", name, subject.Subject)
	}
	if !link.BasicConstraintsValid || !link.IsCA {
		return fmt.Errorf("ca: rollover: %s is not a CA certificate", name)
	}
	if err := link.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("ca: rollover: %s is not signed by %q: %w", name, issuer.Subject, err)
	}
	if now := time.Now(); now.Before(link.NotBefore) || now.After(link.NotAfter) {
		return fmt.Errorf("ca: rollover: %s is not valid now (%s to %s)", name, link.NotBefore.UTC(), link.NotAfter.UTC())
	}
	return nil
}

func checkRoot(c *x509.Certificate, what string) error {
	if c == nil {
		return fmt.Errorf("ca: rollover: %s is missing", what)
	}
	if !c.BasicConstraintsValid || !c.IsCA {
		return fmt.Errorf("ca: rollover: %s %q is not a CA certificate", what, c.Subject)
	}
	if !bytes.Equal(c.RawSubject, c.RawIssuer) || c.CheckSignatureFrom(c) != nil {
		return fmt.Errorf("ca: rollover: %s %q is not a self-signed root (rollover replaces a root key)", what, c.Subject)
	}
	if now := time.Now(); now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("ca: rollover: %s %q is not valid now", what, c.Subject)
	}
	return nil
}

func caTemplate(subject pkix.Name, skid []byte, usage x509.KeyUsage, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("ca: rollover: serial: %w", err)
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skid,
	}, nil
}

func sign(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// sameKindKey generates a key of the same algorithm and size as k.
func sameKindKey(k crypto.Signer) (crypto.Signer, error) {
	switch pub := k.Public().(type) {
	case *ecdsa.PublicKey:
		return ecdsa.GenerateKey(pub.Curve, rand.Reader)
	case *rsa.PublicKey:
		return rsa.GenerateKey(rand.Reader, pub.N.BitLen())
	case ed25519.PublicKey:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	default:
		return nil, fmt.Errorf("ca: rollover: unsupported CA key type %T", pub)
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
