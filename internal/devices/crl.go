package devices

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Factory certificate revocation.
//
// A vendor can ship a CRL file alongside its device metadata: a PEM bundle
// of the CRLs for its factory certificates — usually one from the issuing
// CA (revoked factory certificates) and one from the root (a revoked
// issuing CA) — plus the issuing CA certificates, so estd can verify every
// CRL when it loads the file rather than at each bootstrap.
//
// A CRL is accepted only if it is signed by one of the vendor's trust
// anchors or a bundled CA certificate that chains to them, carries a CRL
// number, is a complete CRL (no delta, no issuing distribution point) and
// isn't dated in the future. There is at most one per issuer. A CRL past
// its nextUpdate is still used, and logged: revocation status only changes
// when the vendor ships a new list. CRL numbers must not go back (the
// registry records them like metadata sequences).

// Limits for CRL files, well above real use.
const (
	maxCRLFileSize = 32 << 20
	maxCRLBlocks   = 64
)

var (
	oidDeltaCRLIndicator         = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	maxCRLNumber                 = new(big.Int).SetUint64(^uint64(0))
	errNoCRLs                    = errors.New("factory CRLs: the file holds no CRL")
	errFactoryCertificateRevoked = errors.New("factory certificate revoked")
)

// FactoryCRLs is a verified vendor CRL file.
type FactoryCRLs struct {
	byIssuer map[string]*FactoryCRL
}

// FactoryCRL is one verified CRL and the CA it is for.
type FactoryCRL struct {
	CRL    *x509.RevocationList
	Issuer *x509.Certificate
	// Number is the CRL number; Key identifies the issuer (its subject
	// and key) and Digest the CRL, for the registry's rollback check.
	Number uint64
	Key    string
	Digest string
}

// FactoryRevocation describes a revoked certificate in a factory chain.
type FactoryRevocation struct {
	Certificate *x509.Certificate // the revoked one: the factory certificate, or a CA above it
	Issuer      *x509.Certificate
	RevokedAt   time.Time
	Reason      int
	// Stale: the CRL that says so is past its nextUpdate.
	Stale bool
}

func (fr *FactoryRevocation) Error() string {
	what := "factory certificate"
	if fr.Certificate.IsCA {
		what = "factory issuing CA"
	}
	return fmt.Sprintf("%s %q (serial %s) was revoked by the vendor on %s", what, fr.Certificate.Subject.String(),
		fr.Certificate.SerialNumber.Text(16), fr.RevokedAt.UTC().Format(time.DateOnly))
}

// Unwrap lets errors.Is(err, ErrFactoryRevoked) match.
func (fr *FactoryRevocation) Unwrap() error { return errFactoryCertificateRevoked }

// ErrFactoryRevoked matches a *FactoryRevocation.
var ErrFactoryRevoked = errFactoryCertificateRevoked

// issuerKey identifies a CA by subject and public key: a re-issued CA
// certificate with the same name and key is the same issuer.
func issuerKey(c *x509.Certificate) string {
	h := sha256.New()
	h.Write(c.RawSubject)
	h.Write([]byte{0})
	h.Write(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h.Sum(nil))
}

// ParseFactoryCRLs reads and verifies a vendor CRL file against the
// vendor's trust anchors at now.
func ParseFactoryCRLs(data []byte, anchors []*x509.Certificate, now time.Time) (*FactoryCRLs, error) {
	if len(data) > maxCRLFileSize {
		return nil, errors.New("factory CRLs: file too large")
	}
	if len(anchors) == 0 {
		return nil, errors.New("factory CRLs: no trust anchors to verify against")
	}
	var certs []*x509.Certificate
	var crls []*x509.RevocationList
	rest := data
	for n := 0; ; n++ {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if n >= maxCRLBlocks {
			return nil, fmt.Errorf("factory CRLs: more than %d PEM blocks", maxCRLBlocks)
		}
		switch b.Type {
		case "X509 CRL":
			crl, err := x509.ParseRevocationList(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("factory CRLs: %w", err)
			}
			crls = append(crls, crl)
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("factory CRLs: %w", err)
			}
			certs = append(certs, c)
		default:
			return nil, fmt.Errorf("factory CRLs: unexpected PEM block %q", b.Type)
		}
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("factory CRLs: data after the last PEM block")
	}
	if len(crls) == 0 {
		return nil, errNoCRLs
	}

	// The CAs a CRL may come from: the anchors, and bundled CA
	// certificates that chain to them now.
	roots := x509.NewCertPool()
	for _, a := range anchors {
		roots.AddCert(a)
	}
	inter := x509.NewCertPool()
	for _, c := range certs {
		inter.AddCert(c)
	}
	issuers := append([]*x509.Certificate{}, anchors...)
	for i, c := range certs {
		if !c.IsCA {
			return nil, fmt.Errorf("factory CRLs: certificate %d (%s) is not a CA", i, c.Subject)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			return nil, fmt.Errorf("factory CRLs: CA certificate %s doesn't chain to the vendor's trust anchors: %w", c.Subject, err)
		}
		issuers = append(issuers, c)
	}

	out := &FactoryCRLs{byIssuer: map[string]*FactoryCRL{}}
	for _, crl := range crls {
		issuer, err := crlIssuer(crl, issuers)
		if err != nil {
			return nil, err
		}
		for _, ext := range crl.Extensions {
			if ext.Id.Equal(oidDeltaCRLIndicator) || ext.Id.Equal(oidIssuingDistributionPoint) {
				return nil, fmt.Errorf("factory CRLs: CRL from %s is a delta or partial CRL; ship complete CRLs", issuer.Subject)
			}
		}
		switch {
		case crl.Number == nil:
			return nil, fmt.Errorf("factory CRLs: CRL from %s has no CRL number", issuer.Subject)
		case crl.Number.Sign() < 0 || crl.Number.Cmp(maxCRLNumber) > 0:
			return nil, fmt.Errorf("factory CRLs: CRL from %s: CRL number out of range", issuer.Subject)
		case crl.ThisUpdate.After(now.Add(maxClockSkew)):
			return nil, fmt.Errorf("factory CRLs: CRL from %s is dated %s, in the future", issuer.Subject, crl.ThisUpdate.Format(time.RFC3339))
		}
		key := issuerKey(issuer)
		if _, dup := out.byIssuer[key]; dup {
			return nil, fmt.Errorf("factory CRLs: two CRLs from %s", issuer.Subject)
		}
		sum := sha256.Sum256(crl.Raw)
		out.byIssuer[key] = &FactoryCRL{CRL: crl, Issuer: issuer, Number: crl.Number.Uint64(), Key: key, Digest: hex.EncodeToString(sum[:])}
	}
	return out, nil
}

// crlIssuer finds the CA that signed crl among issuers: same name, a
// valid signature, and allowed to sign CRLs.
func crlIssuer(crl *x509.RevocationList, issuers []*x509.Certificate) (*x509.Certificate, error) {
	for _, c := range issuers {
		if !bytes.Equal(c.RawSubject, crl.RawIssuer) {
			continue
		}
		if crl.CheckSignatureFrom(c) != nil {
			continue
		}
		return c, nil
	}
	return nil, errors.New("factory CRLs: a CRL isn't signed by the vendor's root or a bundled CA under it (with the cRLSign key usage)")
}

// CRLs returns the verified CRLs, one per issuer.
func (f *FactoryCRLs) CRLs() []*FactoryCRL {
	out := make([]*FactoryCRL, 0, len(f.byIssuer))
	for _, c := range f.byIssuer {
		out = append(out, c)
	}
	return out
}

// Check looks every certificate of a verified factory chain (leaf first,
// anchor last) up in the CRL of the certificate above it. It returns the
// first revoked one, or nil.
func (f *FactoryCRLs) Check(chain []*x509.Certificate, now time.Time) *FactoryRevocation {
	if f == nil {
		return nil
	}
	for i := 0; i+1 < len(chain); i++ {
		fc := f.byIssuer[issuerKey(chain[i+1])]
		if fc == nil {
			continue
		}
		for _, e := range fc.CRL.RevokedCertificateEntries {
			if e.SerialNumber != nil && e.SerialNumber.Cmp(chain[i].SerialNumber) == 0 {
				stale := !fc.CRL.NextUpdate.IsZero() && now.After(fc.CRL.NextUpdate)
				return &FactoryRevocation{Certificate: chain[i], Issuer: chain[i+1], RevokedAt: e.RevocationTime, Reason: e.ReasonCode, Stale: stale}
			}
		}
	}
	return nil
}
