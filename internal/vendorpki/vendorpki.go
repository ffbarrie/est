// Package vendorpki simulates a device manufacturer's factory PKI: the
// infrastructure a slot machine vendor uses to give every machine a
// factory certificate (an IDevID, in IEEE 802.1AR terms) on the
// production line.
//
// It is deliberately separate from internal/ca and the rest of estd. The
// factory PKI belongs to a different organization (the vendor, not the
// casino operator) and never speaks EST: what matters to estd is only its
// output — the root certificate operators import as a vendor trust anchor,
// and the factory certificates devices present at bootstrap. Real vendors
// run this offline and HSM-backed; this simulator keeps keys in PEM files.
//
// The PKI is two-tier, as is typical for manufacturing:
//
//	root CA      long-lived, kept offline; the trust anchor operators import.
//	             Its key is used only once, by Init, to sign the issuing CA.
//	issuing CA   signs factory certificates day to day (pathlen 0).
//
// Directory layout written by Init:
//
//	<dir>/root.crt     root CA certificate — give this to operators
//	<dir>/root.key     root CA private key (0600)
//	<dir>/issuing.crt  issuing CA certificate
//	<dir>/issuing.key  issuing CA private key (0600)
//	<dir>/vendor.json  vendor name (subject O of issued certs) and GSA manufacturer ID
//
// and, as factory certificates are issued by Sign:
//
//	<dir>/issued/<serial>.crt    one per serial; a serial is never issued twice
//	<dir>/issued/<serial>.egmid  the EGM ID assigned to that machine
//	<dir>/egm-ids/<hex>          one per EGM ID (case/space-folded): uniqueness
package vendorpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	rootCertFile    = "root.crt"
	rootKeyFile     = "root.key"
	issuingCertFile = "issuing.crt"
	issuingKeyFile  = "issuing.key"
	vendorFile      = "vendor.json"
	issuedDirName   = "issued"
	egmIDsDirName   = "egm-ids"
)

// Validity periods for the CA tiers. Factory certificates themselves get
// NoWellDefinedExpiration (see FactoryCertNotAfter).
const (
	RootValidity    = 25 * 365 * 24 * time.Hour
	IssuingValidity = 15 * 365 * 24 * time.Hour
)

// FactoryCertNotAfter is the notAfter of every factory certificate:
// 99991231235959Z, the value IEEE 802.1AR (§8.5) and RFC 5280 §4.1.2.5
// specify for a device identity with no well-defined expiration — a
// machine's factory identity must outlive any cabinet's service life.
var FactoryCertNotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// ErrExists is returned when Init would overwrite an existing PKI, or Sign
// would issue a second factory certificate for a serial. Neither happens:
// a factory identity is permanent, and replacing a vendor root would
// orphan every device already shipped.
var ErrExists = errors.New("vendorpki: already exists")

var (
	serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

	// G2S unique identifiers (GSA G2S schema t_uniqueIdentifier32): the
	// GSA manufacturer prefix, '_', then 1-28 printable ASCII characters
	// in the manufacturer's own scheme. Kept here rather than imported:
	// the vendor side doesn't share code with estd.
	egmIDPattern        = regexp.MustCompile(`^[A-Z0-9]{3}_[ -~]{1,28}$`)
	manufacturerPattern = regexp.MustCompile(`^[A-Z0-9]{3}$`)
)

// ErrEGMIDTaken: another machine already has this EGM ID (ignoring case
// and spaces, which X.509 name matching ignores too).
var ErrEGMIDTaken = errors.New("vendorpki: EGM ID already assigned to another machine")

type vendorInfo struct {
	Name string `json:"name"`
	// GSAManufacturerID is the vendor's GSA-assigned prefix as it begins
	// every EGM ID it assigns (3 characters A-Z/0-9). Empty for a vendor
	// that doesn't make GSA G2S EGMs.
	GSAManufacturerID string `json:"gsa_manufacturer_id,omitempty"`
}

// Init creates a two-tier factory PKI in dir for vendorName. A vendor of
// GSA G2S EGMs passes its GSA manufacturer ID, which every EGM ID it
// assigns must start with; others pass "". dir is created if needed; Init
// refuses (ErrExists) if a PKI is already there.
func Init(dir, vendorName, gsaManufacturerID string) error {
	if vendorName == "" {
		return errors.New("vendorpki: vendor name is required")
	}
	if gsaManufacturerID != "" && !manufacturerPattern.MatchString(gsaManufacturerID) {
		return fmt.Errorf("vendorpki: GSA manufacturer ID %q must be the 3-character prefix of the vendor's EGM IDs (A-Z, 0-9)", gsaManufacturerID)
	}
	if _, err := os.Stat(filepath.Join(dir, rootCertFile)); err == nil {
		return fmt.Errorf("%w: factory PKI in %s", ErrExists, dir)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("vendorpki: create %s: %w", dir, err)
	}

	now := time.Now().UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("vendorpki: generate root key: %w", err)
	}
	rootTmpl := &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{vendorName}, CommonName: vendorName + " Device Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(RootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootCert, err := sign(rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		return fmt.Errorf("vendorpki: root CA: %w", err)
	}

	issuingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("vendorpki: generate issuing key: %w", err)
	}
	issuingTmpl := &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{vendorName}, CommonName: vendorName + " Device Issuing CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(IssuingValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // may sign device certificates only
	}
	issuingCert, err := sign(issuingTmpl, rootCert, issuingKey.Public(), rootKey)
	if err != nil {
		return fmt.Errorf("vendorpki: issuing CA: %w", err)
	}

	info, err := json.MarshalIndent(vendorInfo{Name: vendorName, GSAManufacturerID: gsaManufacturerID}, "", "  ")
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{rootKeyFile, mustKeyPEM(rootKey), 0o600},
		{issuingKeyFile, mustKeyPEM(issuingKey), 0o600},
		{rootCertFile, certPEM(rootCert), 0o644},
		{issuingCertFile, certPEM(issuingCert), 0o644},
		{vendorFile, append(info, '\n'), 0o644},
	} {
		if err := writeNew(filepath.Join(dir, f.name), f.data, f.perm); err != nil {
			return err
		}
	}
	// The key that signs the device lists shipped to operators.
	_, err = IssueMetadataSigner(dir, false)
	return err
}

// SignOptions controls a factory certificate.
type SignOptions struct {
	// Serial is the serial number the production line says it is
	// programming (in a real factory: read from the serial plate or the
	// line controller), never taken from the device's request. The CSR's
	// subject serialNumber must equal it exactly. Letters, digits, '.',
	// '_' and '-' only, at most 64 characters.
	Serial string

	// CommonName is the subject CN, typically the product line. Defaults
	// to "<vendor> EGM".
	CommonName string

	// EGMID is the G2S EGM ID the line assigns this machine, for a GSA
	// vendor (one with a GSA manufacturer ID): the vendor's prefix, '_',
	// then the vendor's own scheme (an incrementing number, the MAC
	// address, ...). Optional. When given it must be unique across
	// everything this factory CA has issued; it is recorded with the
	// issuance and shipped to operators in the device metadata, where an
	// estd vendor with the gsa-g2s profile requires the machine's operator
	// certificate to carry it as its CN.
	EGMID string
}

// Errors returned by Sign for a device's certificate request.
var (
	// ErrBadCSRSignature: the CSR's self-signature doesn't verify, so the
	// device has not proven possession of the private key.
	ErrBadCSRSignature = errors.New("vendorpki: CSR signature does not verify (no proof of key possession)")

	// ErrSerialMismatch: the CSR's subject serialNumber is not the serial
	// the production line is programming.
	ErrSerialMismatch = errors.New("vendorpki: CSR serialNumber does not match the serial being programmed")

	// ErrUnsupportedKey: the device key is of a type or size the factory
	// profile doesn't allow.
	ErrUnsupportedKey = errors.New("vendorpki: unsupported device key")
)

// Sign issues a factory certificate for a device's PKCS#10 request (DER),
// with the issuing CA in pkiDir, and returns the device's TLS chain:
// [factory certificate, issuing CA certificate].
//
// The checks are strict:
//
//   - the CSR must be signed by its own key (proof of possession);
//   - its subject serialNumber must equal opts.Serial, the serial the line
//     is programming;
//   - the key must be ECDSA P-256/P-384 or RSA of at least 2048 bits;
//   - a serial is issued only once: every issued certificate is recorded
//     in <pkiDir>/issued/<serial>.crt, and a second request for the same
//     serial is refused (ErrExists). Two keys certified under one serial
//     would make a cloned machine indistinguishable from the real one.
//
// Nothing else in the CSR is used. The subject (O = vendor, CN, the
// serial), validity, key usage and extended key usage all come from the
// factory profile, so a device can't request anything beyond it.
func Sign(pkiDir string, csrDER []byte, opts SignOptions) ([]*x509.Certificate, error) {
	if !serialPattern.MatchString(opts.Serial) {
		return nil, fmt.Errorf("vendorpki: invalid serial %q: use letters, digits, '.', '_' and '-' (max 64)", opts.Serial)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, ErrBadCSRSignature
	}
	if csr.Subject.SerialNumber != opts.Serial {
		return nil, fmt.Errorf("%w: CSR has %q, line is programming %q", ErrSerialMismatch, csr.Subject.SerialNumber, opts.Serial)
	}
	if err := checkDeviceKey(csr.PublicKey); err != nil {
		return nil, err
	}

	var info vendorInfo
	raw, err := os.ReadFile(filepath.Join(pkiDir, vendorFile))
	if err != nil {
		return nil, fmt.Errorf("vendorpki: read vendor info (run init first?): %w", err)
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", vendorFile, err)
	}
	if opts.EGMID != "" {
		if err := checkEGMID(opts.EGMID, info.GSAManufacturerID); err != nil {
			return nil, err
		}
	}
	issuingCert, issuingKey, err := loadCA(pkiDir, issuingCertFile, issuingKeyFile)
	if err != nil {
		return nil, err
	}

	issuedDir := filepath.Join(pkiDir, issuedDirName)
	issuedPath := filepath.Join(issuedDir, opts.Serial+".crt")
	if _, err := os.Stat(issuedPath); err == nil {
		return nil, fmt.Errorf("%w: a factory certificate was already issued for serial %s", ErrExists, opts.Serial)
	}
	// Reserve the EGM ID before signing; O_EXCL makes the reservation the
	// authoritative uniqueness check. Released if this serial turns out to
	// be taken after all.
	release := func() {}
	if opts.EGMID != "" {
		if release, err = reserveEGMID(pkiDir, opts.EGMID, opts.Serial); err != nil {
			return nil, err
		}
	}
	issued := false
	defer func() {
		if !issued {
			release()
		}
	}()

	cn := opts.CommonName
	if cn == "" {
		cn = info.Name + " EGM"
	}
	tmpl := &x509.Certificate{
		Subject: pkix.Name{
			Organization: []string{info.Name},
			CommonName:   cn,
			SerialNumber: opts.Serial,
		},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              FactoryCertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	cert, err := sign(tmpl, issuingCert, csr.PublicKey, issuingKey)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: factory certificate: %w", err)
	}

	// Record the issuance; O_EXCL makes this the authoritative
	// once-per-serial check even if two requests race past the Stat above.
	if err := os.MkdirAll(issuedDir, 0o750); err != nil {
		return nil, fmt.Errorf("vendorpki: create %s: %w", issuedDir, err)
	}
	if err := writeNew(issuedPath, certPEM(cert), 0o644); err != nil {
		return nil, err
	}
	issued = true
	if opts.EGMID != "" {
		if err := writeNew(filepath.Join(issuedDir, opts.Serial+".egmid"), []byte(opts.EGMID+"\n"), 0o644); err != nil {
			return nil, err
		}
	}
	return []*x509.Certificate{cert, issuingCert}, nil
}

// checkEGMID: a G2S unique identifier with this vendor's prefix.
func checkEGMID(id, prefix string) error {
	if prefix == "" {
		return errors.New("vendorpki: this PKI has no GSA manufacturer ID, so it can't assign EGM IDs (init it with one)")
	}
	if !egmIDPattern.MatchString(id) {
		return fmt.Errorf("vendorpki: EGM ID %q is not a G2S unique identifier (3 characters A-Z/0-9, '_', then 1-28 printable ASCII characters)", id)
	}
	if id[:3] != prefix {
		return fmt.Errorf("vendorpki: EGM ID %q must start with this vendor's GSA manufacturer ID %q", id, prefix)
	}
	return nil
}

// foldEGMID: the form under which two EGM IDs are the same for uniqueness
// (case-insensitive, insignificant spaces ignored), as X.509 name matching
// would compare them in a certificate CN.
func foldEGMID(id string) string {
	return strings.ToLower(strings.Join(strings.Fields(id), " "))
}

// reserveEGMID claims id for serial in <pki>/egm-ids/, failing with
// ErrEGMIDTaken if another machine has it. The returned func releases the
// claim.
func reserveEGMID(pkiDir, id, serial string) (func(), error) {
	dir := filepath.Join(pkiDir, egmIDsDirName)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("vendorpki: create %s: %w", dir, err)
	}
	path := filepath.Join(dir, hex.EncodeToString([]byte(foldEGMID(id))))
	if err := writeNew(path, []byte(serial+"\n"), 0o644); err != nil {
		if errors.Is(err, ErrExists) || errors.Is(err, os.ErrExist) {
			holder, _ := os.ReadFile(path)
			return nil, fmt.Errorf("%w: %q (machine %s)", ErrEGMIDTaken, id, strings.TrimSpace(string(holder)))
		}
		return nil, err
	}
	return func() { os.Remove(path) }, nil
}

// EGMID returns the EGM ID recorded when serial's factory certificate was
// issued, or "" if it was issued without one.
func EGMID(pkiDir, serial string) (string, error) {
	b, err := os.ReadFile(filepath.Join(pkiDir, issuedDirName, serial+".egmid"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("vendorpki: read EGM ID of %s: %w", serial, err)
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func checkDeviceKey(pub any) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return fmt.Errorf("%w: ECDSA curve %s (want P-256 or P-384)", ErrUnsupportedKey, k.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("%w: RSA-%d (want at least 2048 bits)", ErrUnsupportedKey, k.N.BitLen())
		}
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedKey, pub)
	}
	return nil
}

// ChainPEM encodes a certificate chain as concatenated PEM blocks.
func ChainPEM(chain []*x509.Certificate) []byte {
	var out []byte
	for _, c := range chain {
		out = append(out, certPEM(c)...)
	}
	return out
}

// RootCertPath is the path of the root certificate in pkiDir — the file an
// operator configures as this vendor's trust anchor.
func RootCertPath(pkiDir string) string { return filepath.Join(pkiDir, rootCertFile) }

// sign creates and parses a certificate, filling in a random serial
// number and RFC 5280 subject/authority key identifiers.
func sign(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	serial := make([]byte, 20)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	serial[0] &^= 0x80
	tmpl.SerialNumber = new(big.Int).SetBytes(serial)

	skid, err := subjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	tmpl.SubjectKeyId = skid
	if parent != tmpl {
		tmpl.AuthorityKeyId = parent.SubjectKeyId
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// subjectKeyID is RFC 5280 §4.2.1.2 method (1): SHA-1 of the
// subjectPublicKey BIT STRING contents.
func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spkiDER, &spki); err != nil {
		return nil, err
	}
	sum := sha1.Sum(spki.PublicKey.Bytes)
	return sum[:], nil
}

func loadCA(dir, certName, keyName string) (*x509.Certificate, crypto.Signer, error) {
	certPEMBytes, err := os.ReadFile(filepath.Join(dir, certName))
	if err != nil {
		return nil, nil, fmt.Errorf("vendorpki: read %s (run init first?): %w", certName, err)
	}
	block, _ := pem.Decode(certPEMBytes)
	if block == nil {
		return nil, nil, fmt.Errorf("vendorpki: no PEM block in %s", certName)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("vendorpki: parse %s: %w", certName, err)
	}
	keyPEMBytes, err := os.ReadFile(filepath.Join(dir, keyName))
	if err != nil {
		return nil, nil, fmt.Errorf("vendorpki: read %s: %w", keyName, err)
	}
	block, _ = pem.Decode(keyPEMBytes)
	if block == nil {
		return nil, nil, fmt.Errorf("vendorpki: no PEM block in %s", keyName)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("vendorpki: parse %s: %w", keyName, err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("vendorpki: %s is not a signing key", keyName)
	}
	return cert, signer, nil
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func mustKeyPEM(k crypto.Signer) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err) // only for key types this package generates itself
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// writeNew writes a file that must not already exist.
func writeNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
		return fmt.Errorf("vendorpki: create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("vendorpki: write %s: %w", path, err)
	}
	return f.Close()
}
