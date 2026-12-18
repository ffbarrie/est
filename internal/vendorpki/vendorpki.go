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
//	<dir>/vendor.json  vendor name, used as the subject O of issued certs
package vendorpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	rootCertFile    = "root.crt"
	rootKeyFile     = "root.key"
	issuingCertFile = "issuing.crt"
	issuingKeyFile  = "issuing.key"
	vendorFile      = "vendor.json"

	// Device output files, under <out>/<serial>/.
	DeviceKeyFile   = "device.key"
	DeviceCertFile  = "device.crt"
	DeviceChainFile = "chain.pem" // device cert + issuing CA: what the device presents in TLS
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

// ErrExists is returned when Init or Issue would overwrite an existing
// PKI or device identity. Neither is ever overwritten: a factory identity
// is permanent, and replacing a vendor root would orphan every device
// already shipped.
var ErrExists = errors.New("vendorpki: already exists")

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type vendorInfo struct {
	Name string `json:"name"`
}

// Init creates a two-tier factory PKI in dir for vendorName. dir is
// created if needed; Init refuses (ErrExists) if a PKI is already there.
func Init(dir, vendorName string) error {
	if vendorName == "" {
		return errors.New("vendorpki: vendor name is required")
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

	info, err := json.MarshalIndent(vendorInfo{Name: vendorName}, "", "  ")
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
	return nil
}

// IssueOptions controls a factory certificate.
type IssueOptions struct {
	// Serial is the device serial number, placed in the subject
	// serialNumber attribute (OID 2.5.4.5) as IEEE 802.1AR specifies.
	// Letters, digits, '.', '_' and '-' only, at most 64 characters (it
	// also names the device's output directory).
	Serial string

	// CommonName is the subject CN, typically the product line. Defaults
	// to "<vendor> EGM".
	CommonName string
}

// Device is the result of Issue: where the device's identity was written.
type Device struct {
	Dir       string // <out>/<serial>
	KeyPath   string
	CertPath  string
	ChainPath string
	Cert      *x509.Certificate
}

// Issue generates a device key pair and signs a factory certificate for it
// with the issuing CA in pkiDir, writing the device's identity to
// <outDir>/<serial>/. It refuses (ErrExists) if that device already has an
// identity.
//
// In this first version the key is generated here, standing in for the
// device generating it in its secure element on the production line.
func Issue(pkiDir, outDir string, opts IssueOptions) (*Device, error) {
	if !serialPattern.MatchString(opts.Serial) {
		return nil, fmt.Errorf("vendorpki: invalid serial %q: use letters, digits, '.', '_' and '-' (max 64)", opts.Serial)
	}

	var info vendorInfo
	raw, err := os.ReadFile(filepath.Join(pkiDir, vendorFile))
	if err != nil {
		return nil, fmt.Errorf("vendorpki: read vendor info (run init first?): %w", err)
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("vendorpki: parse %s: %w", vendorFile, err)
	}
	issuingCert, issuingKey, err := loadCA(pkiDir, issuingCertFile, issuingKeyFile)
	if err != nil {
		return nil, err
	}

	devDir := filepath.Join(outDir, opts.Serial)
	if _, err := os.Stat(devDir); err == nil {
		return nil, fmt.Errorf("%w: device %s in %s", ErrExists, opts.Serial, outDir)
	}

	cn := opts.CommonName
	if cn == "" {
		cn = info.Name + " EGM"
	}

	devKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: generate device key: %w", err)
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
	cert, err := sign(tmpl, issuingCert, devKey.Public(), issuingKey)
	if err != nil {
		return nil, fmt.Errorf("vendorpki: factory certificate: %w", err)
	}

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("vendorpki: create %s: %w", outDir, err)
	}
	if err := os.Mkdir(devDir, 0o750); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w: device %s in %s", ErrExists, opts.Serial, outDir)
		}
		return nil, fmt.Errorf("vendorpki: create %s: %w", devDir, err)
	}
	d := &Device{
		Dir:       devDir,
		KeyPath:   filepath.Join(devDir, DeviceKeyFile),
		CertPath:  filepath.Join(devDir, DeviceCertFile),
		ChainPath: filepath.Join(devDir, DeviceChainFile),
		Cert:      cert,
	}
	if err := writeNew(d.KeyPath, mustKeyPEM(devKey), 0o600); err != nil {
		return nil, err
	}
	if err := writeNew(d.CertPath, certPEM(cert), 0o644); err != nil {
		return nil, err
	}
	if err := writeNew(d.ChainPath, append(certPEM(cert), certPEM(issuingCert)...), 0o644); err != nil {
		return nil, err
	}
	return d, nil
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
