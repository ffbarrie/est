// Package estclient simulates a device as an EST (RFC 7030) client: first
// its factory identity, created on the production line, and later its
// operator identity, enrolled and renewed with the operator's EST server.
//
// The identity a device asks its operator for is its Profile: by default
// (GenericProfile) a CN programmed at the factory, or its serial number;
// internal/egm adds the GSA G2S EGM profile for slot machines. Everything
// else — the secure element, commissioning, bootstrap enrollment, renewal,
// root rollover, RAM clear — is the same for every device.
//
// A device's state lives in a directory that mirrors a real device's
// storage:
//
//	<dir>/factory/   survives a RAM clear; written once, on the production line
//	  serial             the device's serial number
//	  common-name        the CN to request (generic profile; optional)
//	  egm-id             the G2S EGM ID (internal/egm's profile)
//	  idevid.key         the simulated secure element (see SecureElement)
//	  idevid.csr         the request sent to the factory CA (PEM)
//	  idevid.crt         the factory certificate (IDevID)
//	  idevid-chain.pem   factory certificate + vendor issuing CA: presented in TLS
//	<dir>/operator/  the casino's credentials; wiped by a RAM clear (later steps)
//
// The factory flow is three steps, split across two organizations' tools:
//
//  1. FactoryCSR (device): generate the key inside the secure element and
//     produce a PKCS#10 request carrying the serial number.
//  2. vendorpki.Sign (vendor's factory CA): verify the request, check the
//     serial strictly, issue the factory certificate.
//  3. InstallFactoryCert (device): accept the certificate only if it is
//     for this device's own key and serial and chains correctly.
//
// Nothing here imports the vendor CA or estd packages: the device only
// exchanges files with them, as it would over the line controller and the
// operator's network.
package estclient

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Files under <dir>/factory/.
const (
	FactoryDir       = "factory"
	OperatorDir      = "operator"
	SerialFile       = "serial"
	CommonNameFile   = "common-name"
	FactoryKeyFile   = "idevid.key"
	FactoryCSRFile   = "idevid.csr"
	FactoryCertFile  = "idevid.crt"
	FactoryChainFile = "idevid-chain.pem"
)

// ErrExists is returned when a step would overwrite factory state: a
// device's factory key and certificate are created once and never
// replaced.
var ErrExists = errors.New("estclient: factory identity already exists")

// Errors returned by InstallFactoryCert for a certificate this device
// must not accept.
var (
	ErrWrongKey    = errors.New("estclient: certificate is not for this device's key")
	ErrWrongSerial = errors.New("estclient: certificate serialNumber is not this device's serial")
	ErrBadChain    = errors.New("estclient: certificate chain is invalid")
)

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Profile is the operator identity a device asks for at bootstrap, and
// what it checks around it.
type Profile struct {
	// Name says what the device is, for messages ("device", "G2S EGM").
	Name string
	// Identity returns the subject CN and OUs the device requests (the
	// subject serialNumber, its serial, is always added) and requires in
	// every operator certificate it accepts, exactly.
	Identity func(d *Device) (cn string, ous []string, err error)
	// CheckServer, if set, vets the EST server's TLS certificate (after
	// it verified to the operator anchors), e.g. refusing one that carries
	// a role a device of this profile would trust as a peer.
	CheckServer func(cert *x509.Certificate) error
}

// GenericProfile: CN = the common name programmed at the factory
// (factory/common-name), or else the serial number; no OU. It matches
// estd's "generic" identity profile.
var GenericProfile = Profile{
	Name: "device",
	Identity: func(d *Device) (string, []string, error) {
		cn, err := d.CommonName()
		if err != nil {
			return "", nil, err
		}
		if cn == "" {
			if cn, err = d.Serial(); err != nil {
				return "", nil, err
			}
		}
		return cn, nil, nil
	},
}

// Device is a simulated device rooted at a directory.
type Device struct {
	Dir     string
	Profile Profile
	// Now, if set, is the device's clock: every certificate check uses it
	// (egm -clock, for trying expiry and clock skew). nil: time.Now.
	Now func() time.Time
}

func (m *Device) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Open returns the generic device stored in dir (which need not exist
// yet). Devices of another profile are opened with it set (egm.Open).
func Open(dir string) *Device { return &Device{Dir: dir, Profile: GenericProfile} }

// FactoryFile returns the contents of a file the production line wrote to
// factory/ with FactoryCSR, without its final newline, or "" if there is
// none.
func (m *Device) FactoryFile(name string) (string, error) {
	b, err := os.ReadFile(m.factoryPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("estclient: read %s: %w", name, err)
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

// CommonName returns the CN programmed at the factory, or "" if none was
// (the generic profile then uses the serial).
func (m *Device) CommonName() (string, error) { return m.FactoryFile(CommonNameFile) }

// CheckCommonName: a common name the line programs into a generic device,
// 1-64 printable ASCII characters without leading or trailing spaces (what
// estd accepts as a common_name).
func CheckCommonName(cn string) error {
	if cn == "" || len(cn) > 64 || cn[0] == ' ' || cn[len(cn)-1] == ' ' {
		return fmt.Errorf("estclient: invalid common name %q: 1 to 64 characters, no leading or trailing spaces", cn)
	}
	for i := 0; i < len(cn); i++ {
		if cn[i] < ' ' || cn[i] > '~' {
			return fmt.Errorf("estclient: invalid common name %q: printable ASCII only", cn)
		}
	}
	return nil
}

func (m *Device) factoryPath(name string) string {
	return filepath.Join(m.Dir, FactoryDir, name)
}

// Serial returns the device's serial number.
func (m *Device) Serial() (string, error) {
	b, err := os.ReadFile(m.factoryPath(SerialFile))
	if err != nil {
		return "", fmt.Errorf("estclient: read serial (run factory-csr first?): %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// SecureElement opens the device's factory key store.
func (m *Device) SecureElement() (SecureElement, error) {
	return OpenFileSecureElement(m.factoryPath(FactoryKeyFile))
}

// FactoryCSR is the production-line step on the device: it generates the
// factory key inside the secure element, records the device's serial
// number and any other identity the line programs (files: name ->
// contents in factory/, e.g. common-name, or internal/egm's egm-id; the
// caller validates them), and writes a PKCS#10
// request whose subject carries only the serial number (subject serialNumber, OID
// 2.5.4.5) — everything else in the factory certificate is the vendor's
// to decide. It returns the request in PEM, also written to
// factory/idevid.csr. It refuses (ErrExists) if the device already has a
// factory key.
func (m *Device) FactoryCSR(serial string, files map[string]string) ([]byte, error) {
	if !serialPattern.MatchString(serial) {
		return nil, fmt.Errorf("estclient: invalid serial %q: use letters, digits, '.', '_' and '-' (max 64)", serial)
	}
	for name := range files {
		if name == "" || strings.ContainsAny(name, `/\`) || name == SerialFile || strings.HasPrefix(name, "idevid") {
			return nil, fmt.Errorf("estclient: invalid factory file name %q", name)
		}
	}
	if err := os.MkdirAll(filepath.Join(m.Dir, FactoryDir), 0o750); err != nil {
		return nil, fmt.Errorf("estclient: create factory storage: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(m.Dir, OperatorDir), 0o750); err != nil {
		return nil, fmt.Errorf("estclient: create operator storage: %w", err)
	}

	se, err := GenerateFileSecureElement(m.factoryPath(FactoryKeyFile))
	if errors.Is(err, errKeyExists) {
		return nil, fmt.Errorf("%w: %s", ErrExists, m.Dir)
	}
	if err != nil {
		return nil, err
	}
	if err := writeNew(m.factoryPath(SerialFile), []byte(serial+"\n"), 0o644); err != nil {
		return nil, err
	}
	for name, contents := range files {
		if err := writeNew(m.factoryPath(name), []byte(contents+"\n"), 0o644); err != nil {
			return nil, err
		}
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{SerialNumber: serial},
	}, se)
	if err != nil {
		return nil, fmt.Errorf("estclient: create CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := writeNew(m.factoryPath(FactoryCSRFile), csrPEM, 0o644); err != nil {
		return nil, err
	}
	return csrPEM, nil
}

// InstallFactoryCert is the production-line step that stores the factory
// CA's answer on the device. chainPEM is the factory certificate followed
// by the vendor issuing CA. The device accepts it only if:
//
//   - the factory certificate is for the key in its secure element;
//   - its subject serialNumber is the device's serial;
//   - it is an end-entity certificate allowing TLS client authentication;
//   - it is signed by the next certificate in the chain, which is a CA;
//   - if vendorRoot is non-nil, the chain verifies to it.
//
// It refuses (ErrExists) to replace an installed factory certificate.
func (m *Device) InstallFactoryCert(chainPEM []byte, vendorRoot *x509.Certificate) error {
	if _, err := os.Stat(m.factoryPath(FactoryCertFile)); err == nil {
		return fmt.Errorf("%w: factory certificate already installed in %s", ErrExists, m.Dir)
	}
	serial, err := m.Serial()
	if err != nil {
		return err
	}
	se, err := m.SecureElement()
	if err != nil {
		return err
	}

	chain, err := parseChain(chainPEM)
	if err != nil {
		return err
	}
	if len(chain) < 2 {
		return fmt.Errorf("%w: need the factory certificate followed by its issuing CA, got %d certificate(s)", ErrBadChain, len(chain))
	}
	leaf, issuer := chain[0], chain[1]

	// Every stdlib public key type implements this; note crypto.PublicKey
	// is a defined type, so the parameter must be spelled that way.
	type equaler interface {
		Equal(x crypto.PublicKey) bool
	}
	pub, ok := leaf.PublicKey.(equaler)
	if !ok || !pub.Equal(se.Public()) {
		return ErrWrongKey
	}
	if leaf.Subject.SerialNumber != serial {
		return fmt.Errorf("%w: certificate has %q, device is %q", ErrWrongSerial, leaf.Subject.SerialNumber, serial)
	}
	if leaf.IsCA || !hasClientAuth(leaf) {
		return fmt.Errorf("%w: factory certificate must be an end-entity certificate allowing TLS client authentication", ErrBadChain)
	}
	if !issuer.IsCA {
		return fmt.Errorf("%w: second certificate is not a CA", ErrBadChain)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: factory certificate not signed by the issuing CA: %v", ErrBadChain, err)
	}
	if vendorRoot != nil {
		roots := x509.NewCertPool()
		roots.AddCert(vendorRoot)
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			CurrentTime: m.now(),
		}); err != nil {
			return fmt.Errorf("%w: does not verify to the vendor root: %v", ErrBadChain, err)
		}
	}

	if err := writeNew(m.factoryPath(FactoryChainFile), chainPEMOf(chain), 0o644); err != nil {
		return err
	}
	// Written last: its presence marks the factory identity as complete.
	return writeNew(m.factoryPath(FactoryCertFile), chainPEMOf(chain[:1]), 0o644)
}

// FactoryCertificate returns the installed factory certificate, or nil if
// none is installed yet.
func (m *Device) FactoryCertificate() (*x509.Certificate, error) {
	data, err := os.ReadFile(m.factoryPath(FactoryCertFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("estclient: read factory certificate: %w", err)
	}
	chain, err := parseChain(data)
	if err != nil {
		return nil, err
	}
	return chain[0], nil
}

// FactoryChainPath and FactoryKeyPath locate the files a TLS client uses
// for the factory identity (the key path is the simulated secure element).
func (m *Device) FactoryChainPath() string { return m.factoryPath(FactoryChainFile) }
func (m *Device) FactoryKeyPath() string   { return m.factoryPath(FactoryKeyFile) }

func hasClientAuth(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 {
		return true // no EKU extension: unrestricted
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func parseChain(data []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse certificate: %v", ErrBadChain, err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: no certificates found", ErrBadChain)
	}
	return chain, nil
}

func chainPEMOf(chain []*x509.Certificate) []byte {
	var out []byte
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// writeNew writes a file that must not already exist.
func writeNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
		return fmt.Errorf("estclient: create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("estclient: write %s: %w", path, err)
	}
	return f.Close()
}
