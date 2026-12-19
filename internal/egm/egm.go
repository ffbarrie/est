// Package egm simulates an electronic gaming machine (slot machine) as a
// PKI client: first its factory identity, created on the production line,
// and later (as the EST client) its operator identity on the casino floor.
//
// A machine's state lives in a directory that mirrors a real cabinet's
// storage:
//
//	<dir>/factory/   survives a RAM clear; written once, on the production line
//	  serial             the machine's serial number
//	  idevid.key         the simulated secure element (see SecureElement)
//	  idevid.csr         the request sent to the factory CA (PEM)
//	  idevid.crt         the factory certificate (IDevID)
//	  idevid-chain.pem   factory certificate + vendor issuing CA: presented in TLS
//	<dir>/operator/  the casino's credentials; wiped by a RAM clear (later steps)
//
// The factory flow is three steps, split across two organizations' tools:
//
//  1. FactoryCSR (machine): generate the key inside the secure element and
//     produce a PKCS#10 request carrying the serial number.
//  2. vendorpki.Sign (vendor's factory CA): verify the request, check the
//     serial strictly, issue the factory certificate.
//  3. InstallFactoryCert (machine): accept the certificate only if it is
//     for this machine's own key and serial and chains correctly.
//
// Nothing here imports the vendor CA or estd packages: the machine only
// exchanges files with them, as it would over the line controller and the
// casino network.
package egm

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
)

// Files under <dir>/factory/.
const (
	FactoryDir       = "factory"
	OperatorDir      = "operator"
	SerialFile       = "serial"
	EGMIDFile        = "egm-id"
	FactoryKeyFile   = "idevid.key"
	FactoryCSRFile   = "idevid.csr"
	FactoryCertFile  = "idevid.crt"
	FactoryChainFile = "idevid-chain.pem"
)

// ErrExists is returned when a step would overwrite factory state: a
// machine's factory key and certificate are created once and never
// replaced.
var ErrExists = errors.New("egm: factory identity already exists")

// Errors returned by InstallFactoryCert for a certificate this machine
// must not accept.
var (
	ErrWrongKey    = errors.New("egm: certificate is not for this machine's key")
	ErrWrongSerial = errors.New("egm: certificate serialNumber is not this machine's serial")
	ErrBadChain    = errors.New("egm: certificate chain is invalid")
)

var (
	serialPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

	// G2S unique identifier (GSA G2S schema t_uniqueIdentifier32): the
	// manufacturer's GSA prefix, '_', then 1-28 printable ASCII
	// characters. A machine's own copy, independent of estd's.
	egmIDPattern = regexp.MustCompile(`^[A-Z0-9]{3}_[ -~]{1,28}$`)
)

// RoleOU is the Organizational Unit of the G2S EGM role (GSA Network &
// Security Specification v2.1, Table 2.2). A machine's operator
// certificate carries it, and only it.
const RoleOU = "G2S_egm"

// Machine is a simulated EGM rooted at a directory.
type Machine struct {
	Dir string
}

// Open returns the Machine stored in dir (which need not exist yet).
func Open(dir string) *Machine { return &Machine{Dir: dir} }

func (m *Machine) factoryPath(name string) string {
	return filepath.Join(m.Dir, FactoryDir, name)
}

// Serial returns the machine's serial number.
func (m *Machine) Serial() (string, error) {
	b, err := os.ReadFile(m.factoryPath(SerialFile))
	if err != nil {
		return "", fmt.Errorf("egm: read serial (run factory-csr first?): %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// EGMID returns the machine's G2S EGM ID, programmed at the factory along
// with its serial number.
func (m *Machine) EGMID() (string, error) {
	b, err := os.ReadFile(m.factoryPath(EGMIDFile))
	if err != nil {
		return "", fmt.Errorf("egm: read EGM ID (run factory-csr first?): %w", err)
	}
	// Strip the newline only: an EGM ID may legitimately contain spaces.
	return strings.TrimSuffix(string(b), "\n"), nil
}

// SecureElement opens the machine's factory key store.
func (m *Machine) SecureElement() (SecureElement, error) {
	return OpenFileSecureElement(m.factoryPath(FactoryKeyFile))
}

// FactoryCSR is the production-line step on the machine: it generates the
// factory key inside the secure element, records the machine's serial
// number and G2S EGM ID (both assigned by the line), and writes a PKCS#10
// request whose subject carries only the serial number (subject serialNumber, OID
// 2.5.4.5) — everything else in the factory certificate is the vendor's
// to decide. It returns the request in PEM, also written to
// factory/idevid.csr. It refuses (ErrExists) if the machine already has a
// factory key.
func (m *Machine) FactoryCSR(serial, egmID string) ([]byte, error) {
	if !serialPattern.MatchString(serial) {
		return nil, fmt.Errorf("egm: invalid serial %q: use letters, digits, '.', '_' and '-' (max 64)", serial)
	}
	if !egmIDPattern.MatchString(egmID) {
		return nil, fmt.Errorf("egm: invalid EGM ID %q: a G2S unique identifier (3 characters A-Z/0-9, '_', then 1-28 printable ASCII characters)", egmID)
	}
	if err := os.MkdirAll(filepath.Join(m.Dir, FactoryDir), 0o750); err != nil {
		return nil, fmt.Errorf("egm: create factory storage: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(m.Dir, OperatorDir), 0o750); err != nil {
		return nil, fmt.Errorf("egm: create operator storage: %w", err)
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
	if err := writeNew(m.factoryPath(EGMIDFile), []byte(egmID+"\n"), 0o644); err != nil {
		return nil, err
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{SerialNumber: serial},
	}, se)
	if err != nil {
		return nil, fmt.Errorf("egm: create CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := writeNew(m.factoryPath(FactoryCSRFile), csrPEM, 0o644); err != nil {
		return nil, err
	}
	return csrPEM, nil
}

// InstallFactoryCert is the production-line step that stores the factory
// CA's answer on the machine. chainPEM is the factory certificate followed
// by the vendor issuing CA. The machine accepts it only if:
//
//   - the factory certificate is for the key in its secure element;
//   - its subject serialNumber is the machine's serial;
//   - it is an end-entity certificate allowing TLS client authentication;
//   - it is signed by the next certificate in the chain, which is a CA;
//   - if vendorRoot is non-nil, the chain verifies to it.
//
// It refuses (ErrExists) to replace an installed factory certificate.
func (m *Machine) InstallFactoryCert(chainPEM []byte, vendorRoot *x509.Certificate) error {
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
		return fmt.Errorf("%w: certificate has %q, machine is %q", ErrWrongSerial, leaf.Subject.SerialNumber, serial)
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
func (m *Machine) FactoryCertificate() (*x509.Certificate, error) {
	data, err := os.ReadFile(m.factoryPath(FactoryCertFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("egm: read factory certificate: %w", err)
	}
	chain, err := parseChain(data)
	if err != nil {
		return nil, err
	}
	return chain[0], nil
}

// FactoryChainPath and FactoryKeyPath locate the files a TLS client uses
// for the factory identity (the key path is the simulated secure element).
func (m *Machine) FactoryChainPath() string { return m.factoryPath(FactoryChainFile) }
func (m *Machine) FactoryKeyPath() string   { return m.factoryPath(FactoryKeyFile) }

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
		return fmt.Errorf("egm: create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("egm: write %s: %w", path, err)
	}
	return f.Close()
}
