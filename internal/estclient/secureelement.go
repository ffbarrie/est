package estclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// SecureElement is the boundary around a device's factory key. It can
// produce signatures with the key and report its public half, and nothing
// else: there is deliberately no way to read the private key out of it.
//
// That is the property a real TPM or secure element provides — the key is
// generated inside the chip, is non-exportable, and every signature
// (CSR, TLS handshake) happens inside it — so a clone can't be made by
// copying the device's storage. FileSecureElement simulates it with a
// key file; a TPM-backed implementation can replace it without any other
// code changing.
type SecureElement interface {
	crypto.Signer
}

// FileSecureElement is a SecureElement backed by a PEM key file (0600).
// It is a simulation: the file can of course be copied, which is exactly
// what real hardware prevents.
type FileSecureElement struct {
	key *ecdsa.PrivateKey
}

// errKeyExists: a secure element's key is generated once and never
// replaced.
var errKeyExists = errors.New("estclient: secure element already holds a key")

// GenerateFileSecureElement generates a new P-256 key inside the simulated
// secure element stored at path. It refuses to replace an existing key.
func GenerateFileSecureElement(path string) (*FileSecureElement, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("estclient: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("estclient: encode key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errKeyExists
		}
		return nil, fmt.Errorf("estclient: create %s: %w", path, err)
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return nil, fmt.Errorf("estclient: write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("estclient: write %s: %w", path, err)
	}
	return &FileSecureElement{key: key}, nil
}

// OpenFileSecureElement opens the simulated secure element stored at path.
func OpenFileSecureElement(path string) (*FileSecureElement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("estclient: open secure element: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("estclient: no PEM block in %s", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("estclient: parse %s: %w", path, err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("estclient: %s holds a %T, want an ECDSA key", path, k)
	}
	return &FileSecureElement{key: key}, nil
}

// Public implements crypto.Signer.
func (s *FileSecureElement) Public() crypto.PublicKey { return s.key.Public() }

// Sign implements crypto.Signer.
func (s *FileSecureElement) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

var _ SecureElement = (*FileSecureElement)(nil)
