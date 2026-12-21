package store

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// FileStore is a Store implementation backed by the local filesystem:
//
//	<dir>/csrs/<serial-hex>.der
//	<dir>/certs/<serial-hex>.der
//	<dir>/certs/<serial-hex>.json          (Metadata)
//	<dir>/devices/<vendor>/<device-hex>    (device index: one serial-hex per line)
//	<dir>/revoked/<serial-hex>.json        (Revocation)
//
// serial-hex is the zero-padded, lowercase hex encoding of the serial
// number, giving unique, fixed-width, filesystem-sortable names.
// device-hex is the hex encoding of the device serial string's bytes, so
// any characters a vendor uses in serial numbers are safe as a file name.
// Writes go to a temp file followed by an atomic rename, so a crash never
// leaves a partially-written file in place.
//
// Like the openssl backend, FileStore assumes it is the only process
// writing to dir; mu serializes read-modify-write updates of the device
// index within this process.
type FileStore struct {
	dir   string
	mu    sync.Mutex
	seqMu sync.Mutex // SetMetadataSequence's read-check-write
}

// NewFileStore returns a FileStore rooted at dir. dir is created if it does
// not already exist.
func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("store: create %s: %w", dir, err)
	}
	return &FileStore{dir: dir}, nil
}

func serialHex(serial *big.Int) string {
	return fmt.Sprintf("%040x", serial)
}

func (s *FileStore) csrPath(serial *big.Int) string {
	return filepath.Join(s.dir, "csrs", serialHex(serial)+".der")
}

func (s *FileStore) certPath(serial *big.Int) string {
	return filepath.Join(s.dir, "certs", serialHex(serial)+".der")
}

func (s *FileStore) certMetaPath(serial *big.Int) string {
	return filepath.Join(s.dir, "certs", serialHex(serial)+".json")
}

func (s *FileStore) revokedPath(serial *big.Int) string {
	return filepath.Join(s.dir, "revoked", serialHex(serial)+".json")
}

func (s *FileStore) deviceIndexPath(vendor, deviceSerial string) string {
	return filepath.Join(s.dir, "devices", vendor, hex.EncodeToString([]byte(deviceSerial)))
}

// writeFileAtomic writes data to path via a temp file in the same
// directory followed by a rename, so concurrent readers never observe a
// partially-written file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpPath, path, err)
	}
	return nil
}

// readFile is os.ReadFile, mapping a missing file to ErrNotFound.
func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, filepath.Base(path))
	}
	return data, err
}

// PutCSR implements Store, writing csrDER to <dir>/csrs/<serial-hex>.der.
func (s *FileStore) PutCSR(ctx context.Context, serial *big.Int, csrDER []byte, meta Metadata) error {
	return writeFileAtomic(s.csrPath(serial), csrDER, 0o640)
}

// PutCertificate implements Store, writing certDER and meta to
// <dir>/certs/<serial-hex>.der and .json respectively, then adding the
// serial to the device index when meta names a device.
func (s *FileStore) PutCertificate(ctx context.Context, serial *big.Int, certDER []byte, meta Metadata) error {
	if err := writeFileAtomic(s.certPath(serial), certDER, 0o640); err != nil {
		return err
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	if err := writeFileAtomic(s.certMetaPath(serial), metaJSON, 0o640); err != nil {
		return err
	}
	if meta.DeviceSerial == "" {
		return nil
	}
	if meta.Vendor == "" || strings.ContainsAny(meta.Vendor, `/\`) || meta.Vendor == "." || meta.Vendor == ".." {
		return fmt.Errorf("store: invalid vendor %q for device index", meta.Vendor)
	}
	return s.appendDeviceIndex(meta.Vendor, meta.DeviceSerial, serial)
}

func (s *FileStore) appendDeviceIndex(vendor, deviceSerial string, serial *big.Int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := s.deviceIndexPath(vendor, deviceSerial)
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read device index: %w", err)
	}
	line := serialHex(serial)
	for _, l := range strings.Split(string(existing), "\n") {
		if l == line {
			return nil
		}
	}
	return writeFileAtomic(path, append(existing, []byte(line+"\n")...), 0o640)
}

// GetCertificate implements Store, reading back a certificate previously
// written by PutCertificate.
func (s *FileStore) GetCertificate(ctx context.Context, serial *big.Int) (*x509.Certificate, error) {
	der, err := readFile(s.certPath(serial))
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// GetMetadata implements Store.
func (s *FileStore) GetMetadata(ctx context.Context, serial *big.Int) (*Metadata, error) {
	data, err := readFile(s.certMetaPath(serial))
	if err != nil {
		return nil, fmt.Errorf("read metadata: %w", err)
	}
	var meta Metadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parse metadata: %w", err)
	}
	return &meta, nil
}

// CertificatesForDevice implements Store.
func (s *FileStore) CertificatesForDevice(ctx context.Context, vendor, deviceSerial string) ([]*big.Int, error) {
	s.mu.Lock()
	data, err := os.ReadFile(s.deviceIndexPath(vendor, deviceSerial))
	s.mu.Unlock()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read device index: %w", err)
	}
	var serials []*big.Int
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if l == "" {
			continue
		}
		n, ok := new(big.Int).SetString(l, 16)
		if !ok {
			return nil, fmt.Errorf("store: malformed device index entry %q", l)
		}
		serials = append(serials, n)
	}
	return serials, nil
}

// Revoke implements Store, writing <dir>/revoked/<serial-hex>.json. An
// existing record is left untouched, so the first revocation time and
// reason are the ones kept.
func (s *FileStore) Revoke(ctx context.Context, serial *big.Int, rev Revocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := s.revokedPath(serial)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	data, err := json.MarshalIndent(rev, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal revocation: %w", err)
	}
	return writeFileAtomic(path, data, 0o640)
}

// Revocation implements Store.
func (s *FileStore) Revocation(ctx context.Context, serial *big.Int) (*Revocation, error) {
	data, err := os.ReadFile(s.revokedPath(serial))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read revocation: %w", err)
	}
	var rev Revocation
	if err := json.Unmarshal(data, &rev); err != nil {
		return nil, fmt.Errorf("parse revocation: %w", err)
	}
	return &rev, nil
}

// ListRevocations implements Store, reading every record in
// <dir>/revoked/.
func (s *FileStore) ListRevocations(ctx context.Context) ([]RevokedCertificate, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "revoked"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list revocations: %w", err)
	}
	var out []RevokedCertificate
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		serial, ok := new(big.Int).SetString(strings.TrimSuffix(name, ".json"), 16)
		if !ok {
			continue // temp files and strays
		}
		rev, err := s.Revocation(ctx, serial)
		if err != nil {
			return nil, err
		}
		if rev != nil {
			out = append(out, RevokedCertificate{Serial: serial, Revocation: *rev})
		}
	}
	return out, nil
}

// ListCertificates implements Store.
func (s *FileStore) ListCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "certs"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	var out []*x509.Certificate
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".der") || strings.HasPrefix(name, ".") {
			continue
		}
		serial, ok := new(big.Int).SetString(strings.TrimSuffix(name, ".der"), 16)
		if !ok {
			continue // temp files and strays
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cert, err := s.GetCertificate(ctx, serial)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

var _ Store = (*FileStore)(nil)
