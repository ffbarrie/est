package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Operator approval of bootstrap enrollments (RFC 7030 §4.2.3: the server
// answers 202 + Retry-After until an operator approves). Each request
// held for approval is one ApprovalRequest, keyed by the device and the
// key it asks a certificate for: an approval covers exactly that key, so
// another request for the same device — a clone's, say — stays held.
//
// estd only ever creates a request (CreateApprovalRequest, never over an
// existing one) and deletes it once used; the operator's tool records the
// decision (PutApprovalRequest). Neither overwrites the other's write.

// Approval request states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
)

// ApprovalRequest is a bootstrap enrollment held for an operator's decision.
type ApprovalRequest struct {
	ID           string
	Vendor       string
	DeviceSerial string
	// KeySHA256 is the hex SHA-256 of the CSR's SubjectPublicKeyInfo: the
	// key the approval is for.
	KeySHA256 string
	// Subject is the identity requested, for the operator's information.
	Subject string
	// Rebootstrap: the device already has certificates (e.g. after a RAM
	// clear).
	Rebootstrap bool
	RequestedAt time.Time
	RemoteAddr  string

	State     string
	DecidedAt time.Time `json:",omitempty"`
	DecidedBy string    `json:",omitempty"`
	Comment   string    `json:",omitempty"`
	// ApprovedUntil is when an approval lapses if the device hasn't used
	// it by then.
	ApprovedUntil time.Time `json:",omitempty"`
}

// ApprovalID identifies the request for a device's key.
func ApprovalID(vendor, deviceSerial, keySHA256 string) string {
	sum := sha256.Sum256([]byte(vendor + "\x00" + deviceSerial + "\x00" + strings.ToLower(keySHA256)))
	return hex.EncodeToString(sum[:16])
}

// ErrExists is returned by CreateApprovalRequest when a request with that
// ID is already on record.
var ErrExists = errors.New("store: already exists")

func validApprovalID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (s *FileStore) approvalPath(id string) string {
	return filepath.Join(s.dir, "approvals", id+".json")
}

// CreateApprovalRequest implements Store: it records req (req.ID set from
// ApprovalID) unless a request with that ID exists (ErrExists).
func (s *FileStore) CreateApprovalRequest(ctx context.Context, req ApprovalRequest) error {
	req.ID = ApprovalID(req.Vendor, req.DeviceSerial, req.KeySHA256)
	data, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return err
	}
	path := s.approvalPath(req.ID)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Write it complete under a temporary name, then link it into place:
	// the link fails if the name exists, so the record appears whole and
	// never replaces another.
	tmp, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return fmt.Errorf("store: create approval request: %w", err)
	}
	return nil
}

// ApprovalRequest implements Store: the request with id, or nil if none.
func (s *FileStore) ApprovalRequest(ctx context.Context, id string) (*ApprovalRequest, error) {
	if !validApprovalID(id) {
		return nil, fmt.Errorf("store: invalid approval request ID %q", id)
	}
	data, err := os.ReadFile(s.approvalPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var req ApprovalRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("store: approval request %s: %w", id, err)
	}
	return &req, nil
}

// PutApprovalRequest implements Store: it replaces the request (an
// operator's decision), atomically. The request must exist.
func (s *FileStore) PutApprovalRequest(ctx context.Context, req ApprovalRequest) error {
	if want := ApprovalID(req.Vendor, req.DeviceSerial, req.KeySHA256); req.ID != want {
		return fmt.Errorf("store: approval request ID %q doesn't match its device and key", req.ID)
	}
	if _, err := os.Stat(s.approvalPath(req.ID)); err != nil {
		return fmt.Errorf("store: approval request %s: %w", req.ID, err)
	}
	data, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.approvalPath(req.ID), data, 0o640)
}

// DeleteApprovalRequest implements Store; deleting a missing one is not an
// error.
func (s *FileStore) DeleteApprovalRequest(ctx context.Context, id string) error {
	if !validApprovalID(id) {
		return fmt.Errorf("store: invalid approval request ID %q", id)
	}
	if err := os.Remove(s.approvalPath(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ListApprovalRequests implements Store, oldest request first.
func (s *FileStore) ListApprovalRequests(ctx context.Context) ([]ApprovalRequest, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "approvals"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ApprovalRequest
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || !validApprovalID(id) {
			continue // temp files and strays
		}
		req, err := s.ApprovalRequest(ctx, id)
		if err != nil {
			return nil, err
		}
		if req != nil {
			out = append(out, *req)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out, nil
}
