package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"
)

// metadataSequence records the newest signed vendor metadata file estd has
// accepted for a vendor: <store>/metadata-sequence/<hex vendor ID>.json.
type metadataSequence struct {
	Sequence   uint64    `json:"sequence"`
	Digest     string    `json:"digest"`
	AcceptedAt time.Time `json:"accepted_at"`
}

func (s *FileStore) metadataSequencePath(vendorID string) string {
	return filepath.Join(s.dir, "metadata-sequence", hex.EncodeToString([]byte(vendorID))+".json")
}

// MetadataSequence returns the sequence and payload digest of the newest
// signed metadata file accepted for vendorID, or 0, "" if none.
func (s *FileStore) MetadataSequence(ctx context.Context, vendorID string) (uint64, string, error) {
	data, err := readFile(s.metadataSequencePath(vendorID))
	if errors.Is(err, ErrNotFound) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	var m metadataSequence
	if err := json.Unmarshal(data, &m); err != nil {
		return 0, "", fmt.Errorf("store: metadata sequence for %q: %w", vendorID, err)
	}
	return m.Sequence, m.Digest, nil
}

// SetMetadataSequence records the newest signed metadata file accepted for
// vendorID. It never lowers the recorded sequence or changes the digest of
// a recorded one.
func (s *FileStore) SetMetadataSequence(ctx context.Context, vendorID string, seq uint64, digest string) error {
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	last, lastDigest, err := s.MetadataSequence(ctx, vendorID)
	if err != nil {
		return err
	}
	if seq < last {
		return fmt.Errorf("store: metadata sequence for %q would go back from %d to %d", vendorID, last, seq)
	}
	if seq == last {
		if digest == lastDigest {
			return nil
		}
		return fmt.Errorf("store: metadata sequence %d for %q is already recorded with other content", seq, vendorID)
	}
	data, err := json.Marshal(metadataSequence{Sequence: seq, Digest: digest, AcceptedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	return writeFileAtomic(s.metadataSequencePath(vendorID), data, 0o640)
}
