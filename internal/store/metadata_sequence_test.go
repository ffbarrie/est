package store

import (
	"context"
	"sync"
	"testing"
)

func TestMetadataSequence(t *testing.T) {
	s, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if seq, d, err := s.MetadataSequence(ctx, "acme"); err != nil || seq != 0 || d != "" {
		t.Fatalf("none recorded: %d %q %v", seq, d, err)
	}
	if err := s.SetMetadataSequence(ctx, "acme", 3, "d3"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMetadataSequence(ctx, "acme", 3, "d3"); err != nil {
		t.Errorf("same sequence and digest again: %v", err)
	}
	if err := s.SetMetadataSequence(ctx, "acme", 3, "other"); err == nil {
		t.Error("same sequence, other digest: accepted")
	}
	if err := s.SetMetadataSequence(ctx, "acme", 2, "d2"); err == nil {
		t.Error("lower sequence: accepted")
	}
	if err := s.SetMetadataSequence(ctx, "kiosk", 1, "k1"); err != nil {
		t.Fatal(err)
	}
	if seq, d, _ := s.MetadataSequence(ctx, "acme"); seq != 3 || d != "d3" {
		t.Errorf("acme = %d %q, want 3 d3", seq, d)
	}
	if seq, d, _ := s.MetadataSequence(ctx, "kiosk"); seq != 1 || d != "k1" {
		t.Errorf("kiosk = %d %q, want 1 k1", seq, d)
	}

	// Concurrent writers never leave a lower sequence recorded.
	var wg sync.WaitGroup
	for i := uint64(4); i < 24; i++ {
		wg.Add(1)
		go func(i uint64) { defer wg.Done(); _ = s.SetMetadataSequence(ctx, "acme", i, "d") }(i)
	}
	wg.Wait()
	if seq, _, _ := s.MetadataSequence(ctx, "acme"); seq != 23 {
		t.Errorf("after concurrent writes: %d, want 23", seq)
	}
}
