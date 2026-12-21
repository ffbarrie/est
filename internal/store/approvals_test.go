package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestApprovalRequests(t *testing.T) {
	ctx := context.Background()
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fs.ListApprovalRequests(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	req := ApprovalRequest{Vendor: "acme", DeviceSerial: "AG-1", KeySHA256: "AB01", Subject: "CN=ACM_1",
		Rebootstrap: true, RequestedAt: time.Now().Truncate(time.Second), State: ApprovalPending}
	if err := fs.CreateApprovalRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	id := ApprovalID("acme", "AG-1", "ab01") // key hash case doesn't matter
	got, err := fs.ApprovalRequest(ctx, id)
	if err != nil || got == nil || got.ID != id || got.State != ApprovalPending || !got.Rebootstrap {
		t.Fatalf("ApprovalRequest: %+v, %v", got, err)
	}
	// Never over an existing one.
	again := req
	again.State = ApprovalApproved
	if err := fs.CreateApprovalRequest(ctx, again); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if got, _ := fs.ApprovalRequest(ctx, id); got.State != ApprovalPending {
		t.Fatal("second create overwrote the first")
	}

	// A decision replaces it.
	got.State, got.DecidedBy, got.ApprovedUntil = ApprovalApproved, "fred", time.Now().Add(time.Hour).Truncate(time.Second)
	if err := fs.PutApprovalRequest(ctx, *got); err != nil {
		t.Fatal(err)
	}
	if dec, _ := fs.ApprovalRequest(ctx, id); dec.State != ApprovalApproved || dec.DecidedBy != "fred" {
		t.Fatalf("after decision: %+v", dec)
	}
	// Put can't create one, nor relabel one under another device's ID.
	other := *got
	other.DeviceSerial = "AG-2"
	if err := fs.PutApprovalRequest(ctx, other); err == nil {
		t.Error("Put with a mismatched ID accepted")
	}
	other.ID = ApprovalID("acme", "AG-2", "ab01")
	if err := fs.PutApprovalRequest(ctx, other); err == nil {
		t.Error("Put created a request")
	}

	// Listing: oldest first, strays ignored.
	later := ApprovalRequest{Vendor: "kiosk", DeviceSerial: "K-1", KeySHA256: "cd", RequestedAt: req.RequestedAt.Add(time.Minute), State: ApprovalPending}
	fs.CreateApprovalRequest(ctx, later)
	os.WriteFile(filepath.Join(fs.dir, "approvals", "junk.json"), []byte("{"), 0o600)
	list, err := fs.ListApprovalRequests(ctx)
	if err != nil || len(list) != 2 || list[0].Vendor != "acme" || list[1].Vendor != "kiosk" {
		t.Fatalf("list: %+v, %v", list, err)
	}

	if err := fs.DeleteApprovalRequest(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got, _ := fs.ApprovalRequest(ctx, id); got != nil {
		t.Error("deleted request still there")
	}
	if err := fs.DeleteApprovalRequest(ctx, id); err != nil {
		t.Errorf("deleting a missing request: %v", err)
	}
	if _, err := fs.ApprovalRequest(ctx, "../../etc/passwd"); err == nil {
		t.Error("path-like ID accepted")
	}
}

// TestCreateApprovalRequest_Concurrent: of many concurrent creates for one
// device and key, exactly one succeeds.
func TestCreateApprovalRequest_Concurrent(t *testing.T) {
	fs, _ := NewFileStore(t.TempDir())
	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := fs.CreateApprovalRequest(context.Background(), ApprovalRequest{Vendor: "acme", DeviceSerial: "AG-1", KeySHA256: "ab", State: ApprovalPending})
			if err == nil {
				mu.Lock()
				created++
				mu.Unlock()
			} else if !errors.Is(err, ErrExists) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if created != 1 {
		t.Errorf("%d creates succeeded, want 1", created)
	}
}
