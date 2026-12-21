//go:build estddev

// Package devreset removes everything estd and its CA keep for one device,
// so it can bootstrap again as if new: a development tool, compiled only
// into the development build of estd (go build -tags estddev).
//
// A reset removes from estd's store the device's CSRs, certificates,
// their metadata and revocation records, its approval requests and its
// device index; and from the CA backend its own records of those
// certificates (openssl: index.txt lines and new_certs_dir copies, so
// they leave the CRL too). The local CA keeps no records of its own. A
// backend that keeps records estd can't remove (EJBCA) is refused.
// Vendor metadata is untouched: the device stays on the vendor's list.
package devreset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"

	"github.com/ffbarrie/est/internal/store"
)

// Store is what a reset needs of estd's store (store.FileStore in the
// development build).
type Store interface {
	ListDevices(ctx context.Context) ([]store.DeviceSummary, error)
	DeviceRecords(ctx context.Context, vendor, device string) (*store.DeviceRecords, error)
	ForgetDevice(ctx context.Context, recs *store.DeviceRecords) error
}

// CARecords is a CA backend's own record of what it issued.
type CARecords interface {
	ForgetCertificates(ctx context.Context, serials []*big.Int) (int, error)
}

// Resetter resets devices.
type Resetter struct {
	Store Store
	// CA removes the backend's records; nil when it keeps none (local).
	CA CARecords
	// Unsupported, if set, refuses every reset with this reason.
	Unsupported string
	// Changed, if set, is called after a reset (estd: refresh the CRL).
	Changed func()

	mu sync.Mutex // one reset at a time
}

// Request is the body of POST /dev/reset.
type Request struct {
	Vendor string `json:"vendor,omitempty"` // empty: the one vendor that has the device
	Device string `json:"device"`
	DryRun bool   `json:"dry_run,omitempty"`
}

// Report is what a reset removed, or would remove (DryRun).
type Report struct {
	*store.DeviceRecords
	CARecords int `json:"ca_records"` // index lines the CA backend removed
	// CAKeepsRecords: the CA backend has records of its own (openssl);
	// false for the local CA, whose records are estd's store.
	CAKeepsRecords bool `json:"ca_keeps_records"`
	DryRun         bool `json:"dry_run"`
}

// ErrUnknownDevice: nothing on record for the device.
var ErrUnknownDevice = errors.New("estd has no records of this device")

// Reset removes (or, DryRun, lists) everything on record for the device.
func (r *Resetter) Reset(ctx context.Context, req Request) (*Report, error) {
	if r.Unsupported != "" {
		return nil, errors.New(r.Unsupported)
	}
	if req.Device == "" {
		return nil, errors.New("no device: give its serialNumber")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if req.Vendor == "" {
		v, err := r.vendorOf(ctx, req.Device)
		if err != nil {
			return nil, err
		}
		req.Vendor = v
	}
	recs, err := r.Store.DeviceRecords(ctx, req.Vendor, req.Device)
	if err != nil {
		return nil, err
	}
	if recs.Empty() {
		return nil, fmt.Errorf("%s/%s: %w", req.Vendor, req.Device, ErrUnknownDevice)
	}
	rep := &Report{DeviceRecords: recs, DryRun: req.DryRun, CAKeepsRecords: r.CA != nil}
	if req.DryRun {
		return rep, nil
	}
	// The CA first: if that fails, estd still has every record and the
	// reset can simply be repeated.
	if r.CA != nil {
		n, err := r.CA.ForgetCertificates(ctx, recs.Serials())
		if err != nil {
			return nil, fmt.Errorf("CA records: %w", err)
		}
		rep.CARecords = n
	}
	if err := r.Store.ForgetDevice(ctx, recs); err != nil {
		return nil, err
	}
	if r.Changed != nil {
		r.Changed()
	}
	slog.Warn("device reset (development build): estd's records of it are gone, it can bootstrap as if new",
		"vendor", recs.Vendor, "device", recs.Device, "certificates", len(recs.Certificates),
		"approvals", len(recs.ApprovalIDs), "ca_records", rep.CARecords)
	return rep, nil
}

func (r *Resetter) vendorOf(ctx context.Context, device string) (string, error) {
	all, err := r.Store.ListDevices(ctx)
	if err != nil {
		return "", err
	}
	var vendors []string
	for _, d := range all {
		if d.Device == device {
			vendors = append(vendors, d.Vendor)
		}
	}
	switch len(vendors) {
	case 0:
		return "", fmt.Errorf("%s: %w", device, ErrUnknownDevice)
	case 1:
		return vendors[0], nil
	}
	return "", fmt.Errorf("%s is on record for vendors %s: say which", device, strings.Join(vendors, ", "))
}

// Handler serves GET /dev/devices and POST /dev/reset. Changes take JSON
// only and refuse cross-origin requests, so a web page elsewhere can't
// make them.
func Handler(r *Resetter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dev/devices", func(w http.ResponseWriter, req *http.Request) {
		all, err := r.Store.ListDevices(req.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": all, "unsupported": r.Unsupported})
	})
	mux.HandleFunc("POST /dev/reset", func(w http.ResponseWriter, req *http.Request) {
		if o := req.Header.Get("Origin"); o != "" && o != "http://"+req.Host {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if !strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "send the request as application/json", http.StatusUnsupportedMediaType)
			return
		}
		var body Request
		dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, 4<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			http.Error(w, "request: "+err.Error(), http.StatusBadRequest)
			return
		}
		rep, err := r.Reset(req.Context(), body)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, rep)
		case errors.Is(err, ErrUnknownDevice):
			http.Error(w, err.Error(), http.StatusNotFound)
		case r.Unsupported != "":
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
