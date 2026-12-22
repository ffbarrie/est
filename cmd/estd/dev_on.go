//go:build estddev

package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"

	"github.com/ffbarrie/est/internal/ca"
	opensslca "github.com/ffbarrie/est/internal/ca/openssl"
	"github.com/ffbarrie/est/internal/devclock"
	"github.com/ffbarrie/est/internal/devreset"
	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/faults"
	"github.com/ffbarrie/est/internal/observe"
	"github.com/ffbarrie/est/internal/store"
)

// devBuild: this is the development build (go build -tags estddev).
const devBuild = true

// setupDev turns on the development features, managed over the
// observation listener (obs, nil if "observe" isn't configured): forced
// failures, resetting a device, and a fake clock.
func setupDev(srv *estapi.Server, obs *http.ServeMux) {
	set := faults.NewSet()
	clock := &devclock.Clock{}
	srv.Faults = devHooks{faults: set, clock: clock}
	slog.Warn("DEVELOPMENT BUILD of estd: requests can be made to fail on purpose, devices can be reset and the clock moved. Never run this build in production.")
	if err := useClock(srv, clock); err != nil {
		slog.Warn("the fake clock won't date issued certificates", "err", err)
	}
	if obs == nil {
		slog.Warn("observe isn't configured, so the development tools can't be used: add \"observe\" to the config")
		return
	}
	r := newResetter(srv)
	dev := http.NewServeMux()
	fh, rh := faults.Handler(set), devreset.Handler(r)
	dev.Handle("/dev/faults", fh)
	dev.Handle("/dev/faults/", fh)
	dev.Handle("/dev/devices", rh)
	dev.Handle("/dev/reset", rh)
	dev.Handle("/dev/clock", devclock.Handler(clock))
	obs.Handle("/dev/", dev)
}

// useClock makes the fake clock estd's: client certificates are checked
// at its time (srv.Now, which estd puts in its TLS configuration), and the
// CA dates the certificates it issues by it.
func useClock(srv *estapi.Server, clock *devclock.Clock) error {
	srv.Clock = clock.Now
	switch b := srv.CA.(type) {
	case *ca.LocalCA:
		b.Now = clock.Now
	case *opensslca.CA:
		return b.UseClock(clock.Now)
	case *rolloverOpenSSL: // after cutover only the new CA issues
		return b.CA.UseClock(clock.Now)
	default:
		return fmt.Errorf("the %T CA backend dates certificates by its own clock", b)
	}
	return nil
}

// devHooks runs before each EST request: a trace step saying the clock is
// fake, then the forced failures.
type devHooks struct {
	faults *faults.Set
	clock  *devclock.Clock
}

func (h devHooks) Intercept(w http.ResponseWriter, r *http.Request, next http.Handler) bool {
	if h.clock.Offset() != 0 {
		observe.FromContext(r.Context()).Step("clock", observe.Info, h.clock.Describe()+" (development build)")
	}
	return h.faults.Intercept(w, r, next)
}

func newResetter(srv *estapi.Server) *devreset.Resetter {
	r := &devreset.Resetter{
		// srv.OnRevoke is set after setupDev runs, when the revocation
		// listener is configured: look it up at each reset.
		Changed: func() {
			if f := srv.OnRevoke; f != nil {
				f()
			}
		},
	}
	st, ok := srv.Store.(devreset.Store)
	if !ok {
		r.Unsupported = "this store can't reset devices"
		return r
	}
	r.Store = st
	switch b := srv.CA.(type) {
	case *ca.LocalCA: // estd's store is all the records there are
	case devreset.CARecords: // openssl, and openssl during a rollover
		r.CA = b
	default:
		r.Unsupported = "device reset works with the local and openssl CA backends only: this backend keeps its own records of what it issued"
	}
	return r
}

// ForgetCertificates forgets the serials in both openssl CAs after a
// rollover cutover (each ignores serials it didn't issue).
func (b *rolloverOpenSSL) ForgetCertificates(ctx context.Context, serials []*big.Int) (int, error) {
	n, err := b.CA.ForgetCertificates(ctx, serials)
	if err != nil {
		return n, err
	}
	m, err := b.old.ForgetCertificates(ctx, serials)
	return n + m, err
}

var (
	_ devreset.CARecords = (*opensslca.CA)(nil)
	_ devreset.CARecords = (*rolloverOpenSSL)(nil)
	_ devreset.Store     = (*store.FileStore)(nil)
)
