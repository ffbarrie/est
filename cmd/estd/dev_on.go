//go:build estddev

package main

import (
	"log/slog"
	"net/http"

	"github.com/ffbarrie/est/internal/estapi"
	"github.com/ffbarrie/est/internal/faults"
)

// devBuild: this is the development build (go build -tags estddev).
const devBuild = true

// setupDev turns on the development features: forced failures, managed
// over the observation listener (obs, nil if "observe" isn't configured).
func setupDev(srv *estapi.Server, obs *http.ServeMux) {
	set := faults.NewSet()
	srv.Faults = set
	slog.Warn("DEVELOPMENT BUILD of estd: requests can be made to fail on purpose. Never run this build in production.")
	if obs == nil {
		slog.Warn("observe isn't configured, so no forced failures can be set: add \"observe\" to the config")
		return
	}
	obs.Handle("/dev/", faults.Handler(set))
}
