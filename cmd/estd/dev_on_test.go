//go:build estddev

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ffbarrie/est/internal/estapi"
)

func TestSetupDev(t *testing.T) {
	if !devBuild {
		t.Fatal("devBuild false in the development build")
	}
	srv := &estapi.Server{}
	mux := http.NewServeMux()
	setupDev(srv, mux)
	if srv.Faults == nil {
		t.Fatal("no fault injector")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/dev/faults", nil))
	if rec.Code != 200 {
		t.Errorf("/dev/faults: %d", rec.Code)
	}
	// Without an observation listener: faults on, nothing to manage them.
	srv2 := &estapi.Server{}
	setupDev(srv2, nil)
	if srv2.Faults == nil {
		t.Error("no fault injector without observe")
	}
}
