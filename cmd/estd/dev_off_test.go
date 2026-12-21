//go:build !estddev

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ffbarrie/est/internal/estapi"
)

func TestSetupDev_Production(t *testing.T) {
	if devBuild {
		t.Fatal("devBuild true in the production build")
	}
	srv := &estapi.Server{}
	mux := http.NewServeMux()
	setupDev(srv, mux)
	if srv.Faults != nil {
		t.Error("the production build injects faults")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/dev/faults", nil))
	if rec.Code != 404 {
		t.Errorf("/dev/faults in production: %d", rec.Code)
	}
}
