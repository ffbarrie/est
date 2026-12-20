package main

import (
	"net/http"
	"testing"

	"github.com/ffbarrie/est/internal/ca/ejbca"
	"github.com/ffbarrie/est/internal/estapi"
)

// TestNewESTServer_Timeouts: every timeout is set, and the write timeout
// (which covers the whole handler) outlasts the CA backend's, so a
// certificate is never issued and stored but cut off on the way out.
func TestNewESTServer_Timeouts(t *testing.T) {
	s := newESTServer(":0", http.NotFoundHandler(), nil)
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("unset timeout: %+v", s)
	}
	if s.WriteTimeout <= estapi.DefaultCATimeout || s.WriteTimeout <= ejbca.ClientTimeout {
		t.Errorf("WriteTimeout %v must exceed the CA timeouts (%v, EJBCA %v)", s.WriteTimeout, estapi.DefaultCATimeout, ejbca.ClientTimeout)
	}
}
