package cli

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/estclient"
)

func TestParseOffset(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"400d": 400 * 24 * time.Hour, "+1d12h": 36 * time.Hour, "-90m": -90 * time.Minute, "25h": 25 * time.Hour, "0": 0,
	} {
		if got, err := ParseOffset(in); err != nil || got != want {
			t.Errorf("ParseOffset(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "soon", "1y", "-d", "1d-1h", "36601d", "36600d1h"} {
		if _, err := ParseOffset(in); err == nil {
			t.Errorf("ParseOffset(%q) accepted", in)
		}
	}
}

func TestValidity(t *testing.T) {
	c := &x509.Certificate{NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	p := &Program{Open: nil}
	if got := p.validity(c); got != "" {
		t.Errorf("valid: %q", got)
	}
	p.clock = 2 * 24 * time.Hour
	if got := p.validity(c); got != "  (EXPIRED)" {
		t.Errorf("expired: %q", got)
	}
	p.clock = -2 * time.Hour
	if got := p.validity(c); !strings.HasPrefix(got, "  (NOT YET VALID") {
		t.Errorf("not yet valid: %q", got)
	}
	// open gives the device the program's clock, and only when moved.
	p.Open = estclient.Open
	if d := p.open("x"); d.Now == nil || d.Now().Sub(time.Now()) > -time.Hour {
		t.Error("open with a clock: the device runs at real time")
	}
	p.clock = 0
	if d := p.open("x"); d.Now != nil {
		t.Error("open without a clock set Now")
	}
}

func TestFormatOffset(t *testing.T) {
	for d, want := range map[time.Duration]string{400 * 24 * time.Hour: "+400d", -36 * time.Hour: "-1d12h0m0s", 90 * time.Minute: "+1h30m0s"} {
		if got := formatOffset(d); got != want {
			t.Errorf("formatOffset(%v) = %q, want %q", d, got, want)
		}
	}
}
