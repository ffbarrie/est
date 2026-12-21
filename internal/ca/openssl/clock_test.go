//go:build estddev

package openssl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUseClock: certificates are dated by the given clock, for
// default_days, by the real openssl.
func TestUseClock(t *testing.T) {
	c := newTestCA(t)
	fake := time.Now().Add(400 * 24 * time.Hour).UTC().Truncate(time.Second)
	if err := c.UseClock(func() time.Time { return fake }); err != nil {
		t.Fatal(err)
	}
	cert := issueTestCert(t, c, "future")
	if !cert.NotBefore.Equal(fake) || !cert.NotAfter.Equal(fake.Add(365*24*time.Hour)) {
		t.Errorf("dated %v to %v, want %v + 365 days", cert.NotBefore, cert.NotAfter, fake)
	}
	// default_days missing: openssl's 30; not a number: refused.
	cnf, _ := os.ReadFile(c.configFile)
	without := strings.Replace(string(cnf), "default_days    = 365\n", "", 1)
	os.WriteFile(c.configFile, []byte(without), 0o640)
	if err := c.UseClock(func() time.Time { return fake }); err != nil {
		t.Fatal(err)
	}
	if _, until := c.Dates(); until.Sub(fake) != 30*24*time.Hour {
		t.Errorf("without default_days: %v", until.Sub(fake))
	}
	os.WriteFile(c.configFile, []byte(strings.Replace(string(cnf), "= 365", "= soon", 1)), 0o640)
	if err := c.UseClock(time.Now); err == nil {
		t.Error("default_days = soon accepted")
	}
	if err := NewCA("openssl", filepath.Join(t.TempDir(), "none.cnf"), nil, "x").UseClock(time.Now); err == nil {
		t.Error("missing config accepted")
	}
}

func TestOpenSSLTime(t *testing.T) {
	if got := opensslTime(time.Date(2051, 2, 3, 4, 5, 6, 0, time.FixedZone("x", 3600))); got != "20510203030506Z" {
		t.Errorf("opensslTime: %q", got)
	}
}
