package main

import (
	"bytes"
	"log/slog"
	"regexp"
	"testing"

	"github.com/ffbarrie/est/internal/observe"
)

func TestStdHandler(t *testing.T) {
	var out bytes.Buffer
	l := slog.New(newStdHandler(&out, slog.LevelInfo))
	l.Debug("hidden")
	l.Info("bootstrap enrollment", "vendor", "acme", "subject", "CN=ACM 1", "empty", "")
	l.With("a", 1).WithGroup("g").Warn("careful", "b", 2)
	want := regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d INFO bootstrap enrollment vendor=acme subject="CN=ACM 1" empty=""\n` +
		`\d{4}/\d\d/\d\d \d\d:\d\d:\d\d WARN careful a=1 g.b=2\n$`)
	if !want.Match(out.Bytes()) {
		t.Errorf("log output:\n%s", out.String())
	}
}

// TestObserveLogging: installed as estd installs it, logging neither
// deadlocks nor loses lines.
func TestObserveLogging(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var out bytes.Buffer
	hub := observe.NewHub(10)
	slog.SetDefault(slog.New(observe.LogHandler(newStdHandler(&out, slog.LevelInfo), hub)))
	slog.Info("one", "k", "v")
	if !bytes.Contains(out.Bytes(), []byte("INFO one k=v")) || len(hub.Since(0)) != 1 {
		t.Errorf("out %q, events %d", out.String(), len(hub.Since(0)))
	}
}
