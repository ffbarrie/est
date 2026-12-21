package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/observe"
)

func TestFormatEvent(t *testing.T) {
	at := time.Date(2026, 12, 21, 13, 4, 5, 6e6, time.Local)
	cases := []struct {
		e    observe.Event
		want []string
	}{
		{observe.Event{Time: at, Type: observe.TypeRequest, Request: "7", Endpoint: "simpleenroll", Remote: "10.0.0.5:4000",
			Certs: []observe.Cert{{Role: "client", Subject: "CN=Phoenix 27"}, {Role: "chain", Subject: "CN=Root"}}},
			[]string{"13:04:05.006 #7 → simpleenroll from 10.0.0.5:4000", "client CN=Phoenix 27"}},
		{observe.Event{Time: at, Type: observe.TypeStep, Request: "7", Step: "vendor list", Outcome: observe.Fail, Detail: "not listed",
			Fields: map[string]string{"model": "P27", "device": "acme/AG-1"}},
			[]string{"#7   ✗ vendor list: not listed", "(device=acme/AG-1 model=P27)"}},
		{observe.Event{Time: at, Type: observe.TypeStep, Request: "7", Step: "operator approval", Outcome: observe.Hold},
			[]string{"⏸ operator approval"}},
		{observe.Event{Time: at, Type: observe.TypeResponse, Request: "7", Status: 202, Outcome: observe.Hold, Detail: "waiting",
			DurationMS: 4.25, Fields: map[string]string{"retry_after": "60 s"}},
			[]string{"#7 ← 202 waiting", "(retry_after=60 s)", "4.2 ms"}},
		{observe.Event{Time: at, Type: observe.TypeLog, Level: "WARN", Detail: "careful", Fields: map[string]string{"vendor": "acme"}},
			[]string{"13:04:05.006 WARN careful", "(vendor=acme)"}},
	}
	for _, c := range cases {
		got := formatEvent(c.e, false)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s event: %q lacks %q", c.e.Type, got, w)
			}
		}
		if strings.Contains(got, "\x1b[") {
			t.Errorf("colour without -color: %q", got)
		}
	}
	if got := formatEvent(cases[1].e, true); !strings.Contains(got, ansiRed+"✗"+ansiReset) {
		t.Errorf("coloured fail: %q", got)
	}
	if strings.Contains(formatEvent(cases[0].e, false), "CN=Root") {
		t.Error("the chain is printed, not just the client certificate")
	}
}

func TestStreamEvents(t *testing.T) {
	hub := observe.NewHub(100)
	hub.Publish(observe.Event{Type: observe.TypeLog, Detail: "old"})
	srv := httptest.NewServer(observe.Handler(hub))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got []string
	opened := false
	go func() {
		time.Sleep(50 * time.Millisecond)
		hub.Publish(observe.Event{Type: observe.TypeLog, Detail: "new"})
	}()
	last, reset, _ := streamEvents(ctx, srv.URL+"/events?since=now", func() { opened = true }, func(e observe.Event) {
		got = append(got, e.Detail)
		cancel()
	})
	if !opened || strings.Join(got, ",") != "new" || last != 2 || reset {
		t.Errorf("since=now: opened %v, %v, last %d, reset %v", opened, got, last, reset)
	}

	// Resuming from a sequence of an earlier run: the reset brings last
	// back and everything kept is replayed.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	got = nil
	last, reset, _ = streamEvents(ctx2, srv.URL+"/events?since=99", func() {}, func(e observe.Event) {
		got = append(got, e.Detail)
		if len(got) == 2 {
			cancel2()
		}
	})
	if strings.Join(got, ",") != "old,new" || last != 2 || !reset {
		t.Errorf("after a restart: %v, last %d, reset %v", got, last, reset)
	}

	// A restart with nothing new yet: the reset alone is reported.
	empty := httptest.NewServer(observe.Handler(observe.NewHub(10)))
	t.Cleanup(empty.Close)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel3()
	last, reset, _ = streamEvents(ctx3, empty.URL+"/events?since=99", func() {}, func(observe.Event) {})
	if last != 0 || !reset {
		t.Errorf("reset with no events: last %d, reset %v", last, reset)
	}

	if _, _, err := streamEvents(context.Background(), srv.URL+"/nope", func() { t.Error("opened a 404") }, func(observe.Event) {}); err == nil {
		t.Error("404 accepted")
	}
}

func TestRunWatchFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runWatch([]string{"-color", "pink"}, &out, &errOut); code != 2 {
		t.Errorf("-color pink: %d", code)
	}
	if code := runWatch([]string{"-nope"}, &out, &errOut); code != 2 {
		t.Errorf("unknown flag: %d", code)
	}
}
