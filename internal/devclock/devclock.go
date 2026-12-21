//go:build estddev

// Package devclock is the development build's fake clock for estd: the
// real time shifted by an offset that is advanced or reset while estd
// runs, to try certificate expiry and renewal without waiting. It moves
// the time at which client certificates are checked and the dates of the
// certificates estd issues. Compiled only into the development build (go
// build -tags estddev).
package devclock

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// MaxOffset bounds the offset either way.
const MaxOffset = 100 * 366 * 24 * time.Hour

// Clock is the real time plus an offset. The zero value runs at real time.
type Clock struct {
	offset atomic.Int64
	real   func() time.Time // nil: time.Now (tests set it)
}

func (c *Clock) realNow() time.Time {
	if c.real != nil {
		return c.real()
	}
	return time.Now()
}

// Now is the fake time.
func (c *Clock) Now() time.Time { return c.realNow().Add(c.Offset()) }

// Offset is how far the clock is from the real time.
func (c *Clock) Offset() time.Duration { return time.Duration(c.offset.Load()) }

// Set sets the offset.
func (c *Clock) Set(d time.Duration) error {
	if d > MaxOffset || d < -MaxOffset {
		return fmt.Errorf("offset %s: at most 100 years either way", Format(d))
	}
	c.offset.Store(int64(d))
	return nil
}

// Advance moves the clock by d (negative: back).
func (c *Clock) Advance(d time.Duration) error { return c.Set(c.Offset() + d) }

// Parse reads an offset: a Go duration ("25h", "-90m") that may start
// with whole days ("400d", "1d12h", "-30d").
func Parse(s string) (time.Duration, error) {
	bad := fmt.Errorf("%q: give days and/or a duration, e.g. 400d, 1d12h, 25h, -90m", s)
	t := strings.TrimPrefix(strings.TrimSpace(s), "+")
	neg := strings.HasPrefix(t, "-")
	t = strings.TrimPrefix(t, "-")
	if t == "" {
		return 0, bad
	}
	var d time.Duration
	if i := strings.IndexByte(t, 'd'); i >= 0 {
		n, err := strconv.Atoi(t[:i])
		if err != nil || n < 0 || n > 36600 {
			return 0, bad
		}
		d, t = time.Duration(n)*24*time.Hour, t[i+1:]
	}
	if t != "" {
		rest, err := time.ParseDuration(t)
		if err != nil || rest < 0 {
			return 0, bad
		}
		d += rest
	}
	if neg {
		d = -d
	}
	return d, nil
}

// Format writes d with whole days first ("400d", "1d12h0m0s", "-2h0m0s").
func Format(d time.Duration) string {
	if d == 0 {
		return "0"
	}
	sign := ""
	if d < 0 {
		sign, d = "-", -d
	}
	days := d / (24 * time.Hour)
	rest := d % (24 * time.Hour)
	switch {
	case days == 0:
		return sign + rest.String()
	case rest == 0:
		return fmt.Sprintf("%s%dd", sign, days)
	}
	return fmt.Sprintf("%s%dd%s", sign, days, rest)
}

// Describe is a one-line description, for a request's trace and the log.
func (c *Clock) Describe() string {
	off := c.Offset()
	dir := "ahead of"
	if off < 0 {
		dir = "behind"
	}
	mag := off
	if mag < 0 {
		mag = -mag
	}
	return fmt.Sprintf("estd's clock is %s %s the real time: %s", Format(mag), dir, c.Now().UTC().Format("2006-01-02 15:04:05 MST"))
}

// State is what GET /dev/clock answers.
type State struct {
	Now    time.Time `json:"now"`
	Real   time.Time `json:"real"`
	Offset string    `json:"offset"` // Format
}

func (c *Clock) state() State {
	r := c.realNow()
	off := c.Offset()
	return State{Now: r.Add(off).UTC(), Real: r.UTC(), Offset: Format(off)}
}

// Request is the body of POST /dev/clock: either advance it by Advance,
// or set the offset to Offset ("0": back to real time).
type Request struct {
	Advance string `json:"advance,omitempty"`
	Offset  string `json:"offset,omitempty"`
}

// Handler serves GET and POST /dev/clock. Changes take JSON only and
// refuse cross-origin requests.
func Handler(c *Clock) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dev/clock", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, c.state())
	})
	mux.HandleFunc("POST /dev/clock", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "send the request as application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := c.apply(req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, c.state())
	})
	return mux
}

func (c *Clock) apply(req Request) error {
	if (req.Advance == "") == (req.Offset == "") {
		return errors.New("give either advance or offset")
	}
	v := req.Advance
	if v == "" {
		v = req.Offset
	}
	d, err := Parse(v)
	if err != nil {
		return err
	}
	if req.Advance != "" {
		err = c.Advance(d)
	} else {
		err = c.Set(d)
	}
	if err != nil {
		return err
	}
	if c.Offset() == 0 {
		slog.Warn("estd's clock is back to the real time (development build)")
	} else {
		slog.Warn(c.Describe()+" (development build)", "offset", Format(c.Offset()))
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
