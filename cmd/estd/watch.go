package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ffbarrie/est/internal/config"
	"github.com/ffbarrie/est/internal/observe"
)

const watchUsage = `Usage:
  estd watch [-url http://127.0.0.1:8090] [-history] [-json] [-log=false] [-color auto|always|never]

Prints, as they happen, the steps of every EST request a running estd
serves, and estd's own log lines: the same stream as the observation page
(config "observe"). It reconnects by itself and resumes where it left off.

  -history  start with the events estd still keeps, not just new ones
  -json     one JSON event per line, for scripts
`

// runWatch implements "estd watch".
func runWatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, watchUsage) }
	url := fs.String("url", "http://"+config.DefaultObserveListen, "estd's observation listener")
	history := fs.Bool("history", false, "replay the events estd still keeps first")
	asJSON := fs.Bool("json", false, "print each event as a line of JSON")
	showLog := fs.Bool("log", true, "include estd's log lines")
	color := fs.String("color", "auto", "auto, always or never")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	useColor := false
	switch *color {
	case "always":
		useColor = true
	case "auto":
		useColor = isTerminal(stdout) && os.Getenv("NO_COLOR") == ""
	case "never":
	default:
		fmt.Fprintln(stderr, "estd watch: -color must be auto, always or never")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	since := "now"
	if *history {
		since = "0"
	}
	print := func(e observe.Event) {
		if e.Type == observe.TypeLog && !*showLog {
			return
		}
		if *asJSON {
			b, _ := json.Marshal(e)
			fmt.Fprintln(stdout, string(b))
			return
		}
		fmt.Fprintln(stdout, formatEvent(e, useColor))
	}
	connected := false
	for ctx.Err() == nil {
		last, reset, err := streamEvents(ctx, strings.TrimSuffix(*url, "/")+"/events?since="+since, func() {
			if !connected {
				fmt.Fprintf(stderr, "estd watch: connected to %s\n", *url)
				connected = true
			}
		}, print)
		if last > 0 || reset {
			// After a reset (estd restarted) resume from the new run's
			// numbering, even if no event of it arrived yet.
			since = strconv.FormatUint(last, 10)
		}
		if ctx.Err() != nil {
			break
		}
		if connected {
			fmt.Fprintf(stderr, "estd watch: disconnected (%v); reconnecting\n", err)
			connected = false
		} else {
			fmt.Fprintf(stderr, "estd watch: %v; retrying\n", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	return 0
}

// streamEvents reads a Server-Sent Events stream of observe events until
// it ends, calling onOpen once connected and each for every event. It
// returns the last sequence number seen since the stream began or since a
// "reset" (estd restarted, numbering began again), and whether a reset
// came.
func streamEvents(ctx context.Context, url string, onOpen func(), each func(observe.Event)) (last uint64, reset bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("%s: %s", url, resp.Status)
	}
	onOpen()
	var data strings.Builder
	eventName := ""
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if eventName == "reset" {
				last, reset = 0, true
			}
			eventName = ""
			if data.Len() == 0 {
				continue
			}
			var e observe.Event
			if err := json.Unmarshal([]byte(data.String()), &e); err == nil && e.Seq > 0 {
				if e.Seq > last {
					last = e.Seq
				}
				each(e)
			}
			data.Reset()
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if err := sc.Err(); err != nil {
		return last, reset, err
	}
	return last, reset, errors.New("the stream ended")
}

const (
	ansiReset = "\x1b[0m"
	ansiDim   = "\x1b[2m"
	ansiBold  = "\x1b[1m"
	ansiRed   = "\x1b[31m"
	ansiGreen = "\x1b[32m"
	ansiAmber = "\x1b[33m"
)

// formatEvent renders an event as one line of text.
func formatEvent(e observe.Event, color bool) string {
	paint := func(code, s string) string {
		if !color || s == "" {
			return s
		}
		return code + s + ansiReset
	}
	outcomeColor := map[observe.Outcome]string{observe.OK: ansiGreen, observe.Fail: ansiRed, observe.Hold: ansiAmber}
	ts := paint(ansiDim, e.Time.Local().Format("15:04:05.000"))
	id := "#" + e.Request
	var b strings.Builder
	switch e.Type {
	case observe.TypeRequest:
		fmt.Fprintf(&b, "%s %s %s %s", ts, paint(ansiBold, id), paint(ansiBold, "→ "+e.Endpoint), "from "+e.Remote)
		for _, c := range e.Certs {
			if c.Role == "client" {
				fmt.Fprintf(&b, "  client %s", c.Subject)
			}
		}
	case observe.TypeStep:
		icon := map[observe.Outcome]string{observe.OK: "✓", observe.Fail: "✗", observe.Hold: "⏸", observe.Info: "•"}[e.Outcome]
		fmt.Fprintf(&b, "%s %s   %s %s", ts, id, paint(outcomeColor[e.Outcome], icon), e.Step)
		if e.Detail != "" {
			b.WriteString(": " + e.Detail)
		}
		writeFields(&b, e.Fields, paint)
	case observe.TypeResponse:
		fmt.Fprintf(&b, "%s %s %s", ts, paint(ansiBold, id), paint(outcomeColor[e.Outcome], fmt.Sprintf("← %d", e.Status)))
		if e.Detail != "" {
			b.WriteString(" " + e.Detail)
		}
		writeFields(&b, e.Fields, paint)
		b.WriteString(paint(ansiDim, fmt.Sprintf("  %.1f ms", e.DurationMS)))
	case observe.TypeLog:
		level := e.Level
		switch level {
		case "WARN":
			level = paint(ansiAmber, level)
		case "ERROR":
			level = paint(ansiRed, level)
		}
		fmt.Fprintf(&b, "%s %s %s", ts, level, e.Detail)
		writeFields(&b, e.Fields, paint)
	default:
		fmt.Fprintf(&b, "%s %s %s", ts, e.Type, e.Detail)
	}
	return b.String()
}

func writeFields(b *strings.Builder, fields map[string]string, paint func(string, string) string) {
	if len(fields) == 0 {
		return
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+fields[k])
	}
	b.WriteString(paint(ansiDim, "  ("+strings.Join(parts, " ")+")"))
}

// isTerminal: w is a terminal (a character device).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
