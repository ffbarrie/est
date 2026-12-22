package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ffbarrie/est/internal/config"
)

const clockUsage = `usage: estd clock [-advance D | -offset D | -reset] [-url URL]

Development build only: shows or moves estd's clock, to try certificate
expiry and renewal without waiting. The clock keeps running, shifted from
the real time by an offset; client certificates are checked, and issued
certificates dated, at its time. D is days and/or a duration: 400d, 1d12h,
25h, -90m.

  -advance D   move the clock by D (negative: back)
  -offset D    set the offset to D
  -reset       back to the real time (offset 0)
`

func runClock(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("clock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, clockUsage) }
	url := fs.String("url", "http://"+config.DefaultObserveListen, "estd's observation listener")
	advance := fs.String("advance", "", "move the clock by this much")
	offset := fs.String("offset", "", "set the offset to this")
	reset := fs.Bool("reset", false, "back to the real time")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	n := 0
	for _, set := range []bool{*advance != "", *offset != "", *reset} {
		if set {
			n++
		}
	}
	if fs.NArg() > 0 || n > 1 {
		fmt.Fprint(stderr, clockUsage)
		return 2
	}
	base := strings.TrimRight(*url, "/") + "/dev/clock"
	var st struct {
		Now    time.Time `json:"now"`
		Real   time.Time `json:"real"`
		Offset string    `json:"offset"`
	}
	var err error
	switch {
	case *advance != "":
		err = failCall("POST", base, map[string]string{"advance": *advance}, &st)
	case *offset != "":
		err = failCall("POST", base, map[string]string{"offset": *offset}, &st)
	case *reset:
		err = failCall("POST", base, map[string]string{"offset": "0"}, &st)
	default:
		err = failCall("GET", base, nil, &st)
	}
	if err != nil {
		fmt.Fprintf(stderr, "estd clock: %v\n", err)
		return 1
	}
	const layout = "2006-01-02 15:04:05 MST"
	if st.Offset == "0" {
		fmt.Fprintf(stdout, "estd's clock: %s (the real time)\n", st.Now.UTC().Format(layout))
		return 0
	}
	fmt.Fprintf(stdout, "estd's clock: %s (offset %s)\nreal time:    %s\n", st.Now.UTC().Format(layout), st.Offset, st.Real.UTC().Format(layout))
	return 0
}
