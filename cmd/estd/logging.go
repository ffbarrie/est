package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"strconv"
	"strings"
	"sync"
)

// stdHandler writes log records the way slog's default logger does
// ("2006/01/02 15:04:05 LEVEL message key=value ..."), but to its own
// writer. slog's default handler can't be wrapped and installed as the
// default: it writes through the log package, which slog.SetDefault then
// routes back into slog, and the two deadlock.
type stdHandler struct {
	mu     *sync.Mutex
	out    *log.Logger
	level  slog.Leveler
	prefix string // attrs from WithAttrs, already formatted
	group  string
}

func newStdHandler(w io.Writer, level slog.Leveler) *stdHandler {
	return &stdHandler{mu: &sync.Mutex{}, out: log.New(w, "", log.LstdFlags), level: level}
}

func (h *stdHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level.Level() }

func (h *stdHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Level.String())
	b.WriteByte(' ')
	b.WriteString(r.Message)
	b.WriteString(h.prefix)
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, h.group, a)
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.out.Output(0, b.String())
}

func (h *stdHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var b strings.Builder
	b.WriteString(h.prefix)
	for _, a := range attrs {
		writeAttr(&b, h.group, a)
	}
	c := *h
	c.prefix = b.String()
	return &c
}

func (h *stdHandler) WithGroup(name string) slog.Handler {
	c := *h
	if c.group != "" {
		c.group += "."
	}
	c.group += name
	return &c
}

func writeAttr(b *strings.Builder, group string, a slog.Attr) {
	key := a.Key
	if group != "" {
		key = group + "." + key
	}
	v := a.Value.Resolve().String()
	if v == "" || strings.ContainsAny(v, " \"=\t\n") {
		v = strconv.Quote(v)
	}
	fmt.Fprintf(b, " %s=%s", key, v)
}
