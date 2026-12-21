package observe

import (
	"context"
	"log/slog"
)

// LogHandler wraps a slog.Handler so that every record it handles is also
// published to hub as a log event (estd's vendor list and CRL reloads,
// warnings, errors), whatever the wrapped handler's level does with it.
func LogHandler(inner slog.Handler, hub *Hub) slog.Handler {
	return &logHandler{inner: inner, hub: hub}
}

type logHandler struct {
	inner slog.Handler
	hub   *Hub
	attrs map[string]string // from WithAttrs, keys qualified by the group then in effect
	group string
}

func (h *logHandler) key(k string) string {
	if h.group == "" {
		return k
	}
	return h.group + "." + k
}

func (h *logHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelInfo || h.inner.Enabled(ctx, l)
}

func (h *logHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelInfo {
		e := Event{Type: TypeLog, Time: r.Time, Level: r.Level.String(), Detail: r.Message, Fields: map[string]string{}}
		for k, v := range h.attrs {
			e.Fields[k] = v
		}
		r.Attrs(func(a slog.Attr) bool {
			e.Fields[h.key(a.Key)] = a.Value.Resolve().String()
			return true
		})
		if t := FromContext(ctx); t != nil {
			e.Request = t.id
		}
		h.hub.Publish(e)
	}
	if h.inner.Enabled(ctx, r.Level) {
		return h.inner.Handle(ctx, r)
	}
	return nil
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	m := make(map[string]string, len(h.attrs)+len(attrs))
	for k, v := range h.attrs {
		m[k] = v
	}
	for _, a := range attrs {
		m[h.key(a.Key)] = a.Value.Resolve().String()
	}
	return &logHandler{inner: h.inner.WithAttrs(attrs), hub: h.hub, attrs: m, group: h.group}
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	return &logHandler{inner: h.inner.WithGroup(name), hub: h.hub, attrs: h.attrs, group: h.key(name)}
}
