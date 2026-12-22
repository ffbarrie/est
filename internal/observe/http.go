package observe

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

//go:embed page.html
var pageHTML []byte

// subscriberBuffer is how far a stream may fall behind before it is cut
// off (it then reconnects and replays what it missed).
const subscriberBuffer = 1024

// keepAlive is how often an idle stream gets a comment line, so proxies
// and browsers keep it open.
const keepAlive = 15 * time.Second

// Handler serves the observation endpoints:
//
//	GET /             the web page
//	GET /events       a live Server-Sent Events stream of every event; it
//	                  replays the kept events after Last-Event-ID (or
//	                  ?since=N, or ?since=now for new events only) first, so a
//	                  reconnect misses nothing still kept; after an estd restart
//	                  it sends a "reset" event and replays the new run
//	GET /api/events   the kept events after ?since=N, as a JSON array
func Handler(hub *Hub) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(pageHTML)
	})
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		since, err := sinceParam(hub, r, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		events := hub.Since(since)
		if events == nil {
			events = []Event{}
		}
		_ = json.NewEncoder(w).Encode(events)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		since, err := sinceParam(hub, r, r.Header.Get("Last-Event-ID"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		// A resume point beyond anything this hub has comes from before
		// estd restarted (numbering starts again): say so, and replay all.
		restarted := since > hub.Latest()
		if restarted {
			since = 0
		}
		past, ch, stop := hub.SubscribeSince(since, subscriberBuffer)
		defer stop()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if restarted {
			if _, err := fmt.Fprint(w, "event: reset\ndata: {}\n\n"); err != nil {
				return
			}
		}
		for _, e := range past {
			if writeEvent(w, e) != nil {
				return
			}
		}
		flusher.Flush()
		tick := time.NewTicker(keepAlive)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case e, ok := <-ch:
				if !ok {
					return // fell behind: the client reconnects with Last-Event-ID
				}
				if writeEvent(w, e) != nil {
					return
				}
				flusher.Flush()
			case <-tick.C:
				if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})
	return mux
}

// sinceParam reads ?since=N, else the given Last-Event-ID; 0 if neither;
// ?since=now means only events from here on.
func sinceParam(hub *Hub, r *http.Request, lastEventID string) (uint64, error) {
	v := r.URL.Query().Get("since")
	if v == "" {
		v = lastEventID
	}
	if v == "" {
		return 0, nil
	}
	if v == "now" {
		return hub.Latest(), nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("since: want a sequence number, got %q", v)
	}
	return n, nil
}

func writeEvent(w http.ResponseWriter, e Event) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", e.Seq, data)
	return err
}
