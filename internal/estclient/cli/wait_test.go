package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/ffbarrie/est/internal/estclient"
)

// fakeEnroll answers with the given results in turn.
func fakeEnroll(results ...error) (func(context.Context) (*x509.Certificate, error), *int) {
	calls := 0
	return func(context.Context) (*x509.Certificate, error) {
		err := results[calls]
		calls++
		if err == nil {
			return &x509.Certificate{}, nil
		}
		return nil, err
	}, &calls
}

func TestEnrollWaiting(t *testing.T) {
	pending := func(d time.Duration) error { return &estclient.PendingError{RetryAfter: d} }
	refused := errors.New("refused")
	var slept []time.Duration
	sleep := func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	ctx := context.Background()

	// No -wait: one attempt, the pending error comes back.
	enroll, calls := fakeEnroll(pending(time.Minute))
	slept = nil
	if _, err := enrollWaiting(ctx, enroll, 0, sleep, func(time.Duration) {}); !errors.As(err, new(*estclient.PendingError)) || *calls != 1 || len(slept) != 0 {
		t.Errorf("wait 0: %v, %d calls, slept %v", err, *calls, slept)
	}

	// Waits as told (at least 1 s), then enrolls.
	enroll, calls = fakeEnroll(pending(2*time.Second), pending(0), nil)
	slept = nil
	var announced int
	cert, err := enrollWaiting(ctx, enroll, time.Hour, sleep, func(time.Duration) { announced++ })
	if err != nil || cert == nil || *calls != 3 || len(slept) != 2 || slept[0] != 2*time.Second || slept[1] != time.Second || announced != 2 {
		t.Errorf("approved: %v, %d calls, slept %v", err, *calls, slept)
	}

	// A refusal while waiting ends it.
	enroll, calls = fakeEnroll(pending(time.Second), refused)
	if _, err := enrollWaiting(ctx, enroll, time.Hour, sleep, func(time.Duration) {}); err != refused || *calls != 2 {
		t.Errorf("refused: %v, %d calls", err, *calls)
	}

	// Never sleeps past the deadline, and gives up with the pending error.
	enroll, _ = fakeEnroll(pending(time.Hour), pending(time.Hour), pending(time.Hour))
	slept = nil
	realSleep := func(_ context.Context, d time.Duration) error { slept = append(slept, d); time.Sleep(d); return nil }
	_, err = enrollWaiting(ctx, enroll, 50*time.Millisecond, realSleep, func(time.Duration) {})
	if !errors.As(err, new(*estclient.PendingError)) || len(slept) != 1 || slept[0] > 50*time.Millisecond {
		t.Errorf("deadline: %v, slept %v", err, slept)
	}

	// A cancelled context ends the wait.
	enroll, calls = fakeEnroll(pending(time.Second), nil)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := enrollWaiting(cctx, enroll, time.Hour, sleepCtx, func(time.Duration) {}); !errors.As(err, new(*estclient.PendingError)) || *calls != 1 {
		t.Errorf("cancelled: %v, %d calls", err, *calls)
	}
}
