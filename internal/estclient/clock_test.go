package estclient

import (
	"testing"
	"time"
)

func TestDeviceNow(t *testing.T) {
	if d := time.Since((&Device{}).now()); d < 0 || d > time.Second {
		t.Errorf("no clock: %v from the real time", d)
	}
	fake := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := (&Device{Now: func() time.Time { return fake }}).now(); !got.Equal(fake) {
		t.Errorf("device clock not used: %v", got)
	}
}
