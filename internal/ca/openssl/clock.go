//go:build estddev

package openssl

import (
	"fmt"
	"strconv"
	"time"
)

// UseClock makes the CA date the certificates it issues by now (the
// development build's fake clock) instead of the system clock: from now
// for the config's default_days (openssl's own default, 30, if unset).
// Development build only.
func (c *CA) UseClock(now func() time.Time) error {
	sec, name, err := defaultCASection(c.configFile)
	if err != nil {
		return err
	}
	days := 30
	if v := sec["default_days"]; v != "" {
		if days, err = strconv.Atoi(v); err != nil || days <= 0 {
			return fmt.Errorf("openssl: %s: [%s] default_days %q: not a number of days", c.configFile, name, v)
		}
	}
	validity := time.Duration(days) * 24 * time.Hour
	c.Dates = func() (time.Time, time.Time) {
		t := now().UTC().Truncate(time.Second)
		return t, t.Add(validity)
	}
	return nil
}
