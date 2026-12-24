package clock

import (
	"fmt"
	"time"
)

// About is a duration in the words of an operator, without its sign.
func About(d time.Duration) string {
	d = d.Abs()
	n, unit := int(d.Round(time.Minute)/time.Minute), "minute"
	switch {
	case d >= 48*time.Hour:
		n, unit = int(d.Round(24*time.Hour)/(24*time.Hour)), "day"
	case d >= 2*time.Hour:
		n, unit = int(d.Round(time.Hour)/time.Hour), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// Off says how a clock that is off by d compares, as in "2 hours behind".
func Off(d time.Duration) string {
	if d < 0 {
		return About(d) + " behind"
	}
	return About(d) + " ahead of"
}
