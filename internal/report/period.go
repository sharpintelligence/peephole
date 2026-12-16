// Package report builds the weekly report from the decision log, without a
// model, and publishes it at most once per week.
package report

import (
	"errors"
	"fmt"
	"time"
)

const (
	hoursPerDay   = 24
	daysPerWeek   = 7
	isoWeekOneDay = 4
	maxISOWeek    = 53
	keyFormat     = "%d-W%02d"
)

// ErrWeek means a week could not be understood.
var ErrWeek = errors.New("a week is written like 2026-W07")

// Period is one ISO week, from Monday 00:00 UTC up to, not including, the next Monday.
type Period struct {
	Start time.Time
	End   time.Time
}

// WeekContaining returns the ISO week that holds the moment.
func WeekContaining(moment time.Time) Period {
	moment = moment.UTC()
	daysSinceMonday := (int(moment.Weekday()) + daysPerWeek - int(time.Monday)) % daysPerWeek
	start := time.Date(moment.Year(), moment.Month(), moment.Day()-daysSinceMonday, 0, 0, 0, 0, time.UTC)
	return Period{Start: start, End: start.AddDate(0, 0, daysPerWeek)}
}

// Previous returns the week before.
func (p Period) Previous() Period {
	return WeekContaining(p.Start.Add(-time.Nanosecond))
}

// Key identifies the week, for example 2026-W07.
func (p Period) Key() string {
	year, week := p.Start.ISOWeek()
	return fmt.Sprintf(keyFormat, year, week)
}

// ParseWeek returns the week named like 2026-W07.
func ParseWeek(key string) (Period, error) {
	var year, week int
	if _, err := fmt.Sscanf(key, keyFormat, &year, &week); err != nil || week < 1 || week > maxISOWeek {
		return Period{}, fmt.Errorf("%w: %q", ErrWeek, key)
	}
	weekOne := WeekContaining(time.Date(year, time.January, isoWeekOneDay, 0, 0, 0, 0, time.UTC))
	start := weekOne.Start.AddDate(0, 0, (week-1)*daysPerWeek)
	period := Period{Start: start, End: start.AddDate(0, 0, daysPerWeek)}
	if period.Key() != key {
		return Period{}, fmt.Errorf("%w: %q", ErrWeek, key)
	}
	return period, nil
}

// DueWeek returns the newest week that is over and whose publishing hour has
// come, where hour is counted from the start of the following Monday.
func DueWeek(now time.Time, hour int) Period {
	current := WeekContaining(now)
	if now.Before(current.Start.Add(time.Duration(hour) * time.Hour)) {
		return current.Previous().Previous()
	}
	return current.Previous()
}
