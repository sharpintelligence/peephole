package report_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/report"
)

func at(year int, month time.Month, day, hour int) time.Time {
	return time.Date(year, month, day, hour, 0, 0, 0, time.UTC)
}

func TestWeekContainingStartsOnMonday(t *testing.T) {
	t.Parallel()

	for _, moment := range []time.Time{at(2026, time.December, 14, 0), at(2026, time.December, 16, 13), at(2026, time.December, 20, 23)} {
		period := report.WeekContaining(moment)
		if period.Start != at(2026, time.December, 14, 0) || period.End != at(2026, time.December, 21, 0) || period.Key() != "2026-W51" {
			t.Errorf("WeekContaining(%s) = %+v %s", moment, period, period.Key())
		}
	}
	if report.WeekContaining(at(2026, time.December, 21, 0)).Key() != "2026-W52" {
		t.Error("a Monday starts a new week")
	}
}

func TestKeyUsesTheISOYear(t *testing.T) {
	t.Parallel()

	if key := report.WeekContaining(at(2027, time.January, 1, 0)).Key(); key != "2026-W53" {
		t.Errorf("key = %s", key)
	}
	if key := report.WeekContaining(at(2024, time.December, 30, 0)).Key(); key != "2025-W01" {
		t.Errorf("key = %s", key)
	}
}

func TestParseWeekRoundTrips(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"2026-W01", "2026-W51", "2026-W53", "2025-W01", "2024-W52"} {
		period, err := report.ParseWeek(key)
		if err != nil || period.Key() != key {
			t.Errorf("ParseWeek(%q) = %+v, %v", key, period, err)
		}
	}
}

func TestParseWeekRefuses(t *testing.T) {
	t.Parallel()

	for _, key := range []string{"", "2026", "2026-W00", "2026-W54", "2025-W53", "last", "2026-51"} {
		if _, err := report.ParseWeek(key); !errors.Is(err, report.ErrWeek) {
			t.Errorf("ParseWeek(%q) error = %v", key, err)
		}
	}
}

func TestPreviousIsTheWeekBefore(t *testing.T) {
	t.Parallel()

	if key := report.WeekContaining(at(2027, time.January, 5, 0)).Previous().Key(); key != "2026-W53" {
		t.Errorf("previous = %s", key)
	}
}

func TestDueWeekWaitsForThePublishingHour(t *testing.T) {
	t.Parallel()

	const hour = 7
	for _, test := range []struct {
		name string
		now  time.Time
		want string
	}{
		{"just after the week ended", at(2026, time.December, 21, 0), "2026-W50"},
		{"before the hour", at(2026, time.December, 21, 6), "2026-W50"},
		{"at the hour", at(2026, time.December, 21, 7), "2026-W51"},
		{"days later", at(2026, time.December, 24, 12), "2026-W51"},
		{"the Sunday before", at(2026, time.December, 20, 23), "2026-W50"},
	} {
		if got := report.DueWeek(test.now, hour).Key(); got != test.want {
			t.Errorf("%s: %s, want %s", test.name, got, test.want)
		}
	}
}
