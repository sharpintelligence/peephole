package store_test

import (
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestTheAgeOfANewerTagIsKnownOnlyIfItWasOnceMissing(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	web := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3"}
	canonical := facts.Update{Datasource: facts.Container, Package: "docker.io/library/web", NewVersion: "1.2.3"}
	list := func(update facts.Update, age time.Duration, newer ...string) map[string]time.Time {
		t.Helper()
		absent, err := database.SeenWithout(t.Context(), update, newer, age)
		if err != nil {
			t.Fatal(err)
		}
		return absent
	}
	if absent := list(web, 2*time.Hour, "1.2.4"); len(absent) != 0 {
		t.Errorf("a tag of the first list has the age %v", absent)
	}
	absent := list(canonical, time.Hour, "1.2.5", "1.2.4")
	if at, known := absent["1.2.5"]; len(absent) != 1 || !known || (time.Since(at)-2*time.Hour).Abs() > time.Minute {
		t.Errorf("absent = %v, want 1.2.5 two hours ago", absent)
	}
	first := absent["1.2.5"]
	if again := list(web, 0, "1.2.5", "1.2.4"); len(again) != 1 || !again["1.2.5"].Equal(first) {
		t.Errorf("a later list changed it: %v, want %v", again, first)
	}
	if returned := list(web, 0); len(returned) != 0 {
		t.Errorf("nothing newer: %v", returned)
	}
	if returned := list(web, 0, "1.2.5"); !returned["1.2.5"].Equal(first) {
		t.Errorf("a tag that came back counts as new: %v", returned)
	}
	other := web
	other.NewVersion = "1.2.2"
	if absent := list(other, 0, "1.2.5"); len(absent) != 0 {
		t.Errorf("another version shares its lists: %v", absent)
	}
	module := web
	module.Datasource, module.Package = facts.Go, canonical.Package
	if absent := list(module, 0, "1.2.5"); len(absent) != 0 {
		t.Errorf("a module of the same name shares the lists of the image: %v", absent)
	}
	database.Close()
	if _, err := database.SeenWithout(t.Context(), web, nil, 0); err == nil {
		t.Error("no error from a closed database")
	}
}
