package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

// TestADatabaseThatWasAskedIsNoImageScan has the updates of which nothing but
// the known vulnerabilities is compared.
func TestADatabaseThatWasAskedIsNoImageScan(t *testing.T) {
	t.Parallel()

	locked := facts.Update{Datasource: facts.PyPI, Package: "acme-example-glob", OldVersion: "3.4.0", NewVersion: "3.4.1", Files: []string{"uv.lock"}}
	module := lib("github.com/acme/lib", "v1.2.4", "v1.2.5")
	advisories := func(ids ...string) []facts.Advisory {
		var found []facts.Advisory
		for _, id := range ids {
			found = append(found, facts.Advisory{ID: id})
		}
		return found
	}
	for name, test := range map[string]struct {
		update facts.Update
		entry  facts.UpdateAdvisories
		want   []review.Content
	}{
		"a module": {module, facts.UpdateAdvisories{Fixed: advisories("GO-1", "GO-2"), Introduced: advisories("GO-3"), Unchanged: advisories("GO-4")}, []review.Content{{
			Text:  "module 1: code asked the Go vulnerability database which known vulnerabilities the old and the new version have: the update fixes 2, adds 1 and keeps 1; code did not compare what is inside the two versions",
			Names: []string{"github.com/acme/lib"}, Total: 1,
		}, {
			Text: "module 1: the known vulnerabilities that the update fixes", Names: []string{"GO-1", "GO-2"}, Total: 2,
		}, {
			Text: "module 1: the known vulnerabilities that the update adds", Names: []string{"GO-3"}, Total: 1,
		}, {
			Text: "module 1: the known vulnerabilities that the update keeps", Names: []string{"GO-4"}, Total: 1,
		}}},
		"a package without any": {locked, facts.UpdateAdvisories{}, []review.Content{{
			Text:  "package 1: code asked pypi.org which known vulnerabilities the old and the new version have: the update fixes 0, adds 0 and keeps 0; code did not compare what is inside the two versions",
			Names: []string{"acme-example-glob"}, Total: 1,
		}}},
		"a module nobody asked about": {module, facts.UpdateAdvisories{Unscanned: "no answer"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			test.entry.Update = test.update.Key()
			snapshot := facts.Snapshot{Updates: []facts.Update{test.update}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{test.entry}}}
			prepared, err := newDesk(t, &fakeGitHub{releases: released("v1.2.4", "v1.2.5")}, &fakeStore{}).Prepare(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(prepared.Material.Contents, test.want, func(got, want review.Content) bool {
				return got.Text == want.Text && got.Total == want.Total && slices.Equal(got.Names, want.Names)
			}) {
				t.Errorf("contents = %+v", prepared.Material.Contents)
			}
			for _, prompt := range prepared.Bundles[0].Questions {
				if strings.Contains(prompt.Text, "image") || strings.Contains(prompt.Text, "scanner") {
					t.Errorf("%s speaks of an image scan:\n%s", prompt.Question, prompt.Text)
				}
			}
		})
	}
}

// TestAnUnreadPartOfAChangeLacksReleaseNotes has an image that is recognised
// beside something that nobody read.
func TestAnUnreadPartOfAChangeLacksReleaseNotes(t *testing.T) {
	t.Parallel()

	const (
		unread     = "the release notes: a part of this change is not recognised as an update, so it is not known which releases it brings"
		incomplete = "the release notes: not everything about this change could be read, so it is not known which releases it brings"
	)
	for name, test := range map[string]struct {
		unexpected []facts.Line
		incomplete []string
		want       []string
		details    []string
	}{
		"everything is read":  {},
		"an unread file":      {[]facts.Line{{Path: "versions.env", Text: "+API=2"}, {Path: "versions.env", Text: "-API=1"}}, nil, []string{unread}, []string{unread + " (versions.env)"}},
		"only another mode":   {[]facts.Line{{Path: "run.sh", Text: "(file mode) its mode changed"}}, nil, []string{unread}, []string{unread + " (run.sh)"}},
		"the same content":    {[]facts.Line{{Path: "a.yaml", Text: "(no difference) its content is the same"}}, nil, []string{unread}, []string{unread + " (a.yaml)"}},
		"facts are missing":   {nil, []string{"content of b.yaml"}, []string{incomplete}, []string{incomplete + " (content of b.yaml)"}},
		"two files and facts": {[]facts.Line{{Path: "a"}, {Path: "b"}}, []string{"c"}, []string{unread, incomplete}, []string{unread + " (a)", unread + " (b)", incomplete + " (c)"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, update := operator(&fakeGitHub{})
			updates := []facts.Update{update}
			prepared, err := newDesk(t, gitHub, &fakeStore{}).Prepare(t.Context(), facts.Snapshot{Updates: updates, Advisories: plainScan(updates), Unexpected: test.unexpected, Incomplete: test.incomplete})
			if err != nil || len(prepared.Bundles) != 1 {
				t.Fatalf("%d bundles, %v", len(prepared.Bundles), err)
			}
			var details []string
			for _, obstacle := range prepared.Obstacles {
				details = append(details, obstacle.Detail)
			}
			if !slices.Equal(details, test.details) {
				t.Errorf("obstacles = %q", details)
			}
			for _, prompt := range prepared.Bundles[0].Questions {
				var want []string
				if prompt.Question != review.CompanionPins {
					want = test.want
				}
				if !slices.Equal(prompt.Incomplete, want) || strings.Contains(prompt.Text, "Nothing is known to be missing") != (len(want) == 0) {
					t.Errorf("%s is incomplete for %q:\n%s", prompt.Question, prompt.Incomplete, prompt.Text)
				}
			}
		})
	}
}
