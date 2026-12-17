package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const platform = "linux/amd64"

func difference(kind facts.ImageChangeKind, names ...string) facts.ImageChange {
	return facts.ImageChange{Kind: kind, Platforms: []string{platform}, Names: names, Total: len(names)}
}

func offerRebuild(t *testing.T, gitHub *fakeGitHub, rebuild *facts.Rebuild, updates ...facts.Update) *fakeStore {
	t.Helper()
	reviews := &fakeStore{state: missing}
	scans := plainScan(updates)
	for index := range scans.Updates {
		scans.Updates[index].Rebuild = rebuild
	}
	if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: scans}); err != nil {
		t.Fatal(err)
	}
	return reviews
}

func TestAnExplainedRebuildNeedsNoReleaseNotes(t *testing.T) {
	t.Parallel()

	explained := &facts.Rebuild{Replaced: 12, Harmless: []facts.ImageChange{
		difference(facts.FilesDiffer, "/var/lib/dpkg/status (content)"), difference(facts.SettingsChanged, `created "1".."2"`),
	}}
	for name, update := range map[string]facts.Update{
		"release of a distribution": image("ubuntu", "24.04", "24.04"),
		"tag without a number":      image("gcr.io/distroless/static-debian13", "nonroot", "nonroot"),
		"full version, no source":   image("docker.io/library/debian", "13.8.0", "13.8.0"),
		"source without releases":   image("quay.io/acme/web", "latest", "latest"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reviews := offerRebuild(t, &fakeGitHub{}, explained, update)
			if len(reviews.obstacles) != 0 || len(reviews.added) != 1 {
				t.Fatalf("obstacles = %+v", reviews.obstacles)
			}
			found := reviews.added[0]
			if !slices.Equal(found.Rebuilt, []int{1}) || len(found.Gaps) != 0 || !slices.Equal(explainedQuestions(found), []review.Question{review.Migrations, review.BreakingChanges}) {
				t.Errorf("rebuilt = %v, gaps %v, findings %v", found.Rebuilt, found.Gaps, found.Findings)
			}
			texts := contentTexts(found)
			for _, want := range []string{
				"image 1: 1 files differ that belong to no updated package, and every build of an image writes them anew: /var/lib/dpkg/status (content) on linux/amd64",
				`image 1: 1 entries of its configuration differ that only describe the build: created "1".."2" on linux/amd64`,
				"image 1: 12 files belong to packages that are new or have another version; what changed in them is not known: ",
			} {
				if !slices.Contains(texts, want) {
					t.Errorf("contents = %q, want %q", texts, want)
				}
			}
		})
	}
}

func contentTexts(found review.Material) []string {
	var texts []string
	for _, content := range found.Contents {
		texts = append(texts, content.Text+": "+strings.Join(content.Names, ", "))
	}
	return texts
}

func TestWhatDoesNotExplainARebuildIsNamed(t *testing.T) {
	t.Parallel()

	for kind, text := range map[facts.ImageChangeKind]string{
		facts.SystemChanged:       "it has another distribution or another release of it",
		facts.SystemUnknown:       "its distribution is not one whose releases peephole knows",
		facts.PackagesRemoved:     "packages are gone",
		facts.PackagesLower:       "packages have a lower version",
		facts.PackagesNotOrdered:  "packages have versions that cannot be ordered",
		facts.PackagesOtherSeries: "packages have another major or minor version",
		facts.ProgramsGone:        "programs are gone",
		facts.ProgramsUnknown:     "it is not known which programs are gone",
		facts.SettingsChanged:     "it is configured differently",
		facts.SettingsUnknown:     "it is not known whether it is configured differently",
		facts.FilesDiffer:         "files differ that belong to no updated package",
		facts.FilesUnknown:        "not every file could be compared",
	} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()

			against := difference(kind, "a", "b", "c", "d", "e", "f")
			against.Total = 9
			reviews := offerRebuild(t, &fakeGitHub{}, &facts.Rebuild{Against: []facts.ImageChange{against}}, image("ubuntu", "24.04", "24.04"))
			want := []string{
				"the release notes: an image has new content under a tag that names no full version, so what changed is not known (ubuntu 24.04)",
				"the release notes: newer packages do not explain the new content of an image: " + text + " (ubuntu 24.04: a, b, c, d, e and 4 more on linux/amd64)",
			}
			var got []string
			for _, obstacle := range reviews.obstacles {
				got = append(got, obstacle.Detail)
			}
			if len(reviews.added) != 0 || !slices.Equal(got, want) {
				t.Errorf("obstacles = %q\nwant %q", got, want)
			}
		})
	}
}

func TestEveryImageNeedsItsOwnExplanation(t *testing.T) {
	t.Parallel()

	updates := []facts.Update{image("ubuntu", "24.04", "24.04"), image("debian", "trixie-slim", "trixie-slim")}
	scans := plainScan(updates)
	scans.Updates[1].Rebuild = &facts.Rebuild{}
	reviews := &fakeStore{state: missing}
	if _, err := newDesk(t, &fakeGitHub{}, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: scans}); err != nil {
		t.Fatal(err)
	}
	if len(reviews.added) != 0 || len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, "ubuntu 24.04") {
		t.Errorf("obstacles = %+v", reviews.obstacles)
	}
}

func TestReleaseNotesStayWhereTheyExist(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.0": "two", "acme/web@v1.2.1": "three"}}
	reviews := offerRebuild(t, gitHub, &facts.Rebuild{}, image("quay.io/acme/web", "1.2", "1.2"))
	if len(reviews.added) != 1 || len(reviews.added[0].ReleaseNotes) != 2 || len(reviews.added[0].Rebuilt) != 0 {
		t.Errorf("added = %+v, obstacles %+v", reviews.added, reviews.obstacles)
	}
}

func TestARebuildWithOtherSettingsIsNotPlain(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		rebuild *facts.Rebuild
		content string
	}{
		"same settings":      {&facts.Rebuild{Against: []facts.ImageChange{difference(facts.FilesDiffer, "/app")}}, ""},
		"other user":         {&facts.Rebuild{Against: []facts.ImageChange{difference(facts.SettingsChanged, `config.User "a".."b"`)}}, `image 1: 1 entries of its configuration changed (name old..new): config.User "a".."b" on linux/amd64`},
		"settings not known": {&facts.Rebuild{Against: []facts.ImageChange{difference(facts.SettingsUnknown, "unknown")}}, "image 1: it is not known whether its configuration changed: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reviews := offerRebuild(t, &fakeGitHub{extra: []string{"acme/web@v1.2.3"}}, test.rebuild, image("quay.io/acme/web", "1.2.3", "1.2.3"))
			if len(reviews.added) != 1 {
				t.Fatalf("obstacles = %+v", reviews.obstacles)
			}
			found := reviews.added[0]
			if !answered(found, review.Migrations) || answered(found, review.BreakingChanges) != (test.content == "") {
				t.Errorf("findings = %+v", found.Findings)
			}
			texts := contentTexts(found)
			if test.content != "" && !slices.Contains(texts, test.content) {
				t.Errorf("contents = %q, want %q", texts, test.content)
			}
			if slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, "what changed in them") }) {
				t.Errorf("contents = %q, although release notes are not missing", texts)
			}
		})
	}
}

func explainedQuestions(found review.Material) []review.Question {
	var questions []review.Question
	for _, finding := range found.Findings {
		if finding.Answer == review.Explained && finding.Text == review.RebuildExplained && finding.Detail != "" {
			questions = append(questions, finding.Question)
		}
	}
	return questions
}

func TestCodeAnswersForARebuildOnlyIfItSettlesEveryUpdate(t *testing.T) {
	t.Parallel()

	ubuntu, debian := image("ubuntu", "24.04", "24.04"), image("debian", "trixie-slim", "trixie-slim")
	proven, higher := image("quay.io/acme/web", "1.2.3", "1.2.3"), image("quay.io/acme/web", "1.2.3", "1.2.4")
	otherUser := []facts.ImageChange{difference(facts.SettingsChanged, `config.User "a".."b"`)}
	for name, test := range map[string]struct {
		updates   []facts.Update
		against   []facts.ImageChange
		explained []review.Question
		answered  []review.Question
	}{
		"two rebuilds":                    {[]facts.Update{ubuntu, debian}, nil, []review.Question{review.Migrations, review.BreakingChanges, review.Migrations, review.BreakingChanges}, nil},
		"next to a new version":           {[]facts.Update{ubuntu, higher}, nil, nil, nil},
		"next to a proven rebuild":        {[]facts.Update{ubuntu, proven}, nil, []review.Question{review.Migrations, review.BreakingChanges}, nil},
		"next to one with another user":   {[]facts.Update{ubuntu, proven}, otherUser, []review.Question{review.Migrations}, nil},
		"only a rebuild a git tag proves": {[]facts.Update{proven}, nil, nil, []review.Question{review.Migrations, review.BreakingChanges}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scans := plainScan(test.updates)
			for index := range scans.Updates {
				scans.Updates[index].Rebuild = &facts.Rebuild{}
			}
			if len(test.updates) > 1 {
				scans.Updates[1].Rebuild.Against = test.against
			}
			reviews := &fakeStore{state: missing}
			gitHub := &fakeGitHub{extra: []string{"acme/web@v1.2.3"}, releases: map[string]string{"acme/web@v1.2.4": "fixes"}}
			if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: test.updates, Advisories: scans}); err != nil {
				t.Fatal(err)
			}
			if len(reviews.added) != 1 {
				t.Fatalf("obstacles = %+v", reviews.obstacles)
			}
			if slices.ContainsFunc(reviews.added[0].Findings, func(finding review.Finding) bool {
				return finding.Text == review.RebuildExplained && finding.Answer == ""
			}) {
				t.Error("a question that is asked has a finding that says it is not")
			}
			var answeredNo []review.Question
			for _, question := range review.Questions() {
				if answered(reviews.added[0], question) {
					answeredNo = append(answeredNo, question)
				}
			}
			if got := explainedQuestions(reviews.added[0]); !slices.Equal(got, test.explained) || !slices.Equal(answeredNo, test.answered) {
				t.Errorf("explained = %v, answered with no = %v, want %v and %v", got, answeredNo, test.explained, test.answered)
			}
		})
	}
}
