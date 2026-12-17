package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/rootfs"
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
				"image 1: 1 files differ in a way that is on the fixed list of harmless differences: /var/lib/dpkg/status (content) on linux/amd64",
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
		facts.SettingsUnfamiliar:  "its configuration has entries that peephole does not know",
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
		"unfamiliar setting": {&facts.Rebuild{Against: []facts.ImageChange{difference(facts.SettingsUnfamiliar, `config.user nothing.."b"`)}}, `image 1: 1 entries of its configuration are not known to peephole (name old..new): config.user nothing.."b" on linux/amd64`},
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
			for _, finding := range reviews.added[0].Findings {
				if (finding.Text == review.RebuildExplained) != (finding.Basis != "") {
					t.Errorf("finding %+v does not say which comparison it rests on", finding)
				}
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

func offered(t *testing.T, state store.ReviewState, decision policy.Decision, change func(*facts.UpdateAdvisories)) (*fakeStore, facts.UpdateAdvisories) {
	t.Helper()
	update := image("ubuntu", "24.04", "24.04")
	scans := plainScan([]facts.Update{update})
	scans.Updates[0].Rebuild = &facts.Rebuild{Rules: 1}
	change(&scans.Updates[0])
	reviews := &fakeStore{state: state}
	if _, err := newDesk(t, &fakeGitHub{base: "b1"}, reviews).Offer(t.Context(), store.Lease{}, decision, facts.Snapshot{Updates: []facts.Update{update}, Advisories: scans}); err != nil {
		t.Fatal(err)
	}
	return reviews, scans.Updates[0]
}

func TestAddedPackagesAreNamedWhereNobodyIsAsked(t *testing.T) {
	t.Parallel()

	reviews, scan := offered(t, missing, waiting, func(scan *facts.UpdateAdvisories) {
		scan.Changes = []facts.ImageChange{difference(facts.PackagesAdded, "deb:openssh-server@1"), difference(facts.PackagesUpdated, "deb:libc6@1..2")}
	})
	if len(reviews.added) != 1 || len(reviews.added[0].Findings) != 2 {
		t.Fatalf("obstacles = %+v", reviews.obstacles)
	}
	for _, finding := range reviews.added[0].Findings {
		if !slices.Equal(finding.Added, []string{"deb:openssh-server@1 on linux/amd64"}) || finding.Basis == "" || finding.Basis != scan.RebuildBasis() {
			t.Errorf("finding = %+v", finding)
		}
	}
}

func TestARebuildWithMoreChangesThanCanBeNamedNeedsAPerson(t *testing.T) {
	t.Parallel()

	long := difference(facts.PackagesUpdated, "deb:a@1..2")
	long.Total = 101
	for name, change := range map[string]func(*facts.UpdateAdvisories){
		"packages": func(scan *facts.UpdateAdvisories) { scan.Changes = []facts.ImageChange{long} },
		"files":    func(scan *facts.UpdateAdvisories) { scan.Rebuild.Harmless = []facts.ImageChange{long} },
	} {
		reviews, _ := offered(t, missing, waiting, change)
		if len(reviews.added) != 0 || len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, "what changed inside an image is cut") {
			t.Errorf("%s: obstacles = %+v", name, reviews.obstacles)
		}
	}
}

func TestAReviewEndsWhenTheComparisonItRestsOnChanges(t *testing.T) {
	t.Parallel()

	_, scan := offered(t, missing, waiting, func(*facts.UpdateAdvisories) {})
	decision := waiting
	decision.Verdict = &review.Verdict{Findings: []review.Finding{{Question: review.Migrations, Answer: review.Explained, Basis: scan.RebuildBasis()}}}
	for rules, voided := range map[int]int{1: 0, 2: 1} {
		reviews, _ := offered(t, store.ReviewState{ReviewID: 5, BaseSHA: "b1"}, decision, func(scan *facts.UpdateAdvisories) { scan.Rebuild.Rules = rules })
		if reviews.voided != voided {
			t.Errorf("rules %d: %d voided", rules, reviews.voided)
		}
	}
}

func TestAnIdenticalRebuildNeedsNoNotesAndNoMountedFiles(t *testing.T) {
	t.Parallel()

	const mounting = "services:\n  web:\n    image: quay.io/acme/web:latest@sha256:n\n    volumes: [\"./long.conf:/etc/web.conf\"]\n"
	identical, other := &facts.Rebuild{Identical: true}, &facts.Rebuild{}
	for name, test := range map[string]struct {
		tag      string
		rebuild  *facts.Rebuild
		extra    []string
		releases map[string]string
		answer   review.Reply
		obstacle string
	}{
		"nothing differs":               {"latest", identical, nil, nil, review.Explained, ""},
		"although there are notes":      {"1.2", identical, nil, map[string]string{"acme/web@v1.2.0": "two"}, review.Explained, ""},
		"a git tag proves it as well":   {"1.2.3", identical, []string{"acme/web@v1.2.3"}, nil, review.No, ""},
		"packages explain what differs": {"latest", other, nil, nil, "", "too long to show"},
		"something else speaks against": {"latest", &facts.Rebuild{Identical: true, Against: []facts.ImageChange{difference(facts.FilesDiffer, "/x")}}, nil, nil, "", "too long to show"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			update := image("quay.io/acme/web", test.tag, test.tag)
			update.Files = []string{"compose.yaml"}
			content := strings.ReplaceAll(mounting, ":latest@", ":"+test.tag+"@")
			scans := plainScan([]facts.Update{update})
			scans.Updates[0].Rebuild = test.rebuild
			scans.Updates[0].Changes = []facts.ImageChange{difference(facts.SystemUnknown, "busybox")}
			gitHub := &fakeGitHub{extra: test.extra, releases: test.releases, archive: pack(t, map[string]string{"compose.yaml": content, "long.conf": strings.Repeat("x", 41<<10)})}
			reviews := &fakeStore{state: missing}
			if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{update}, Advisories: scans}); err != nil {
				t.Fatal(err)
			}
			if test.obstacle != "" {
				if len(reviews.added) != 0 || !slices.ContainsFunc(reviews.obstacles, func(obstacle review.Obstacle) bool { return strings.Contains(obstacle.Detail, test.obstacle) }) {
					t.Errorf("obstacles = %+v", reviews.obstacles)
				}
				return
			}
			if len(reviews.added) != 1 {
				t.Fatalf("obstacles = %+v", reviews.obstacles)
			}
			for _, question := range []review.Question{review.Migrations, review.BreakingChanges} {
				position := slices.IndexFunc(reviews.added[0].Findings, func(finding review.Finding) bool { return finding.Question == question })
				if position < 0 || reviews.added[0].Findings[position].Answer != test.answer {
					t.Errorf("%s: findings = %+v", question, reviews.added[0].Findings)
				} else if finding := reviews.added[0].Findings[position]; test.answer == review.Explained && finding.Text != review.RebuildIdentical {
					t.Errorf("text = %q", finding.Text)
				}
			}
		})
	}
}

// TestNoPromptContradictsItselfAboutTheReleaseInformation has another image
// whose notes are read, so that the questions are asked.
func TestNoPromptContradictsItselfAboutTheReleaseInformation(t *testing.T) {
	t.Parallel()

	contents := advisory.Contents{
		System: "debian 13.7", Packages: []advisory.Package{{Name: "deb:base-files", Version: "13.8"}}, Findings: []advisory.Finding{}, Settings: []rootfs.Setting{{Path: []string{"os"}, Value: `"linux"`}},
	}
	images := []advisory.Image{{
		Platform: platform, Old: contents, New: contents, Programs: &advisory.Programs{Gone: []string{rootfs.ReleaseInformation}},
		Files: &advisory.ChangedFiles{Changed: []rootfs.FileChange{{Path: rootfs.ReleaseInformation, How: rootfs.NoProgram}}, Total: 1},
	}}
	updates := []facts.Update{image("gcr.io/distroless/static-debian13", "nonroot", "nonroot"), image("quay.io/acme/web", "1.2.3", "1.2.4")}
	scans := plainScan(updates)
	scans.Updates[0].Rebuild, scans.Updates[0].Changes = advisory.JudgeRebuild(images), advisory.Changes(images)
	snapshot := facts.Snapshot{Updates: updates, Advisories: scans}
	reviews := &fakeStore{state: missing}
	if _, err := newDesk(t, &fakeGitHub{releases: map[string]string{"acme/web@v1.2.4": "fixes"}}, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
		t.Fatalf("obstacles = %+v, error %v", reviews.obstacles, err)
	}
	bundles, err := review.NewBundles(snapshot, reviews.added[0])
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	for _, prompt := range bundles[0].Questions {
		if !strings.Contains(prompt.Text, "No program is gone") {
			continue
		}
		asked++
		if strings.Contains(prompt.Text, "programs are gone") {
			t.Errorf("%s says both that no program is gone and that one is", prompt.Question)
		}
		if prompt.Question != review.ShouldExist && !strings.Contains(prompt.Text, rootfs.ReleaseInformation+" (no-program)") {
			t.Errorf("%s does not name the file", prompt.Question)
		}
	}
	if rebuilds := 3; asked != rebuilds {
		t.Errorf("%d prompts speak of the rebuild, want %d", asked, rebuilds)
	}
}
