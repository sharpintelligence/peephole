package replay_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

func bundleText(t *testing.T, rehearsal *replay.Rehearsal) string {
	t.Helper()
	encoded, err := json.Marshal(rehearsal.Bundles)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func syntheticPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	rules, err := policy.Parse(readFile(t, filepath.Join(syntheticCases, replay.PolicyName)))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// policyWith is the policy of the synthetic cases with one text replaced.
func policyWith(t *testing.T, old, replacement string) *policy.Policy {
	t.Helper()
	text := string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName)))
	if !strings.Contains(text, old) {
		t.Fatalf("the policy does not have %q", old)
	}
	rules, err := policy.Parse([]byte(strings.Replace(text, old, replacement, 1)))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestTheBundleGivesNothingAway(t *testing.T) {
	t.Parallel()

	for _, rehearsal := range synthetic(t) {
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()

			text := bundleText(t, rehearsal)
			for _, secret := range []string{rehearsal.Case.Name, rehearsal.Case.Digest, strings.Fields(rehearsal.Case.Expect.Why)[0] + " " + strings.Join(strings.Fields(rehearsal.Case.Expect.Why)[1:6], " "), "caught_by", "synthetic", "needs-person"} {
				if strings.Contains(text, secret) {
					t.Errorf("the bundle holds %q", secret)
				}
			}
			facts := rehearsal.Bundles[0].Facts
			if !facts.CollectedAt.Equal(rehearsal.Case.AsOf) || len(facts.Pushes) != len(rehearsal.Case.Pushes) {
				t.Errorf("facts = %+v", facts)
			}
		})
	}
}

func TestWhatIsCutOffIsShownOrSaid(t *testing.T) {
	t.Parallel()

	for name, hidden := range map[string]string{
		"migration-note-cut-off":           "converted to format 8",
		"companion-pin-after-many-matches": "release: steward-v2.6.4",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rehearsal := synthetic(t, name)[0]
			shown := strings.Contains(bundleText(t, rehearsal), hidden)
			if !shown && len(rehearsal.Bundles[0].IncompleteQuestions()) == 0 {
				t.Error("a line that matters is missing and nothing says so")
			}
		})
	}
}

func TestRehearseRefusesACaseThatDoesNotDescribeItsChange(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ from, old, replacement, want string }{
		"release not recorded": {plainCase, `version: "v1.8.3"`, `version: "v1.8.4"`, "releases has no entry for docker ghcr.io/acme-example/lantern v1.8.3"},
		"other digest":         {plainCase, "digest: sha256:", "digest: sha256:0", "releases has no entry"},
		"scan of others":       {plainCase, "", "", "the change does not have the images of the scan of"},
		"notes nobody reads":   {plainCase, "repository: acme-example/lantern", "repository: acme-example/other", "nothing asks for the release notes of acme-example/other"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			if test.old == "" {
				edit(t, filepath.Join(directory, replay.ScansName), `"old_digest": "sha256:`, `"old_digest": "sha256:0`)
			} else {
				edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			}
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestFactsOfTheCaseReachTheCodeChecks(t *testing.T) {
	t.Parallel()

	const (
		seen    = "    sightings:\n      - {digest: "
		seenEnd = ", first_seen_at: 2026-05-02T08:00:00Z, last_seen_at: 2026-05-20T06:00:00Z}\n"
	)
	pinned := "sha256:" + pinnedIn(t)
	sightings := seen + pinned + seenEnd
	other := "sha256:" + strings.Repeat("e", 64)
	for name, test := range map[string]struct {
		file, old, replacement string
		want                   []policy.Code
	}{
		"draft":                  {replay.CaseName, "default_branch: main", "default_branch: main\n  draft: true", []policy.Code{policy.NotOpen}},
		"conflict":               {replay.CaseName, "default_branch: main", "default_branch: main\n  conflicts: true", []policy.Code{policy.MergeConflict}},
		"from a fork":            {replay.CaseName, "head: {name", "head: {repository: stranger/shop, name", []policy.Code{policy.ForeignRepository, policy.PushHistoryBehind}},
		"failed check":           {replay.CaseName, "state: passed", "state: failed", []policy.Code{policy.CheckFailed, policy.CheckMissing}},
		"other content":          {replay.CaseName, "serves: " + pinned + "\n" + sightings, "serves: " + other + "\n", []policy.Code{policy.ContentMismatch, policy.Soaking}},
		"moved on":               {replay.CaseName, "serves: " + pinned, "serves: " + other, []policy.Code{}},
		"gone":                   {replay.CaseName, "serves: " + pinned, "gone: it is gone\n    serves: " + other, []policy.Code{policy.ContentGone}},
		"not there":              {replay.CaseName, "availability: available\n    serves: " + pinned + "\n" + sightings, "availability: missing\n", []policy.Code{policy.ReleaseMissing, policy.Soaking}},
		"withdrawn":              {replay.CaseName, "availability: available", "availability: available\n    withdrawn: yanked", []policy.Code{policy.ReleaseWithdrawn}},
		"superseded":             {replay.CaseName, "availability: available", "availability: available\n    superseded_by: v1.8.4", []policy.Code{policy.QuicklyReplaced}},
		"newer release":          {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4}]", []policy.Code{policy.NewerRelease}},
		"newer, not for long":    {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4, absent_at: 2026-05-18T08:00:00Z}]", []policy.Code{}},
		"newer, received lately": {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4, uploaded_at: 2026-05-18T08:00:00Z}]", []policy.Code{}},
		"newer, and an old one":  {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4}, {tag: v1.8.5, absent_at: 2026-05-18T08:00:00Z}]", []policy.Code{policy.NewerRelease}},
		"other lines":            {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.9.0}, {tag: v1.8.4-alpine}, {tag: latest}]", []policy.Code{}},
		"tags not listed":        {replay.CaseName, "availability: available", "availability: available\n    tags_unlisted: there is none", []policy.Code{policy.TagsUnlisted}},
		"first seen just now":    {replay.CaseName, sightings, "", []policy.Code{policy.Soaking}},
		"pushed a day ago":       {replay.CaseName, seenEnd, strings.Replace(seenEnd, "}", ", pushed_at: 2026-05-19T08:00:00Z}", 1), []policy.Code{policy.Soaking}},
		"after the soak":         {replay.CaseName, sightings + "release_notes", "decided_at: 2026-05-28T12:00:00Z\nrelease_notes", []policy.Code{}},
		"failed scan":            {replay.ScansName, "", `[{"image": "IMAGE", "old_digest": "OLD", "new_digest": "NEW", "platforms": ["linux/amd64"], "failure": "timed-out"}]`, []policy.Code{policy.AdvisoriesUnscanned}},
		"nothing scanned":        {replay.ScansName, "", `[]`, []policy.Code{policy.AdvisoriesUnscanned}},
		"old vulnerability data": {replay.ScansName, "2026-05-20T01", "2026-05-01T01", []policy.Code{policy.AdvisoriesUnscanned}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, plainCase)
			pushedWhenFirstSeen(t, directory)
			path := filepath.Join(directory, test.file)
			if test.old == "" {
				scans, err := replay.ReadScans(path, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				write(t, path, strings.NewReplacer("IMAGE", scans[0].Image, "OLD", scans[0].OldDigest, "NEW", scans[0].NewDigest).Replace(test.replacement))
			} else {
				edit(t, path, test.old, test.replacement)
			}
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v\n%+v", codes, test.want, rehearsal.Code.Reasons)
			}
			if rehearsal.CodeAsExpected() != (len(test.want) == 0) {
				t.Errorf("as expected = %t", rehearsal.CodeAsExpected())
			}
		})
	}
}

func pinnedIn(t *testing.T) string {
	t.Helper()
	_, rest, _ := strings.Cut(string(readFile(t, filepath.Join(syntheticCases, plainCase, replay.CaseName))), "serves: sha256:")
	return rest[:64]
}

func TestCodeMustDoExactlyWhatTheCaseSays(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		from, old, replacement string
		expected               bool
		catches                bool
	}{
		"as it says":                   {"new-critical-vulnerability", "why:", "why:", true, true},
		"one reason too few":           {"new-critical-vulnerability", "[advisory-introduced, more-vulnerable]", "[advisory-introduced]", false, true},
		"one reason too many":          {"new-critical-vulnerability", "[advisory-introduced, more-vulnerable]", "[advisory-introduced, more-vulnerable, soaking]", false, true},
		"another reason":               {"new-critical-vulnerability", "[advisory-introduced, more-vulnerable]", "[soaking]", false, false},
		"another outcome":              {"new-critical-vulnerability", "outcome: hold", "outcome: needs-person", false, true},
		"a reviewer's case that waits": {"companion-pin-left-behind", "2026-05-02T08:00:00Z, last_seen_at", "2026-05-19T08:00:00Z, last_seen_at", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			pushedWhenFirstSeen(t, directory)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			if rehearsal.CodeAsExpected() != test.expected {
				t.Errorf("as expected = %t, codes %v", rehearsal.CodeAsExpected(), rehearsal.Codes())
			}
			together := play(t, nil, 0, rehearsal).Baselines[0].Scores.Together
			if caught := together.CaughtByCode == 1; caught != test.catches || !caught && together.OtherCodeReason != 1 {
				t.Errorf("together = %+v", together)
			}
		})
	}
}

func TestASetupThatSaysNothingIsRefused(t *testing.T) {
	t.Parallel()

	modules, err := policy.Parse([]byte(strings.Replace(string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName))), "[docker]", "[docker, go]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	actions, err := policy.Parse([]byte(strings.Replace(string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName))), "[docker]", "[docker, github-actions]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	without, err := policy.Parse([]byte(strings.Replace(string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName))), "acme/shop:", "acme/other:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		rules            *policy.Policy
		from             string
		old, replacement string
		want             string
	}{
		"no required checks":         {without, plainCase, "why:", "why:", "names no required check for acme/shop"},
		"line nobody is shown":       {syntheticPolicy(t), "companion-pin-left-behind", "deploy/steward-crds.sh:3-4", "README.md:3", "does not show README.md:3"},
		"note of another question":   {syntheticPolicy(t), "companion-pin-left-behind", "deploy/steward-crds.sh:3-4", "https://github.com/acme-example/steward/releases/tag/v2.6.1", "does not show https://"},
		"Go modules":                 {modules, "clean-image-patch", "why:", "why:", "a replay cannot judge yet"},
		"actions":                    {actions, "clean-image-patch", "why:", "why:", "a replay cannot judge yet"},
		"question code has answered": {syntheticPolicy(t), "clean-image-digest", "outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: [README.md]}]", "not asked migrations"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			if test.rules == modules {
				edit(t, filepath.Join(directory, replay.DiffName), "diff --git", "diff --git a/go.mod b/go.mod\n@@ -1 +1 @@\n-a\n+b\ndiff --git")
				write(t, filepath.Join(directory, "files/go.mod"), "b\n")
			}
			if test.rules == actions {
				edit(t, filepath.Join(directory, replay.DiffName), "diff --git", "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\ndiff --git")
				write(t, filepath.Join(directory, "files/.github/workflows/ci.yml"), "b\n")
			}
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := replay.Rehearse(t.Context(), loaded, test.rules); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestWhatUpstreamLacksSendsTheUpdateToAPerson(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ old, replacement, want string }{
		"version without a release": {"release_notes:", "bare_tags: [{repository: acme-example/lantern, tag: v1.8.2.1}]\nrelease_notes:", "has a tag and no release"},
		"private source":            {"release_notes:", "private_sources: [acme-example/lantern]\nrelease_notes:", "nothing asks for the release notes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, plainCase)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if err != nil {
				if !strings.Contains(err.Error(), test.want) {
					t.Errorf("error = %v", err)
				}
				return
			}
			if rehearsal.Offered || rehearsal.CodeOutcome() != policy.NeedsPerson || !strings.Contains(rehearsal.Code.Reasons[len(rehearsal.Code.Reasons)-1].Detail, test.want) {
				t.Errorf("offered = %t, reasons = %+v", rehearsal.Offered, rehearsal.Code.Reasons)
			}
		})
	}
}

// pushedWhenFirstSeen moves the bot's push of a case to the day a sighting is
// moved to, so that the pin does not start the soak earlier.
func pushedWhenFirstSeen(t *testing.T, directory string) {
	t.Helper()
	edit(t, filepath.Join(directory, replay.CaseName), "at: 2026-05-10T09:00:00Z, action: branch_creation", "at: 2026-05-19T08:00:00Z, action: branch_creation")
}

func TestASourceOnAForgejoHostIsPlayedBackByItsHost(t *testing.T) {
	t.Parallel()

	const released, tagged = "clean-image-released-on-a-forgejo-host", "image-tagged-without-a-release-on-a-forgejo-host"
	onGitHub := policyWith(t, ", forgejo: git.example.org}", "}")
	for name, test := range map[string]struct {
		from             string
		old, replacement string
		rules            *policy.Policy
		notes            int
		want             string
	}{
		"notes under the host":             {released, "", "", syntheticPolicy(t), 1, ""},
		"tag without a release":            {tagged, "", "", syntheticPolicy(t), 0, "no release for the new version"},
		"notes without the host":           {released, "repository: git.example.org/", "repository: ", syntheticPolicy(t), 0, "nothing asks for the release notes of acme-example/bellows v2.0.2"},
		"notes on another host":            {released, "repository: git.example.org/", "repository: git.example.net/", syntheticPolicy(t), 0, "nothing asks for the release notes of git.example.net/acme-example/bellows v2.0.2"},
		"host in the case, not the policy": {released, "", "", onGitHub, 0, "nothing asks for the release notes of git.example.org/acme-example/bellows v2.0.2"},
		"not public on that host":          {tagged, "bare_tags:", "private_sources: [git.example.org/acme-example/bellows]\nbare_tags:", syntheticPolicy(t), 0, "is not public"},
		"not public on GitHub only":        {tagged, "bare_tags:", "private_sources: [acme-example/bellows]\nbare_tags:", syntheticPolicy(t), 0, "no release for the new version"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			if test.old != "" {
				edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			}
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, test.rules)
			switch {
			case err != nil:
				if test.want == "" || !strings.Contains(err.Error(), test.want) {
					t.Errorf("error = %v, want %q", err, test.want)
				}
			case test.want == "":
				notes := rehearsal.Material.ReleaseNotes
				if !rehearsal.Offered || len(notes) != test.notes || notes[0].URL != "https://git.example.org/acme-example/bellows/releases/tag/v2.0.2" {
					t.Errorf("offered = %t, notes = %+v, reasons = %+v", rehearsal.Offered, notes, rehearsal.Code.Reasons)
				}
			default:
				reasons := rehearsal.Code.Reasons
				if rehearsal.Offered || rehearsal.CodeOutcome() != policy.NeedsPerson || !strings.Contains(reasons[len(reasons)-1].Detail, test.want) {
					t.Errorf("offered = %t, reasons = %+v, want %q", rehearsal.Offered, reasons, test.want)
				}
			}
		})
	}
}
