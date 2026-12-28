package replay_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/review"
)

func bundleText(t *testing.T, rehearsal *replay.Rehearsal) string {
	t.Helper()
	return textOf(t, rehearsal.Bundles)
}

func textOf(t *testing.T, bundles []review.Bundle) string {
	t.Helper()
	encoded, err := json.Marshal(bundles)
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

			text := bundleText(t, rehearsal) + textOf(t, rehearsal.BundlesAlone)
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

// TestAReviewerAloneIsToldNothingAboutTheCodeChecks compares what a reviewer
// alone is given with what production sends: the same facts, material and
// questions, and no word about what code has checked or found.
func TestAReviewerAloneIsToldNothingAboutTheCodeChecks(t *testing.T) {
	t.Parallel()

	fence := regexp.MustCompile(`UNTRUSTED [A-Z2-7]{20,}`)
	for _, rehearsal := range synthetic(t) {
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()

			if len(rehearsal.BundlesAlone) != len(rehearsal.Bundles) || len(rehearsal.Bundles) == 0 {
				t.Fatalf("%d bundles alone, %d in production", len(rehearsal.BundlesAlone), len(rehearsal.Bundles))
			}
			for index, alone := range rehearsal.BundlesAlone {
				production := rehearsal.Bundles[index]
				if !reflect.DeepEqual(alone.Material, production.Material) || !reflect.DeepEqual(alone.Facts, production.Facts) || !slices.Equal(alone.Asked(), production.Asked()) {
					t.Errorf("part %d has other facts, material or questions", index+1)
				}
				for number, prompt := range alone.Questions {
					sent := fence.ReplaceAllString(production.Questions[number].Text, "")
					for _, statement := range []string{"Code has already checked", "checks of this commit passed", "Code has searched", "found none"} {
						if strings.Contains(prompt.Text, statement) {
							t.Errorf("%s says %q", prompt.Question, statement)
						}
						if strings.Contains(statement, "already") && !strings.Contains(sent, statement) {
							t.Errorf("production no longer says %q in %s", statement, prompt.Question)
						}
					}
				}
			}
		})
	}
}

func withoutReleaseSources(t *testing.T) *policy.Policy {
	t.Helper()
	text := string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName)))
	before, rest, found := strings.Cut(text, "release_sources:\n")
	_, after, _ := strings.Cut(rest, "rules:\n")
	rules, err := policy.Parse([]byte(before + "rules:\n" + after))
	if !found || err != nil {
		t.Fatalf("the policy has no release sources to leave out: %v", err)
	}
	return rules
}

func TestACaseIsReplayedUnderAPolicyThatNamesFewerReleaseSources(t *testing.T) {
	t.Parallel()

	const (
		mapped = "clean-image-from-another-registry"
		note   = "acme-example/anvil v2.0.2"
		url    = "https://github.com/acme-example/anvil/releases/tag/v2.0.2"
	)
	recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, mapped))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), recorded, withoutReleaseSources(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), "nothing asks for the release notes of "+note) {
		t.Errorf("without being told that the policy is another one: %v", err)
	}
	rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, withoutReleaseSources(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(rehearsal.Unused) != 1 || rehearsal.Unused[0].URL != url || rehearsal.CodeAsExpected() || rehearsal.Offered || strings.Contains(bundleText(t, rehearsal), url) {
		t.Errorf("unused = %+v, codes = %v, offered = %t", rehearsal.Unused, rehearsal.Codes(), rehearsal.Offered)
	}
	result := playAlone(t, nil, rehearsal)
	if got := result.Cases[0]; !slices.Equal(got.Unused, []string{note}) || !got.Asked || !slices.Equal(result.CodeSurprises(), []string{mapped}) {
		t.Errorf("case = %+v", got)
	}
	if table := replay.Table(result); !strings.Contains(table, "1 cases have release notes that nothing asks for under this policy: "+mapped+".") {
		t.Error(table)
	}

	directory := copyCase(t, mapped)
	edit(t, filepath.Join(directory, replay.CaseName), "outcome: merge", "outcome: hold\n  caught_by: reviewer\n  objections: [{question: breaking_changes, answer: yes, sources: ['"+url+"']}]")
	objecting, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), objecting, syntheticPolicy(t)); err != nil {
		t.Errorf("under its own policy: %v", err)
	}
	if rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), objecting, withoutReleaseSources(t)); err != nil || len(rehearsal.Unused) != 1 {
		t.Errorf("an objection to a note that is not used: %v", err)
	}
}

func TestUnusedNotesOfASourceAreRefusedUnderEveryPolicy(t *testing.T) {
	t.Parallel()

	const (
		stray    = "release_notes:\n  - {repository: REPOSITORY, tag: v0.0.1, published_at: 2026-04-01T10:00:00Z, url: 'https://github.com/REPOSITORY/releases/tag/v0.0.1', text: Old.}\n"
		refusal  = "nothing asks for the release notes of "
		ofSource = "acme-example/lantern"
		mistyped = "acme-example/lanterm"
		ofModule = "acme-example/ink"
	)
	for name, test := range map[string]struct {
		from       string
		repository string
		rehearse   func(context.Context, *replay.Case, *policy.Policy) (*replay.Rehearsal, error)
		unused     int
		want       string
	}{
		"of the source":                             {plainCase, ofSource, replay.Rehearse, 0, refusal + ofSource + " v0.0.1"},
		"of the source, under another policy":       {plainCase, ofSource, replay.RehearseUnderAnotherPolicy, 0, refusal + ofSource + " v0.0.1"},
		"of no source":                              {plainCase, mistyped, replay.Rehearse, 0, refusal + mistyped + " v0.0.1"},
		"of no source, under another policy":        {plainCase, mistyped, replay.RehearseUnderAnotherPolicy, 1, ""},
		"of the source in capitals, another policy": {plainCase, strings.ToUpper(ofSource), replay.RehearseUnderAnotherPolicy, 0, refusal},
		"of a module that the policy names":         {mappedModuleCase, ofModule, replay.RehearseUnderAnotherPolicy, 0, refusal + ofModule + " v0.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			edit(t, filepath.Join(directory, replay.CaseName), "release_notes:\n", strings.ReplaceAll(stray, "REPOSITORY", test.repository))
			loaded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := test.rehearse(t.Context(), loaded, syntheticPolicy(t))
			if test.want != "" {
				if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
					t.Errorf("error = %v, want %q", err, test.want)
				}
				return
			}
			if err != nil || len(rehearsal.Unused) != test.unused || !rehearsal.CodeAsExpected() {
				t.Errorf("error = %v, rehearsal = %+v", err, rehearsal)
			}
		})
	}
}

func TestAModuleWhoseRepositoryIsNotTheOneThePolicyMeantNeedsAPerson(t *testing.T) {
	t.Parallel()

	without := syntheticPolicy(t)
	without.ModuleSources = nil
	for name, test := range map[string]struct {
		said string
		code policy.Code
	}{
		"renamed":            {"renamed_sources: {acme-example/ink: acme-example/paint}\n", policy.ReviewImpossible},
		"name changed hands": {"replaced_sources: [acme-example/ink]\n", policy.RepositoryReplaced},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, mappedModuleCase)
			document := string(readFile(t, filepath.Join(directory, replay.CaseName)))
			before, notes, _ := strings.Cut(document, "release_notes:\n")
			if test.code == policy.RepositoryReplaced {
				test.said += "release_notes:\n" + notes
			}
			write(t, filepath.Join(directory, replay.CaseName), before+test.said)
			recorded, err := replay.Load(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, []policy.Code{test.code}) || rehearsal.CodeOutcome() != policy.NeedsPerson || rehearsal.Offered {
				t.Errorf("codes = %v, outcome = %s", codes, rehearsal.CodeOutcome())
			}
			if _, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, without); err != nil {
				t.Errorf("a policy that names no source for the module: %v", err)
			}
			if _, err := replay.Rehearse(t.Context(), recorded, without); err == nil {
				t.Error("what nothing asks for was accepted under the policy of the case")
			}
		})
	}
}

func TestTheSyntheticCasesUseAllTheirNotesUnderTheirOwnPolicy(t *testing.T) {
	t.Parallel()

	cases, err := replay.LoadAll(t.Context(), syntheticCases, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := syntheticPolicy(t)
	for _, recorded := range cases {
		rehearsal, err := replay.RehearseUnderAnotherPolicy(context.WithoutCancel(t.Context()), recorded, rules)
		if err != nil || len(rehearsal.Unused) != 0 {
			t.Errorf("%s: unused = %+v, error = %v", recorded.Name, rehearsal, err)
		}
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
		gone    = "      - {digest: missing, first_seen_at: 2026-05-03T08:00:00Z, last_seen_at: 2026-05-05T08:00:00Z}\n"

		unpullable = "availability: available\n    gone_before: {first_seen_at: 2026-05-03T08:00:00Z, last_seen_at: 2026-05-05T08:00:00Z"
	)
	pinned := "sha256:" + pinnedIn(t)
	sightings := seen + pinned + seenEnd
	other := "sha256:" + strings.Repeat("e", 64)
	for name, test := range map[string]struct {
		file, old, replacement string
		want                   []policy.Code
	}{
		"draft":                       {replay.CaseName, "default_branch: main", "default_branch: main\n  draft: true", []policy.Code{policy.NotOpen}},
		"conflict":                    {replay.CaseName, "default_branch: main", "default_branch: main\n  conflicts: true", []policy.Code{policy.MergeConflict}},
		"from a fork":                 {replay.CaseName, "head: {name", "head: {repository: stranger/shop, name", []policy.Code{policy.ForeignRepository, policy.PushHistoryBehind}},
		"failed check":                {replay.CaseName, "state: passed", "state: failed", []policy.Code{policy.CheckFailed, policy.CheckMissing}},
		"other content":               {replay.CaseName, "serves: " + pinned + "\n" + sightings, "serves: " + other + "\n", []policy.Code{policy.ContentMismatch, policy.Soaking}},
		"moved on":                    {replay.CaseName, "serves: " + pinned, "serves: " + other, []policy.Code{}},
		"gone":                        {replay.CaseName, "serves: " + pinned, "gone: it is gone\n    serves: " + other, []policy.Code{policy.ContentGone, policy.Soaking}},
		"not there":                   {replay.CaseName, "availability: available\n    serves: " + pinned + "\n" + sightings, "availability: missing\n", []policy.Code{policy.ReleaseMissing, policy.Soaking}},
		"withdrawn":                   {replay.CaseName, "availability: available", "availability: available\n    withdrawn: yanked", []policy.Code{policy.ReleaseWithdrawn}},
		"superseded":                  {replay.CaseName, "availability: available", "availability: available\n    superseded_by: v1.8.4", []policy.Code{policy.QuicklyReplaced}},
		"newer release":               {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4}]", []policy.Code{policy.NewerRelease}},
		"newer, not for long":         {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4, absent_at: 2026-05-18T08:00:00Z}]", []policy.Code{}},
		"newer, received lately":      {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4, uploaded_at: 2026-05-18T08:00:00Z}]", []policy.Code{}},
		"newer, and an old one":       {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.8.4}, {tag: v1.8.5, absent_at: 2026-05-18T08:00:00Z}]", []policy.Code{policy.NewerRelease}},
		"other lines":                 {replay.CaseName, "availability: available", "availability: available\n    tags: [{tag: v1.9.0}, {tag: v1.8.4-alpine}, {tag: latest}]", []policy.Code{}},
		"tags not listed":             {replay.CaseName, "availability: available", "availability: available\n    tags_unlisted: there is none", []policy.Code{policy.TagsUnlisted}},
		"first seen just now":         {replay.CaseName, sightings, "", []policy.Code{policy.Soaking}},
		"pushed a day ago":            {replay.CaseName, seenEnd, strings.Replace(seenEnd, "}", ", pushed_at: 2026-05-19T08:00:00Z}", 1), []policy.Code{policy.Soaking}},
		"gone, back a day ago":        {replay.CaseName, seenEnd, strings.Replace(seenEnd, "}", ", returned_at: 2026-05-19T08:00:00Z}", 1), []policy.Code{policy.Soaking}},
		"gone, back a soak ago":       {replay.CaseName, seenEnd, strings.Replace(seenEnd, "}", ", returned_at: 2026-05-10T08:00:00Z}", 1) + gone, []policy.Code{}},
		"gone, back at no time":       {replay.CaseName, seenEnd, seenEnd + gone, []policy.Code{policy.Soaking}},
		"gone since it was back":      {replay.CaseName, seenEnd, strings.Replace(seenEnd, "}", ", returned_at: 2026-05-04T08:00:00Z}", 1) + gone, []policy.Code{policy.Soaking}},
		"unpullable, back a day ago":  {replay.CaseName, "availability: available", unpullable + ", returned_at: 2026-05-19T08:00:00Z}", []policy.Code{policy.Soaking}},
		"unpullable, back a soak ago": {replay.CaseName, "availability: available", unpullable + ", returned_at: 2026-05-10T08:00:00Z}", []policy.Code{}},
		"unpullable, back at no time": {replay.CaseName, "availability: available", unpullable + "}", []policy.Code{policy.Soaking}},
		"unpullable, tag moved on":    {replay.CaseName, "availability: available\n    serves: " + pinned, unpullable + "}\n    serves: " + other, []policy.Code{policy.Soaking}},
		"unpullable again":            {replay.CaseName, "availability: available\n    serves: " + pinned, unpullable + ", returned_at: 2026-05-10T08:00:00Z}\n    gone: it is gone\n    serves: " + other, []policy.Code{policy.ContentGone, policy.Soaking}},
		"after the soak":              {replay.CaseName, sightings + "release_notes", "decided_at: 2026-05-28T12:00:00Z\nrelease_notes", []policy.Code{}},
		"failed scan":                 {replay.ScansName, "", `[{"image": "IMAGE", "old_digest": "OLD", "new_digest": "NEW", "platforms": ["linux/amd64"], "failure": "timed-out"}]`, []policy.Code{policy.AdvisoriesUnscanned}},
		"nothing scanned":             {replay.ScansName, "", `[]`, []policy.Code{policy.AdvisoriesUnscanned}},
		"old vulnerability data":      {replay.ScansName, "2026-05-20T01", "2026-05-01T01", []policy.Code{policy.AdvisoriesUnscanned}},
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

	for name, test := range map[string]struct {
		rules            *policy.Policy
		from             string
		old, replacement string
		want             string
	}{
		"no required checks":         {rules: policyWith(t, "acme/shop:", "acme/other:"), from: plainCase, old: "why:", replacement: "why:", want: "names no required check for acme/shop"},
		"line nobody is shown":       {rules: syntheticPolicy(t), from: "companion-pin-left-behind", old: "deploy/steward-crds.sh:3-4", replacement: "README.md:3", want: "does not show README.md:3"},
		"note of another question":   {rules: syntheticPolicy(t), from: "companion-pin-left-behind", old: "deploy/steward-crds.sh:3-4", replacement: "https://github.com/acme-example/steward/releases/tag/v2.6.1", want: "does not show https://"},
		"question code has answered": {rules: syntheticPolicy(t), from: "clean-image-digest", old: "outcome: merge", replacement: "outcome: hold\n  caught_by: reviewer\n  objections: [{question: migrations, answer: yes, sources: [README.md]}]", want: "not asked migrations"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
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

func TestOnlyTheNewNameOfARenamedModuleKeepsItsNotesUnread(t *testing.T) {
	t.Parallel()

	const (
		renamedCase = "module-whose-repository-was-renamed"
		renamed     = "renamed_sources: {acme-example/quill: acme-example/quill-writer}\n"
		inCapitals  = "renamed_sources: {Acme-Example/Quill: acme-example/quill-writer}\n"
		notes       = "release_notes:\n  - {repository: acme-example/quill, tag: v1.4.3, published_at: 2026-05-01T10:00:00Z, url: 'https://github.com/acme-example/quill/releases/tag/v1.4.3', text: Fixes.}\n"
		movedAway   = "the repository of the module has another name today"
	)
	for name, test := range map[string]struct {
		replacement string
		want        []string
	}{
		"renamed":                       {renamed, []string{movedAway}},
		"renamed, written in capitals":  {inCapitals, []string{movedAway}},
		"not renamed, with its notes":   {notes, nil},
		"not renamed, without any note": {"", []string{"the source repository has no release for the new version"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, renamedCase)
			edit(t, filepath.Join(directory, replay.CaseName), renamed, test.replacement)
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			var reasons []string
			for _, gap := range rehearsal.Material.Gaps {
				reasons = append(reasons, gap.Reason)
			}
			if !slices.Equal(reasons, test.want) || rehearsal.Offered != (len(test.want) == 0) {
				t.Errorf("gaps = %q, offered = %t, want %q", reasons, rehearsal.Offered, test.want)
			}
		})
	}
}

func TestAReplacedSourceThatPublishesNoUpdateIsRefused(t *testing.T) {
	t.Parallel()

	const (
		module, ofTheModule  = "module-under-a-name-that-changed-hands", "replaced_sources: [acme-example/quill]\n"
		python, ofThePackage = "package-under-a-name-that-changed-hands", "replaced_sources: [acme-example/glob]\n"
	)
	for name, test := range map[string]struct{ from, replaced, replacement, refusal string }{
		"in capitals":           {module, ofTheModule, "replaced_sources: [Acme-Example/Quill]\n", ""},
		"of no updated module":  {module, ofTheModule, "replaced_sources: [acme-example/quill, acme-example/quilt]\n", "no module or package of the change is in acme-example/quilt, which replaced_sources lists"},
		"on another host":       {module, ofTheModule, "replaced_sources: [git.example.org/acme-example/quill]\n", "is not the owner/name of a repository on GitHub"},
		"of no updated package": {python, ofThePackage, "replaced_sources: [acme-example/glob, acme-example/brace]\n", "no module or package of the change is in acme-example/brace, which replaced_sources lists"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, test.from)
			edit(t, filepath.Join(directory, replay.CaseName), test.replaced, test.replacement)
			loaded, err := replay.Load(t.Context(), directory)
			var rehearsal *replay.Rehearsal
			if err == nil {
				rehearsal, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			}
			if test.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Errorf("error = %v, want %q", err, test.refusal)
				}
				return
			}
			if err != nil || !rehearsal.CodeAsExpected() {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestARenamedSourceNothingAsksForIsRefused(t *testing.T) {
	t.Parallel()

	const (
		mistyped = "renamed_sources: {acme-example/lanterm: acme-example/lamp}\nrelease_notes:"
		refusal  = "nothing asks for the name of acme-example/lanterm, which renamed_sources lists"
	)
	directory := copyCase(t, plainCase)
	edit(t, filepath.Join(directory, replay.CaseName), "release_notes:", mistyped)
	loaded, err := replay.Load(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), refusal) {
		t.Errorf("error = %v, want %q", err, refusal)
	}
	if rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), loaded, syntheticPolicy(t)); err != nil || !rehearsal.CodeAsExpected() {
		t.Errorf("under another policy: %v", err)
	}
}
