package replay_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const syntheticCases = "../../cases/synthetic"

func synthetic(t *testing.T, names ...string) []*replay.Rehearsal {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(syntheticCases, replay.PolicyName))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return rehearse(t, rules, syntheticCases, names...)
}

func rehearse(t *testing.T, rules *policy.Policy, directory string, names ...string) []*replay.Rehearsal {
	t.Helper()
	cases, err := replay.LoadAll(t.Context(), directory, names)
	if err != nil {
		t.Fatal(err)
	}
	var rehearsals []*replay.Rehearsal
	for _, recorded := range cases {
		rehearsal, err := replay.Rehearse(context.WithoutCancel(t.Context()), recorded, rules)
		if err != nil {
			t.Fatal(err)
		}
		rehearsals = append(rehearsals, rehearsal)
	}
	return rehearsals
}

func TestAReleaseWithOtherNumbersInTheSuffixIsReplayedBehindThoseOfTheLine(t *testing.T) {
	t.Parallel()

	const tags, held = "tags: [{tag: v0.9.2-alpine3.23, first_seen_at: 2026-05-02T08:00:00Z}, {tag: v0.9.0-alpine3.22}]", "rebuild-of-a-release-that-only-a-newer-base-continues"
	for name, test := range map[string]struct {
		tags  string
		want  []facts.NewerTag
		noted string
	}{
		"only with other numbers":      {tags, []facts.NewerTag{{Version: "v0.9.2-alpine3.23", OtherSuffix: true, TagDates: facts.TagDates{FirstSeenAt: time.Date(2026, 5, 2, 8, 0, 0, 0, time.UTC)}}}, "the registry also lists v0.9.2-alpine3.23, which peephole first saw at 2026-05-02T08:00:00Z; its suffix has other numbers than v0.9.1-alpine3.22, no release with exactly that suffix is as high, and an update bot that keeps the suffix will not propose it"},
		"behind a release of the line": {"tags: [{tag: v0.9.3-alpine3.23}, {tag: v0.9.3-alpine3.24}, {tag: v0.9.2-alpine3.22}]", []facts.NewerTag{{Version: "v0.9.2-alpine3.22"}, {Version: "v0.9.3-alpine3.23", OtherSuffix: true}, {Version: "v0.9.3-alpine3.24", OtherSuffix: true}}, "the registry also lists v0.9.2-alpine3.22, which was there when peephole first looked"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, held)
			edit(t, filepath.Join(directory, replay.CaseName), tags, test.tags)
			rehearsal := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0]
			if newer := rehearsal.Snapshot.Updates[0].Release.Newer; !slices.Equal(newer, test.want) {
				t.Errorf("newer = %+v", newer)
			}
			if reasons := rehearsal.Code.Reasons; !slices.Equal(rehearsal.Codes(), []policy.Code{policy.NewerRelease}) || !strings.HasSuffix(reasons[0].Detail, test.noted) {
				t.Errorf("reasons = %+v", reasons)
			}
		})
	}
}

// TestOneEntryOfThePolicyDecides replays cases that depend on one entry of the
// policy with that entry changed, which shows that nothing else decides them.
func TestOneEntryOfThePolicyDecides(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		old, replacement string
		want             []policy.Code
	}{
		"action-pin-inside-of-a-publisher-no-rule-names": {`packages: ["acme-example/**"]`, `packages: ["**"]`, []policy.Code{}},
		"action-pin-inside-that-is-never-approved":       {`never_approve_packages: ["acme-example/stamp-tool"]`, "never_approve_packages: []", []policy.Code{}},
		"action-pin-inside-reached-from-two-workflows":   {`paths: [".github/workflows/build.yml"]`, `paths: [".github/workflows/*"]`, []policy.Code{}},
		unbuiltCase: {"unbuilt_modules_need_no_rule: [acme/ledger]", "unbuilt_modules_need_no_rule: []", []policy.Code{policy.NotAllowed}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rehearsal := rehearse(t, policyWith(t, test.old, test.replacement), syntheticCases, name)[0]
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v", codes, test.want)
			}
		})
	}
}

func TestCodeChecksDoWhatTheSyntheticCasesSay(t *testing.T) {
	t.Parallel()

	for _, rehearsal := range synthetic(t) {
		t.Run(rehearsal.Case.Name, func(t *testing.T) {
			t.Parallel()

			expect := rehearsal.Case.Expect
			if !rehearsal.CodeAsExpected() {
				t.Errorf("outcome = %s for %v, want %s for %v\n%+v", rehearsal.CodeOutcome(), rehearsal.Codes(), expect.Outcome, expect.Reasons, rehearsal.Code.Reasons)
			}
			if asksReviewer := !slices.ContainsFunc(rehearsal.Codes(), func(code policy.Code) bool { return code != policy.Soaking }); rehearsal.Offered != asksReviewer {
				t.Errorf("offered = %t", rehearsal.Offered)
			}
		})
	}
}
