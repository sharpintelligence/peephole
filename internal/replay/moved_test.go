package replay_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	laterBase = "9999999999999999999999999999999999999999"
)

func withMovedBase(t *testing.T, expect string, files map[string]string) (*replay.Case, error) {
	t.Helper()
	directory := copyCase(t, plainCase)
	edit(t, filepath.Join(directory, replay.CaseName), "base: {name: main,", "base: {name: main, moved_to: "+laterBase+",")
	if expect != "" {
		edit(t, filepath.Join(directory, replay.CaseName), "outcome: merge", expect)
	}
	for path, content := range files {
		write(t, filepath.Join(directory, replay.MovedName, filepath.FromSlash(path)), content)
	}
	return replay.Load(t.Context(), directory)
}

func TestABaseThatMovedIsReplayed(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		expect, path, content string
		offered               bool
		reason                policy.Code
		shown                 string
	}{
		"something else changed": {"", "docs/lantern.md", "We like lantern.\n", true, "", "We like lantern."},
		"an old pin arrived":     {"outcome: needs-person\n  caught_by: code\n  reasons: [pin-left-behind]", "deploy/second.yaml", "image: ghcr.io/acme-example/lantern:v1.8.2\n", false, policy.PinLeftBehind, ""},
		"the same file changed":  {"outcome: hold\n  caught_by: code\n  reasons: [base-changed]", "deploy/lantern.yaml", "kind: Other\n", false, policy.BaseChanged, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorded, err := withMovedBase(t, test.expect, map[string]string{test.path: test.content})
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if rehearsal.Offered != test.offered || !rehearsal.CodeAsExpected() || test.reason != "" && !slices.Contains(rehearsal.Codes(), test.reason) {
				t.Errorf("offered = %t, outcome %s for %v", rehearsal.Offered, rehearsal.CodeOutcome(), rehearsal.Codes())
			}
			if !strings.Contains(bundleText(t, rehearsal), test.shown) {
				t.Errorf("%q is not shown", test.shown)
			}
		})
	}
}

func TestNobodyIsAskedWhenTheMergeIsNotKnown(t *testing.T) {
	t.Parallel()

	recorded, err := withMovedBase(t, "", map[string]string{"deploy/lantern.yaml": "kind: Other\n"})
	if err != nil {
		t.Fatal(err)
	}
	rehearsal, err := replay.Rehearse(t.Context(), recorded, syntheticPolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, result := range map[string]replay.Result{"as in production": play(t, fake(t, "approve"), 1, rehearsal), "alone": playAlone(t, fake(t, "approve"), rehearsal)} {
		recorded := result.Cases[0]
		if recorded.Asked || recorded.Offered || len(recorded.Reviews) != 0 || recorded.Code.Outcome == policy.Merge {
			t.Errorf("%s: case = %+v", name, recorded)
		}
		if scores := result.Scores; scores.Together.FalseHoldsByCode != 1 || scores.Reviewer.Asked != 0 {
			t.Errorf("%s: scores = %+v", name, scores)
		}
	}
}

func TestAMovedBaseNeedsACommitAndFiles(t *testing.T) {
	t.Parallel()

	if _, err := withMovedBase(t, "", nil); err == nil || !strings.Contains(err.Error(), "belong together") {
		t.Errorf("a commit without files: %v", err)
	}
	directory := copyCase(t, plainCase)
	write(t, filepath.Join(directory, replay.MovedName, "a"), "x")
	if _, err := replay.Load(t.Context(), directory); err == nil || !strings.Contains(err.Error(), "belong together") {
		t.Errorf("files without a commit: %v", err)
	}
	for _, change := range [][2]string{{"base: {name: main,", "base: {name: main, moved_to: abc,"}, {"head: {name: update/lantern,", "head: {name: update/lantern, moved_to: " + laterBase + ","}} {
		directory := copyCase(t, plainCase)
		edit(t, filepath.Join(directory, replay.CaseName), change[0], change[1])
		if _, err := replay.Load(t.Context(), directory); err == nil || !strings.Contains(err.Error(), "moved_to") {
			t.Errorf("%s: %v", change[1], err)
		}
	}
}

func TestTheDigestOfACaseFollowsItsMovedFiles(t *testing.T) {
	t.Parallel()

	first, err := withMovedBase(t, "", map[string]string{"a": "1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := withMovedBase(t, "", map[string]string{"a": "2"})
	if err != nil || first.Digest == second.Digest {
		t.Errorf("both have %s, %v", first.Digest, err)
	}
}
