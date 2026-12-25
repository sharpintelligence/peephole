package policy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	innerOld = "0f1e2d3c4b5a69788796a5b4c3d2e1f001234567"
	innerNew = "89abcdef0123456789abcdef0123456789abcdef"
)

// wrappedAction is an action whose only difference is the pin of another
// action inside it, which stands beside it as an update of its own.
func wrappedAction() facts.Snapshot {
	snapshot := goodAction()
	inner := snapshot.Updates[0]
	inner.Package, inner.OldVersion, inner.NewVersion, inner.OldDigest, inner.NewDigest = "acme/attest", "v2.0.0", "v2.0.1", innerOld, innerNew
	inner.Uses, inner.Inside = nil, &facts.InnerUse{Action: "acme/tools", Commit: newCommit, Step: 2, Line: 14}
	inner.Action = &facts.ActionChange{Branch: "main", ReplacedCommit: innerOld}
	snapshot.Updates = append(snapshot.Updates, inner)
	scanned(&snapshot)
	return snapshot
}

func reasonsOf(decision policy.Decision) []string {
	var found []string
	for _, reason := range decision.Reasons {
		found = append(found, string(reason.Code)+" ("+string(reason.Outcome)+"): "+reason.Detail)
	}
	return found
}

func TestAnInnerPinIsCheckedLikeAnyUpdate(t *testing.T) {
	t.Parallel()

	inner := func(edit func(*facts.Update)) func(*facts.Snapshot) {
		return func(s *facts.Snapshot) { edit(&s.Updates[1]) }
	}
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   []string
	}{
		"nothing wrong":                       {func(*facts.Snapshot) {}, nil},
		"a newer release of the inner action": {inner(func(u *facts.Update) { u.Release.Newer = []facts.NewerTag{{Version: "v2.0.2"}} }), nil},
		"no list of the inner action's tags":  {inner(func(u *facts.Update) { u.Release.TagsListed, u.Release.TagsUnlisted = false, "GitHub did not answer" }), nil},

		"a newer release of the action around it": {func(s *facts.Snapshot) { s.Updates[0].Release.Newer = []facts.NewerTag{{Version: "v1.2.5"}} }, []string{
			"newer-release (hold): acme/tools v1.2.4: the registry also lists v1.2.5, which was there when peephole first looked",
		}},
		"new major version": {inner(func(u *facts.Update) { u.Kind = version.Major }), []string{
			"not-allowed (needs-person): no rule allows acme/attest v2.0.1 inside acme/tools in .github/workflows/ci.yml",
		}},
		"not provably newer": {inner(func(u *facts.Update) { u.Kind = version.Unknown }), []string{
			`unknown-kind (needs-person): acme/attest v2.0.1 inside acme/tools is not provably newer than "v2.0.0"`,
			"not-allowed (needs-person): no rule allows acme/attest v2.0.1 inside acme/tools in .github/workflows/ci.yml",
		}},
		"a package nobody may approve": {func(s *facts.Snapshot) { s.Updates[1].Package = "registry.example/models/x"; scanned(s) }, []string{
			"never-approve-package (needs-person): registry.example/models/x",
		}},
		"still soaking": {inner(func(u *facts.Update) { u.Release.PublishedAt = pointer(now.Add(-day)) }), []string{
			"soaking (hold): acme/attest v2.0.1 inside acme/tools until 2026-05-26T12:00:00Z",
		}},
		"withdrawn": {inner(func(u *facts.Update) { u.Release.Withdrawn = "it is a pre-release" }), []string{
			"release-withdrawn (hold): acme/attest v2.0.1 inside acme/tools: it is a pre-release",
		}},
		"the commit is not what the tag points to": {inner(func(u *facts.Update) { u.Release.Content = facts.ContentDiffers }), []string{
			"content-mismatch (needs-person): acme/attest v2.0.1 inside acme/tools: the pinned content is not what the registry serves for this version, and peephole never saw it there",
			"soaking (hold): acme/attest v2.0.1 inside acme/tools: starts when the registry serves this content",
		}},
		"tag moved": {inner(func(u *facts.Update) { u.Release.OtherContent = true }), []string{
			"tag-moved (needs-person): acme/attest v2.0.1 inside acme/tools: peephole saw the tag point to another commit as well, so it was moved",
		}},
		"same version again": {func(s *facts.Snapshot) {
			s.Updates[1].Kind, s.Updates[1].OldVersion = version.Digest, "v2.0.1"
			scanned(s)
		}, []string{
			"tag-moved (needs-person): acme/attest v2.0.1 inside acme/tools: the version stays the same and its commit changes, so its tag was moved",
		}},
		"commit that only a fork has": {inner(func(u *facts.Update) { u.Action.Branch, u.Action.NotFoundOn = "", "the default branch" }), []string{
			"commit-not-on-branch (needs-person): acme/attest v2.0.1 inside acme/tools: the commit is not on the default branch of its repository. GitHub shows commits that exist only in a fork in the same way",
		}},
		"comment lies about what ran": {inner(func(u *facts.Update) { u.Action.ReplacedCommit = innerNew }), []string{
			"old-version-wrong (needs-person): acme/attest v2.0.1 inside acme/tools: the commit that is replaced is not what v2.0.0 points to, so it is not known which of the two is newer",
		}},
		"definition cannot be read": {inner(func(u *facts.Update) { u.Action.Unreadable = "a link" }), []string{
			"action-unreadable (needs-person): acme/attest v2.0.1 inside acme/tools: a link",
		}},
		"definition differs": {inner(func(u *facts.Update) { u.Action.Differs = []string{"inputs/extra is new"} }), []string{
			"action-differs (needs-person): acme/attest v2.0.1 inside acme/tools: inputs/extra is new",
		}},
		"repository replaced": {inner(func(u *facts.Update) { u.Release.AnotherRepository = true }), []string{
			"repository-replaced (needs-person): acme/attest v2.0.1 inside acme/tools: the name of its repository belonged to another repository before",
		}},
		"never compared": {inner(func(u *facts.Update) { u.Action = nil }), []string{
			"evidence-missing (hold): acme/attest v2.0.1 inside acme/tools: there is no comparison of the two versions of the action",
		}},
		"never looked up": {func(s *facts.Snapshot) { s.Advisories.Updates = s.Advisories.Updates[:1] }, []string{
			"advisories-unscanned (hold): acme/attest v2.0.1 inside acme/tools: no advisory scan covers this update",
			"evidence-missing (hold): acme/attest v2.0.1 inside acme/tools: there is no lookup of its known vulnerabilities",
		}},
		"never asked": {inner(func(u *facts.Update) { u.Release.Availability = "" }), []string{
			"registry-unreachable (hold): acme/attest v2.0.1 inside acme/tools: the registry did not answer",
			"evidence-missing (hold): acme/attest v2.0.1 inside acme/tools: there is no answer of its registry",
		}},
		"new advisory": {func(s *facts.Snapshot) {
			s.Advisories.Updates[1].Introduced = []facts.Advisory{{ID: "GHSA-1", Severity: facts.Low, Package: "acme/attest"}}
		}, []string{"advisory-introduced (hold): acme/attest v2.0.1 inside acme/tools: new is GHSA-1 (low) in acme/attest"}},
		"neither a place nor an action around it": {inner(func(u *facts.Update) { u.Inside = nil }), []string{
			"evidence-missing (hold): acme/attest v2.0.1: there is no place that uses the action",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := wrappedAction()
			test.change(&snapshot)
			decision := decide(t, snapshot)
			if got := reasonsOf(decision); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
			if noted := slices.ContainsFunc(decision.Notes, func(note string) bool { return strings.Contains(note, "acme/attest") }); noted {
				t.Errorf("notes = %q", decision.Notes)
			}
		})
	}
}

// TestAnInnerActionNeedsARuleOfItsOwn allows the action around it and nothing else.
func TestAnInnerActionNeedsARuleOfItsOwn(t *testing.T) {
	t.Parallel()

	rules := func(packages, soak string) *policy.Policy {
		return parse(t, strings.Replace(strings.Replace(actionPolicy, `packages: ["**"]
    paths: [".github/workflows/*"]`, "packages: ["+packages+"]\n    paths: [\".github/workflows/*\"]", 1), "soak: 7d\n", "soak: 7d\n"+soak, 1))
	}
	verdict := goodVerdict()
	for name, test := range map[string]struct {
		policy *policy.Policy
		want   []string
	}{
		"both publishers named":     {rules(`"acme/tools", "acme/attest"`, ""), nil},
		"only the action around it": {rules(`"acme/tools"`, ""), []string{"not-allowed (needs-person): no rule allows acme/attest v2.0.1 inside acme/tools in .github/workflows/ci.yml"}},
		"a rule with a longer soak": {rules(`"acme/tools"`, `  - name: inner
    datasources: [github-actions]
    packages: ["acme/attest"]
    paths: [".github/workflows/*"]
    kinds: [patch]
    soak: 30d
`), []string{"soaking (hold): acme/attest v2.0.1 inside acme/tools until 2026-05-30T12:00:00Z"}},
		"a rule for other files": {rules(`"acme/tools"`, `  - name: inner
    datasources: [github-actions]
    packages: ["acme/attest"]
    paths: ["deploy/**"]
    kinds: [patch]
    soak: 7d
`), []string{"not-allowed (needs-person): no rule allows acme/attest v2.0.1 inside acme/tools in .github/workflows/ci.yml"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := reasonsOf(test.policy.Evaluate(wrappedAction(), verdict, now)); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}
