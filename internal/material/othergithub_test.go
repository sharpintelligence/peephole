package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const otherGitHubGap = "the release notes: an image on ghcr.io has no source on a GitHub that is not github.com, unless release_sources names it"

func TestAnImageOnGhcrHasASourceByItsNameOnlyOnGitHubItself(t *testing.T) {
	t.Parallel()

	const tagGap = "the release notes: an image has new content under a tag that names no full version, so what changed is not known"
	const sources = "\nrelease_sources:"
	upstream := []string{"v1.2.3", "v1.2.4"}
	for name, test := range map[string]struct {
		update    facts.Update
		gitHubCom bool
		rebuild   *facts.Rebuild
		want      []string
		notes     int
		proven    bool
		asked     bool
	}{
		"new version":                  {update: image("ghcr.io/acme/tool", "1.2.3", "1.2.4"), gitHubCom: true, notes: 1, asked: true},
		"new version, elsewhere":       {update: image("ghcr.io/acme/tool", "1.2.3", "1.2.4"), want: []string{otherGitHubGap + " (ghcr.io/acme/tool 1.2.4)"}},
		"longer name, elsewhere":       {update: image("ghcr.io/acme/tool/agent", "1.2.3", "1.2.4"), want: []string{otherGitHubGap + " (ghcr.io/acme/tool/agent 1.2.4)"}},
		"rebuild":                      {update: image("ghcr.io/acme/tool", "1.2.3", "1.2.3"), gitHubCom: true, proven: true, asked: true},
		"rebuild, elsewhere":           {update: image("ghcr.io/acme/tool", "1.2.3", "1.2.3"), want: []string{otherGitHubGap + " (ghcr.io/acme/tool 1.2.3)"}},
		"moving tag":                   {update: image("ghcr.io/acme/tool", "1.2", "1.2"), gitHubCom: true, notes: 2, asked: true},
		"moving tag, elsewhere":        {update: image("ghcr.io/acme/tool", "1.2", "1.2"), want: []string{otherGitHubGap + " (ghcr.io/acme/tool 1.2)", tagGap + " (ghcr.io/acme/tool 1.2)"}},
		"explained rebuild, elsewhere": {update: image("ghcr.io/acme/tool", "1.2.3", "1.2.3"), rebuild: &facts.Rebuild{Replaced: 1}},
		"mapped, elsewhere":            {update: image("ghcr.io/acme/mapped", "1.2.3", "1.2.4"), notes: 1, asked: true},
		"mapped rebuild, elsewhere":    {update: image("ghcr.io/acme/mapped", "1.2.3", "1.2.3"), proven: true, asked: true},
		"no owner, elsewhere":          {update: image("ghcr.io/acme", "1.2.3", "1.2.4"), want: []string{"the release notes: no repository is known that publishes the releases of an image (ghcr.io/acme 1.2.4)"}},
		"another registry, elsewhere":  {update: image("docker.io/acme/tool", "1.2.3", "1.2.4"), want: []string{"the release notes: no repository is known that publishes the releases of an image (docker.io/acme/tool 1.2.4)"}},
		"forgejo not readable, mapped": {update: image("ghcr.io/acme/forged", "1.2.3", "1.2.4"), want: []string{"the release notes: no repository is known that publishes the releases of an image (ghcr.io/acme/forged 1.2.4)"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := &fakeGitHub{releases: map[string]string{}, archive: pack(t, nil)}
			for _, tag := range upstream {
				gitHub.releases["acme/tool@"+tag] = "notes of " + tag
			}
			rules, err := policy.Parse([]byte(strings.Replace(policyText, sources, sources+`
  - {image: ghcr.io/acme/mapped, repository: acme/tool}
  - {image: ghcr.io/acme/forged, repository: acme/tool, forgejo: codeberg.org}`, 1)))
			if err != nil {
				t.Fatal(err)
			}
			reviews := &fakeStore{state: missing}
			desk := newDesk(t, gitHub, reviews)
			desk.Forge, desk.Policy, desk.GitHubCom = nil, rules, test.gitHubCom
			scans := plainScan([]facts.Update{test.update})
			scans.Updates[0].Rebuild = test.rebuild
			decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{test.update}, Advisories: scans})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, obstacle := range reviews.obstacles {
				got = append(got, obstacle.Detail)
			}
			if !slices.Equal(got, test.want) || (decision.Outcome == policy.NeedsPerson) != (len(test.want) > 0) {
				t.Errorf("obstacles = %q, want %q, outcome %q", got, test.want, decision.Outcome)
			}
			if asked := len(gitHub.asked) > 0; asked != test.asked {
				t.Errorf("GitHub was asked about %q", gitHub.asked)
			}
			if len(test.want) > 0 {
				return
			}
			found := reviews.added[0]
			proven := slices.ContainsFunc(found.Findings, func(finding review.Finding) bool {
				return finding.Question == review.Migrations && strings.Contains(finding.Text, "for the same version")
			})
			if len(found.ReleaseNotes) != test.notes || proven != test.proven {
				t.Errorf("%d notes, proven %t, want %d and %t", len(found.ReleaseNotes), proven, test.notes, test.proven)
			}
		})
	}
}
