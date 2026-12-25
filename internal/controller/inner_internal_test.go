package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

// pinsInside returns the same inner updates for every action, and counts how often it is asked.
type pinsInside struct {
	found []facts.Update
	err   error
	asked int
}

func (p *pinsInside) Inner(_ context.Context, update facts.Update) ([]facts.Update, error) {
	p.asked++
	var found []facts.Update
	for _, inner := range p.found {
		inner.Inside, inner.Files = &facts.InnerUse{Action: update.Package}, slices.Clone(update.Files)
		found = append(found, inner)
	}
	return found, p.err
}

func TestInnerUpdatesAreAddedOnceAndOnlyWhileTheyAreLookedUp(t *testing.T) {
	t.Parallel()

	images := func(count int) []facts.Update {
		var updates []facts.Update
		for number := range count {
			updates = append(updates, facts.Update{Datasource: facts.Container, Package: fmt.Sprintf("web%d", number)})
		}
		return updates
	}
	action := func(name string, files ...string) facts.Update {
		return facts.Update{Datasource: facts.GitHubActions, Package: name, OldVersion: "v1.2.3", NewVersion: "v1.2.4", OldDigest: "old", NewDigest: "new", Files: files}
	}
	attest, setup := action("acme/attest"), action("acme/setup")
	for name, test := range map[string]struct {
		updates []facts.Update
		inner   []facts.Update
		asked   int
		want    []string
	}{
		"one action":                     {[]facts.Update{action("acme/tools")}, []facts.Update{attest, setup}, 1, []string{"acme/tools", "acme/attest inside acme/tools", "acme/setup inside acme/tools"}},
		"two actions with the same pins": {[]facts.Update{action("acme/a"), action("acme/b")}, []facts.Update{attest}, 2, []string{"acme/a", "acme/b", "acme/attest inside acme/a and acme/b"}},
		"a pin the change moves itself":  {[]facts.Update{attest, action("acme/tools")}, []facts.Update{attest, setup}, 2, []string{"acme/attest and acme/attest and acme/tools", "acme/tools", "acme/setup inside acme/attest and acme/tools"}},
		"two actions in two workflows": {
			[]facts.Update{action("acme/a", "ci.yml"), action("acme/b", "release.yml", "ci.yml")},
			[]facts.Update{attest},
			2,
			[]string{"acme/a in ci.yml", "acme/b in release.yml ci.yml", "acme/attest inside acme/a and acme/b in ci.yml release.yml"},
		},
		"a step in another workflow moves the pin too": {
			[]facts.Update{action("acme/attest", "lint.yml"), action("acme/b", "release.yml")},
			[]facts.Update{attest},
			2,
			[]string{"acme/attest and acme/attest and acme/b in lint.yml release.yml", "acme/b in release.yml"},
		},
		"an image":                          {images(1), []facts.Update{attest}, 0, []string{"web0"}},
		"room for one more":                 {append(images(maxUpdates-2), action("acme/tools")), []facts.Update{attest, setup}, 1, []string{"acme/tools", "acme/attest inside acme/tools"}},
		"as many as are looked up":          {append(images(maxUpdates-1), action("acme/tools")), []facts.Update{attest}, 1, []string{"acme/tools"}},
		"more than are looked up":           {append(images(maxUpdates), action("acme/tools")), []facts.Update{attest}, 0, []string{"acme/tools"}},
		"an action that pins nothing moved": {[]facts.Update{action("acme/tools")}, nil, 1, []string{"acme/tools"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := &pinsInside{found: test.inner}
			snapshot := facts.Snapshot{Updates: slices.Clone(test.updates)}
			if err := (gatherer{inner: source}).addInner(t.Context(), github.PullRequest{}, &snapshot); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, update := range snapshot.Updates {
				name := update.Package
				if update.Inside != nil {
					name += " inside " + update.Inside.Action
				}
				further := []string{name}
				for _, inner := range update.AlsoInside {
					further = append(further, inner.Action)
				}
				name = strings.Join(further, " and ")
				if len(update.Files) > 0 {
					name += " in " + strings.Join(update.Files, " ")
				}
				if update.Datasource == facts.GitHubActions || len(snapshot.Updates) == 1 {
					got = append(got, name)
				}
			}
			if !slices.Equal(got, test.want) || source.asked != test.asked || len(snapshot.Updates) > max(maxUpdates, len(test.updates)) {
				t.Errorf("got %q after %d questions, %d updates", got, source.asked, len(snapshot.Updates))
			}
		})
	}
}

func TestInnerUpdatesNeedAReaderThatAnswers(t *testing.T) {
	t.Parallel()

	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.GitHubActions, Package: "acme/tools"}}}
	if err := (gatherer{}).addInner(t.Context(), github.PullRequest{}, &snapshot); err != nil || len(snapshot.Updates) != 1 {
		t.Errorf("without a reader: %v, %d updates", err, len(snapshot.Updates))
	}
	down := errors.New("down")
	err := (gatherer{inner: &pinsInside{found: []facts.Update{{Package: "acme/attest"}}, err: down}}).addInner(t.Context(), github.PullRequest{}, &snapshot)
	if !errors.Is(err, down) || len(snapshot.Updates) != 1 {
		t.Errorf("a reader that fails: %v, %d updates", err, len(snapshot.Updates))
	}
	known := facts.Update{Package: "acme/attest", Files: []string{"ci.yml"}}
	alsoInside(&known, facts.Update{Package: "acme/attest", Files: []string{"ci.yml", "release.yml"}})
	if !slices.Equal(known.Files, []string{"ci.yml", "release.yml"}) || known.RunInside() {
		t.Errorf("an update that names no step: %+v", known)
	}
}
