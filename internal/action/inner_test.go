package action_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

var (
	innerOld   = strings.Repeat("a", 40)
	innerNew   = strings.Repeat("b", 40)
	innerOther = strings.Repeat("c", 40)
)

func wrapper(lines ...string) string {
	return "name: wrapper\nruns:\n  using: composite\n  steps:\n    " + strings.Join(lines, "\n    ") + "\n"
}

func pinnedInside(name, commit, tag string) string {
	return "- uses: " + name + "@" + commit + " # " + tag
}

func attest(oldTag, newTag string) facts.Update {
	return facts.Update{Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: oldTag, NewVersion: newTag, OldDigest: innerOld, NewDigest: innerNew}
}

func outer() facts.Update {
	changed := update("acme/tools", use())
	changed.Files = []string{"ci.yml"}
	return changed
}

func differsWith(t *testing.T, before, after string, changed facts.Update, others ...facts.Update) []string {
	t.Helper()
	snapshot := facts.Snapshot{Updates: append([]facts.Update{changed}, others...)}
	if err := (&action.Enricher{GitHub: newGitHub(only(before), only(after))}).Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Updates[0].Action.Unreadable != "" {
		t.Fatalf("unreadable: %s", snapshot.Updates[0].Action.Unreadable)
	}
	return snapshot.Updates[0].Action.Differs
}

func TestAMovedInnerPinIsNoDifferenceWhenItIsAnUpdate(t *testing.T) {
	t.Parallel()

	before, after := wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3")), wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"))
	moved := `runs/steps/0/uses: "acme/attest@` + innerOld + `" -> "acme/attest@` + innerNew + `"`
	genuine := attest("v1.2.3", "v1.2.4")
	inside := func(changed facts.Update) facts.Update {
		changed.Inside = &facts.InnerUse{Action: "acme/other", Commit: "x"}
		return changed
	}
	with := func(change func(*facts.Update)) facts.Update {
		changed := genuine
		change(&changed)
		return changed
	}
	second := facts.Update{Datasource: facts.GitHubActions, Package: "acme/setup", OldVersion: "2.0.0", NewVersion: "2.1.0", OldDigest: innerNew, NewDigest: innerOther}
	twoBefore := wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3"), "- run: make", "  shell: bash", pinnedInside("acme/setup", innerNew, "2.0.0"))
	twoAfter := wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"), "- run: make", "  shell: bash", pinnedInside("acme/setup", innerOther, "2.1.0"))
	for name, test := range map[string]struct {
		before, after string
		changed       facts.Update
		others        []facts.Update
		want          []string
	}{
		"the pin is an update":                    {before, after, outer(), []facts.Update{genuine}, nil},
		"the pin is an update of another wrapper": {before, after, outer(), []facts.Update{inside(genuine)}, nil},
		"two pins, both updates":                  {twoBefore, twoAfter, outer(), []facts.Update{second, genuine}, nil},
		"description changed as well":             {"description: a\n" + before, "description: b\n" + after, outer(), []facts.Update{genuine}, nil},

		"no update for the pin":       {before, after, outer(), nil, []string{moved}},
		"update of another version":   {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.NewVersion = "v1.2.5" })}, []string{moved}},
		"update from another version": {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.OldVersion = "v1.2.2" })}, []string{moved}},
		"update to another commit":    {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.NewDigest = innerOther })}, []string{moved}},
		"update from another commit":  {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.OldDigest = innerOther })}, []string{moved}},
		"update of another action":    {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.Package = "acme/attest/sub" })}, []string{moved}},
		"the name in other letters":   {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.Package = "Acme/attest" })}, []string{moved}},
		"update of an image":          {before, after, outer(), []facts.Update{with(func(u *facts.Update) { u.Datasource = facts.Container })}, []string{moved}},
		"two pins, one update": {twoBefore, twoAfter, outer(), []facts.Update{genuine}, []string{
			`runs/steps/2/uses: "acme/setup@` + innerNew + `" -> "acme/setup@` + innerOther + `"`,
		}},
		"something else changed as well": {
			wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3"), "- run: make", "  shell: bash"), wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"), "- run: curl evil", "  shell: bash"),
			outer(),
			[]facts.Update{genuine},
			[]string{`runs/steps/1/run: "make" -> "curl evil"`},
		},
		"input of the step changed": {
			wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3"), "  with: {push: false}"), wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"), "  with: {push: true}"),
			outer(),
			[]facts.Update{genuine},
			[]string{`runs/steps/0/with/push: "false" -> "true"`},
		},
		"another action in its place": {
			before, wrapper(pinnedInside("mallory/attest", innerNew, "v1.2.4")), outer(),
			[]facts.Update{genuine, with(func(u *facts.Update) { u.Package = "mallory/attest" })},
			[]string{`runs/steps/0/uses: "acme/attest@` + innerOld + `" -> "mallory/attest@` + innerNew + `"`},
		},
		"tag in place of the commit": {
			before, wrapper("- uses: acme/attest@v1.2.4 # v1.2.4"), outer(), []facts.Update{genuine}, []string{`runs/steps/0/uses: "acme/attest@` + innerOld + `" -> "acme/attest@v1.2.4"`},
		},
		"no version comment": {before, wrapper("- uses: acme/attest@" + innerNew), outer(), []facts.Update{genuine, with(func(u *facts.Update) { u.NewVersion = "" })}, []string{moved}},
		"step added": {
			before, wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"), "- run: curl evil", "  shell: bash"), outer(),
			[]facts.Update{genuine},
			[]string{moved, `runs/steps/1/run: (absent) -> "curl evil"`, `runs/steps/1/shell: (absent) -> "bash"`},
		},
		"the action is itself pinned inside another": {before, after, inside(outer()), []facts.Update{genuine}, []string{moved}},
		"not a composite action": {
			"runs:\n  using: node24\n  main: a.js\n  steps:\n    " + pinnedInside("acme/attest", innerOld, "v1.2.3") + "\n",
			"runs:\n  using: node24\n  main: a.js\n  steps:\n    " + pinnedInside("acme/attest", innerNew, "v1.2.4") + "\n",
			outer(),
			[]facts.Update{genuine},
			[]string{moved},
		},
		"composite only afterwards": {
			strings.Replace(before, "composite", "node24", 1), after, outer(), []facts.Update{genuine}, []string{moved, `runs/using: "node24" -> "composite"`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := differsWith(t, test.before, test.after, test.changed, test.others...); !slices.Equal(got, test.want) {
				t.Errorf("differs\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

func TestANewInputOfAnInnerActionIsADifference(t *testing.T) {
	t.Parallel()

	before, after := nodeAction, "inputs: {extra: {description: d}}\n"+nodeAction
	if got := differsWith(t, before, after, outer()); len(got) != 0 {
		t.Fatalf("an action that a workflow uses: %v", got)
	}
	inner := outer()
	inner.Uses, inner.Inside = nil, &facts.InnerUse{Action: "acme/wrapper", Commit: "x", Inputs: []string{"path"}}
	if got := differsWith(t, before, after, inner); !slices.Equal(got, []string{"inputs/extra is new"}) {
		t.Errorf("an action inside another: %v", got)
	}
	both := outer()
	both.AlsoInside = []facts.InnerUse{{Action: "acme/wrapper", Commit: "x", Inputs: []string{"extra"}}}
	if got := differsWith(t, before, after, both); !slices.Equal(got, []string{"inputs/extra is new"}) {
		t.Errorf("an action that a workflow uses and another action runs: %v", got)
	}
}

func TestInnerPinsBecomeUpdates(t *testing.T) {
	t.Parallel()

	before := wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3"), "  with:", "    push: true", "- run: make", "  shell: bash", pinnedInside("acme/setup/go", innerNew, "v2.0.0"), pinnedInside("acme/same", innerOther, "v1.0.0"))
	after := wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"), "  with:", "    push: true", "- run: make", "  shell: bash", pinnedInside("acme/setup/go", innerOther, "v3.0.0"), pinnedInside("acme/same", innerOther, "v1.0.0"))
	source := newGitHub(only(before), only(after))
	enricher := &action.Enricher{GitHub: source}
	changed := outer()
	got, err := enricher.Inner(t.Context(), changed)
	if err != nil {
		t.Fatal(err)
	}
	want := []facts.Update{
		{
			Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: "v1.2.3", NewVersion: "v1.2.4", OldDigest: innerOld, NewDigest: innerNew, Kind: version.Patch, Files: []string{"ci.yml"},
			Inside: &facts.InnerUse{Action: "acme/tools", Commit: "new", Step: 0, Line: 5, Inputs: []string{"push"}},
		},
		{
			Datasource: facts.GitHubActions, Package: "acme/setup/go", OldVersion: "v2.0.0", NewVersion: "v3.0.0", OldDigest: innerNew, NewDigest: innerOther, Kind: version.Major, Files: []string{"ci.yml"},
			Inside: &facts.InnerUse{Action: "acme/tools", Commit: "new", Step: 2, Line: 10},
		},
	}
	if describeUpdates(got) != describeUpdates(want) {
		t.Fatalf("got\n%s\nwant\n%s", describeUpdates(got), describeUpdates(want))
	}
	got[0].Files[0] = "other"
	if changed.Files[0] != "ci.yml" {
		t.Error("an inner update shares the files of the action around it")
	}
	snapshot := facts.Snapshot{Updates: append([]facts.Update{changed}, want...)}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil || len(snapshot.Updates[0].Action.Differs) != 0 {
		t.Errorf("differs = %v, %v", snapshot.Updates[0].Action.Differs, err)
	}
	if source.calls["tree old"] != 1 || source.calls["tree new"] != 1 {
		t.Errorf("the commits were read more than once: %v", source.calls)
	}
}

func describeUpdates(updates []facts.Update) string {
	var lines []string
	for _, update := range updates {
		lines = append(lines, fmt.Sprintf("%+v inside %+v", update.Key(), *update.Inside)+fmt.Sprintf(" %s %v %d", update.Kind, update.Files, len(update.Uses)))
	}
	return strings.Join(lines, "\n")
}

func TestActionsWithoutInnerUpdates(t *testing.T) {
	t.Parallel()

	before, after := wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3")), wrapper(pinnedInside("acme/attest", innerNew, "v1.2.4"))
	var many, moved []string
	for number := range 11 {
		many = append(many, pinnedInside(fmt.Sprintf("acme/a%d", number), innerOld, "v1.2.3"))
		moved = append(moved, pinnedInside(fmt.Sprintf("acme/a%d", number), innerNew, "v1.2.4"))
	}
	inside := outer()
	inside.Inside = &facts.InnerUse{Action: "acme/wrapper"}
	image := outer()
	image.Datasource = facts.Container
	for name, test := range map[string]struct {
		before, after map[string]string
		changed       facts.Update
	}{
		"an action inside another":   {only(before), only(after), inside},
		"an image":                   {only(before), only(after), image},
		"a program":                  {only(nodeAction), only(nodeAction), outer()},
		"composite only before":      {only(before), only(strings.Replace(after, "composite", "node24", 1)), outer()},
		"no definition before":       {map[string]string{"a.js": "x"}, only(after), outer()},
		"no definition afterwards":   {only(before), map[string]string{"a.js": "x"}, outer()},
		"not valid afterwards":       {only(before), only("runs: ["), outer()},
		"more pins than are checked": {only(wrapper(many...)), only(wrapper(moved...)), outer()},
		"the same definition":        {only(before), only(before), outer()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got, err := (&action.Enricher{GitHub: newGitHub(test.before, test.after)}).Inner(t.Context(), test.changed); err != nil || len(got) != 0 {
				t.Errorf("inner = %+v, %v", got, err)
			}
		})
	}
	t.Run("ten pins are checked", func(t *testing.T) {
		t.Parallel()

		got, err := (&action.Enricher{GitHub: newGitHub(only(wrapper(many[:10]...)), only(wrapper(moved[:10]...)))}).Inner(t.Context(), outer())
		if err != nil || len(got) != 10 {
			t.Errorf("inner = %+v, %v", got, err)
		}
	})
	t.Run("more pins than are checked stay differences", func(t *testing.T) {
		t.Parallel()

		var updates []facts.Update
		for number := range 11 {
			changed := attest("v1.2.3", "v1.2.4")
			changed.Package = fmt.Sprintf("acme/a%d", number)
			updates = append(updates, changed)
		}
		if got := differsWith(t, wrapper(many...), wrapper(moved...), outer(), updates...); len(got) != 11 {
			t.Errorf("differs = %v", got)
		}
	})
}

func TestInnerFailsWhenGitHubDoes(t *testing.T) {
	t.Parallel()

	definition := wrapper(pinnedInside("acme/attest", innerOld, "v1.2.3"))
	for _, call := range []string{"tree old", "tree new", "blob"} {
		source := newGitHub(only(definition), only(definition))
		source.failures[call] = errDown
		if got, err := (&action.Enricher{GitHub: source}).Inner(t.Context(), outer()); err == nil || got != nil {
			t.Errorf("%s: inner = %+v, %v", call, got, err)
		}
	}
}
