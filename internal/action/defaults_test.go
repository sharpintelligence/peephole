package action_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	sameDefault  = "'${{ github.token }}'"
	handedBefore = "token: {default: " + sameDefault + "}, version: {default: 1}"
)

func inputs(text string) string {
	return "inputs: {" + text + "}\n" + nodeAction
}

type defaultsCase struct {
	before, after string
	change        func(*facts.Update)
	differs       string
	facts         string
}

func (c defaultsCase) run(t *testing.T) {
	t.Helper()
	changed := update("acme/tools", use("version"))
	if c.change != nil {
		c.change(&changed)
	}
	got := examine(t, newGitHub(only(c.before), only(c.after)), changed)
	got.Differences = slices.DeleteFunc(got.Differences, func(difference facts.ActionDifference) bool { return difference.Kind == facts.ActionFilesChanged })
	if found := strings.Join(differences(got), "\n"); strings.Join(got.Differs, "\n") != c.differs || found != c.facts || got.Unreadable != "" {
		t.Errorf("differs\n%s\nfacts\n%s\n%q", strings.Join(got.Differs, "\n"), found, got.Unreadable)
	}
}

func uses(found ...facts.ActionUse) func(*facts.Update) {
	return func(changed *facts.Update) { changed.Uses = found }
}

// TestANewInputMayRepeatWhatTheOldVersionWasHanded compares texts only: the
// default of a new input is the one of an input that no step sets.
func TestANewInputMayRepeatWhatTheOldVersionWasHanded(t *testing.T) {
	t.Parallel()

	const second = "inputs/second is new\ninputs/second/default: (absent) -> \"${{ github.token }}\""
	repeated := inputs(handedBefore + ", second: {default: " + sameDefault + "}")
	for name, test := range map[string]defaultsCase{
		"the default of an input that no step sets": {before: inputs(handedBefore), after: repeated, facts: "inputs-repeat-defaults 1 second"},
		"said to be optional, with a description": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: " + sameDefault + ", required: false, description: '${{ secrets.A }}'}"),
			facts: "inputs-repeat-defaults 1 second",
		},
		"any text": {
			before: inputs("a: {default: '${{ env.A }}-${{ runner.os }}'}"), after: inputs("a: {default: '${{ env.A }}-${{ runner.os }}'}, b: {default: '${{ env.A }}-${{ runner.os }}'}"),
			facts: "inputs-repeat-defaults 1 b",
		},
		"beside inputs that take nothing": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: " + sameDefault + "}, third: {default: " + sameDefault + "}, plain: {default: x}"),
			facts: "inputs-added 1 plain\ninputs-repeat-defaults 2 second, third",
		},
		"set in another step than the one that leaves it": {before: inputs(handedBefore), after: repeated, change: uses(use("version"), use()), facts: "inputs-repeat-defaults 1 second"},

		"a step sets the input":                  {before: inputs(handedBefore), after: repeated, change: uses(use("token")), differs: second},
		"one of two steps sets the input":        {before: inputs(handedBefore), after: repeated, change: uses(use("version"), use("token")), differs: second},
		"a step sets the input in other letters": {before: inputs(handedBefore), after: repeated, change: uses(use("TOKEN")), differs: second},
		"no step is known":                       {before: inputs(handedBefore), after: repeated, change: uses(), differs: second},
		"run inside another action":              {before: inputs(handedBefore), after: repeated, change: func(changed *facts.Update) { changed.Inside = &facts.InnerUse{Action: "acme/wrapper"} }, differs: second},
		"run inside another action as well":      {before: inputs(handedBefore), after: repeated, change: func(changed *facts.Update) { changed.AlsoInside = []facts.InnerUse{{Action: "acme/wrapper"}} }, differs: second},
		"a step sets the input with a space in place": {
			before: inputs("my_token: {default: " + sameDefault + "}"), after: inputs("my_token: {default: " + sameDefault + "}, second: {default: " + sameDefault + "}"),
			change: uses(use("my token")), differs: second,
		},
		"an image": {
			before: "inputs: {token: {default: " + sameDefault + "}}\nruns: {using: docker, image: 'docker://x:1'}\n",
			after:  "inputs: {token: {default: " + sameDefault + "}, second: {default: " + sameDefault + "}}\nruns: {using: docker, image: 'docker://x:1'}\n", differs: second,
		},
		"steps": {
			before: "inputs: {token: {default: " + sameDefault + "}}\nruns: {using: composite, steps: [{run: x}]}\n",
			after:  "inputs: {token: {default: " + sameDefault + "}, second: {default: " + sameDefault + "}}\nruns: {using: composite, steps: [{run: x}]}\n", differs: second,
		},
		"another runtime": {
			before: inputs(handedBefore), after: strings.Replace(repeated, "node24", "node26", 1),
			differs: "runs/using: \"node24\" -> \"node26\"\nnew input second\ninputs/second/default: (absent) -> \"${{ github.token }}\"",
		},
		"written with other spaces": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: '${{github.token}}'}"),
			differs: "inputs/second is new\ninputs/second/default: (absent) -> \"${{github.token}}\"",
		},
		"with more behind it": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: '${{ github.token }} ${{ secrets.A }}'}"),
			differs: "inputs/second is new\ninputs/second/default: (absent) -> \"${{ github.token }} ${{ secrets.A }}\"",
		},
		"the input with that default is gone": {
			before: inputs(handedBefore), after: inputs("version: {default: 1}, second: {default: " + sameDefault + "}"),
			differs: "inputs/token is gone\ninputs/second is new\ninputs/second/default: (absent) -> \"${{ github.token }}\"\ninputs/token/default: \"${{ github.token }}\" -> (absent)",
		},
		"the default of an output": {
			before: "outputs: {token: {default: " + sameDefault + "}}\n" + nodeAction, after: "outputs: {token: {default: " + sameDefault + "}}\n" + inputs("second: {default: "+sameDefault+"}"), differs: second,
		},
		"the value of an input": {before: inputs("token: {value: " + sameDefault + "}"), after: inputs("token: {value: " + sameDefault + "}, second: {default: " + sameDefault + "}"), differs: second},
		"two new inputs with one default": {
			before: nodeAction, after: inputs("first: {default: " + sameDefault + "}, second: {default: " + sameDefault + "}"),
			differs: "inputs/first is new\ninputs/second is new\ninputs/first/default: (absent) -> \"${{ github.token }}\"\ninputs/second/default: (absent) -> \"${{ github.token }}\"",
		},
		"another kind of value": {
			before: inputs("token: {default: !!binary " + sameDefault + "}"), after: inputs("token: {default: !!binary " + sameDefault + "}, second: {default: " + sameDefault + "}"), differs: second,
		},
		"a default with more below": {
			before: inputs("token: {default: {a: " + sameDefault + "}}"), after: inputs("token: {default: {a: " + sameDefault + "}}, second: {default: " + sameDefault + "}"), differs: second,
		},
		"the default of an input whose name is not plain": {
			before: inputs("my token: {default: " + sameDefault + "}"), after: inputs("my token: {default: " + sameDefault + "}, second: {default: " + sameDefault + "}"), differs: second,
		},
		"the default of an input that shares its variable": {
			before: inputs("token: {default: " + sameDefault + "}, TOKEN: {default: x}"), after: inputs("token: {default: " + sameDefault + "}, TOKEN: {default: x}, second: {default: " + sameDefault + "}"), differs: second,
		},
		"something else differs": {
			before: "name: a\n" + inputs(handedBefore), after: "name: b\n" + inputs(handedBefore+", second: {default: "+sameDefault+"}, plain: {default: x}"),
			differs: "name: \"a\" -> \"b\"\nnew input plain\nnew input second\ninputs/second/default: (absent) -> \"${{ github.token }}\"",
		},
		"it has to be set": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: " + sameDefault + ", required: true}"),
			differs: "inputs/second is new\ninputs/second/default: (absent) -> \"${{ github.token }}\"\ninputs/second/required: (absent) -> \"true\"",
		},
		"its name is not plain": {
			before: inputs(handedBefore), after: inputs(handedBefore + ", my second: {default: " + sameDefault + "}"),
			differs: "inputs/my second is new\ninputs/my second/default: (absent) -> \"${{ github.token }}\"",
		},
		"a step sets it already": {before: inputs(handedBefore), after: repeated, change: uses(use("Second")), differs: second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			test.run(t)
		})
	}
}
