package action_test

import (
	"fmt"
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

const (
	onGitHub  = `"${{ github.server_url == 'https://github.com' && github.token || '' }}"`
	elsewhere = `"${{ github.server_url != 'https://github.com' && github.token || '' }}"`
)

func narrowedTo(text string) string {
	return inputs("token: {default: " + text + "}, version: {default: 1}")
}

// TestADefaultMayBecomeTheTokenOrNothing has the two texts that count as no
// more than the token, for the input that had the token and for a new one.
func TestADefaultMayBecomeTheTokenOrNothing(t *testing.T) {
	t.Parallel()

	const (
		narrowed = "inputs/token/default: \"${{ github.token }}\" -> \"${{ github.server_url == 'https://github.com' && github.token || '' }}\""
		second   = "inputs/second is new\ninputs/second/default: (absent) -> \"${{ github.server_url != 'https://github.com' && github.token || '' }}\""
	)
	added := inputs(handedBefore + ", second: {default: " + elsewhere + "}")
	for name, test := range map[string]defaultsCase{
		"the token on github.com":              {before: inputs(handedBefore), after: narrowedTo(onGitHub), facts: "defaults-narrowed 1 token"},
		"the token anywhere else":              {before: inputs(handedBefore), after: narrowedTo(elsewhere), facts: "defaults-narrowed 1 token"},
		"a step sets the input":                {before: inputs(handedBefore), after: narrowedTo(onGitHub), change: uses(use("token")), facts: "defaults-narrowed 1 token"},
		"a new input, the token on github.com": {before: inputs(handedBefore), after: inputs(handedBefore + ", second: {default: " + onGitHub + "}"), facts: "inputs-repeat-defaults 1 second"},
		"a new input, the token anywhere else": {before: inputs(handedBefore), after: added, facts: "inputs-repeat-defaults 1 second"},
		"all of it, with a description that says": {
			before: inputs("token: {default: " + sameDefault + ", description: a}, version: {default: 1}"),
			after:  inputs("token: {default: " + onGitHub + ", description: b}, version: {default: 1}, second: {default: " + elsewhere + ", required: false}, third: {default: " + sameDefault + "}, plain: {default: x}"),
			facts:  "inputs-added 1 plain\ninputs-repeat-defaults 2 second, third\ndefaults-narrowed 1 token",
		},

		"no step is known":                  {before: inputs(handedBefore), after: narrowedTo(onGitHub), change: uses(), differs: narrowed},
		"run inside another action":         {before: inputs(handedBefore), after: narrowedTo(onGitHub), change: func(changed *facts.Update) { changed.Inside = &facts.InnerUse{Action: "acme/wrapper"} }, differs: narrowed},
		"run inside another action as well": {before: inputs(handedBefore), after: narrowedTo(onGitHub), change: func(changed *facts.Update) { changed.AlsoInside = []facts.InnerUse{{Action: "acme/wrapper"}} }, differs: narrowed},
		"an image": {
			before: "inputs: {token: {default: " + sameDefault + "}}\nruns: {using: docker, image: 'docker://x:1'}\n",
			after:  "inputs: {token: {default: " + onGitHub + "}}\nruns: {using: docker, image: 'docker://x:1'}\n", differs: narrowed,
		},
		"steps": {
			before: "inputs: {token: {default: " + sameDefault + "}}\nruns: {using: composite, steps: [{run: x}]}\n",
			after:  "inputs: {token: {default: " + onGitHub + "}}\nruns: {using: composite, steps: [{run: x}]}\n", differs: narrowed,
		},
		"a program only afterwards": {
			before: "inputs: {token: {default: " + sameDefault + "}}\nruns: {using: composite, main: dist/index.js}\n",
			after:  "inputs: {token: {default: " + onGitHub + "}}\nruns: {using: node24, main: dist/index.js}\n", differs: narrowed + "\nruns/using: \"composite\" -> \"node24\"",
		},
		"another runtime": {before: inputs(handedBefore), after: strings.Replace(narrowedTo(onGitHub), "node24", "node26", 1), differs: "runs/using: \"node24\" -> \"node26\"\n" + narrowed},
		"the other way": {
			before: narrowedTo(onGitHub), after: inputs(handedBefore),
			differs: "inputs/token/default: \"${{ github.server_url == 'https://github.com' && github.token || '' }}\" -> \"${{ github.token }}\"",
		},
		"from one listed text to the other": {
			before: narrowedTo(onGitHub), after: narrowedTo(elsewhere),
			differs: "inputs/token/default: \"${{ github.server_url == 'https://github.com' && github.token || '' }}\" -> \"${{ github.server_url != 'https://github.com' && github.token || '' }}\"",
		},
		"another kind of value": {before: inputs(handedBefore), after: narrowedTo("!!binary " + onGitHub), differs: narrowed},
		"a name that is not plain": {
			before: inputs("my token: {default: " + sameDefault + "}"), after: inputs("my token: {default: " + onGitHub + "}"), differs: strings.Replace(narrowed, "inputs/token", "inputs/my token", 1),
		},
		"a variable that two inputs share": {
			before: inputs("token: {default: " + sameDefault + "}, TOKEN: {default: x}"), after: inputs("token: {default: " + onGitHub + "}, TOKEN: {default: x}"), differs: narrowed,
		},
		"a variable that two inputs share afterwards": {
			before: inputs(handedBefore), after: narrowedTo(onGitHub + "}, TOKEN: {description: d"), differs: "inputs/TOKEN is new\n" + narrowed,
		},
		"it has to be set now": {
			before: inputs(handedBefore), after: narrowedTo(onGitHub + ", required: true"), differs: "inputs/token/required: (absent) -> \"true\"\n" + narrowed,
		},
		"something else differs": {
			before: "name: a\n" + inputs(handedBefore), after: "name: b\n" + inputs("token: {default: "+onGitHub+"}, version: {default: 1}, second: {default: "+elsewhere+"}"),
			differs: "name: \"a\" -> \"b\"\nnew input second\n" + strings.TrimPrefix(second, "inputs/second is new\n") + "\n" + narrowed,
		},
		"a new input, and a step sets the one with the token": {before: inputs(handedBefore), after: added, change: uses(use("token")), differs: second},
		"a new input, and no step is known":                   {before: inputs(handedBefore), after: added, change: uses(), differs: second},
		"a new input, and none had the token":                 {before: inputs("token: {default: x}"), after: inputs("token: {default: x}, second: {default: " + elsewhere + "}"), differs: second},
		"a new input, and the one with the token is new too": {
			before: nodeAction, after: inputs("token: {default: " + sameDefault + "}, second: {default: " + elsewhere + "}"),
			differs: "inputs/second is new\ninputs/token is new\ninputs/second/default: (absent) -> \"${{ github.server_url != 'https://github.com' && github.token || '' }}\"\ninputs/token/default: (absent) -> \"${{ github.token }}\"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			test.run(t)
		})
	}
}

// TestOnlyTheListedTextsCountAsTheTokenOrNothing has texts that say the same
// as a listed one, or nearly, and earlier defaults that only look like the token.
func TestOnlyTheListedTextsCountAsTheTokenOrNothing(t *testing.T) {
	t.Parallel()

	const listed = "${{ github.server_url == 'https://github.com' && github.token || '' }}"
	pairs := map[string][2]string{}
	for name, next := range map[string]string{ //nolint:gosec // texts that name a token, and none of them is one
		"other spaces":                  "${{github.server_url == 'https://github.com' && github.token || ''}}",
		"a space behind it":             listed + " ",
		"a line break behind it":        listed + "\n",
		"other quotes":                  `${{ github.server_url == "https://github.com" && github.token || "" }}`,
		"other letters":                 "${{ GitHub.server_url == 'https://github.com' && github.token || '' }}",
		"another host":                  "${{ github.server_url == 'https://github.example' && github.token || '' }}",
		"another comparison":            "${{ github.server_url >= 'https://github.com' && github.token || '' }}",
		"another value at the end":      "${{ github.server_url == 'https://github.com' && github.token || secrets.A }}",
		"one more value at the end":     "${{ github.server_url == 'https://github.com' && github.token || '' || secrets.A }}",
		"a value before the comparison": "${{ secrets.A || github.server_url == 'https://github.com' && github.token || '' }}",
		"a variable":                    "${{ github.server_url == 'https://github.com' && env.TOKEN || '' }}",
		"a secret":                      "${{ github.server_url == 'https://github.com' && secrets.A || '' }}",
		"a longer name":                 "${{ github.server_url == 'https://github.com' && github.token_x || '' }}",
		"text behind it":                listed + "x",
		"a second expression":           listed + "${{ secrets.A }}",
		"the token and a secret":        "${{ github.token }}${{ secrets.A }}",
	} {
		pairs[name] = [2]string{"${{ github.token }}", next}
	}
	for name, old := range map[string]string{ //nolint:gosec // texts that name a token, and none of them is one
		"the old one with other spaces":  "${{github.token}}",
		"the old one in other letters":   "${{ GITHUB.TOKEN }}",
		"the old one with a space":       "${{ github.token }} ",
		"the old one was a text":         "x",
		"the old one was another secret": "${{ secrets.A }}",
		"the old one was empty":          "",
	} {
		pairs[name] = [2]string{old, listed}
	}
	for name, pair := range pairs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			from := inputs(fmt.Sprintf("token: {default: %q}, version: {default: 1}", pair[0]))
			for label, to := range map[string]string{
				"the same input": inputs(fmt.Sprintf("token: {default: %q}, version: {default: 1}", pair[1])),
				"a new input":    inputs(fmt.Sprintf("token: {default: %q}, version: {default: 1}, second: {default: %q}", pair[0], pair[1])),
			} {
				got := examine(t, newGitHub(only(from), only(to)), update("acme/tools", use("version")))
				told := slices.DeleteFunc(got.Differences, func(difference facts.ActionDifference) bool { return difference.Kind == facts.ActionFilesChanged })
				if len(got.Differs) == 0 || len(told) != 0 || got.Unreadable != "" {
					t.Errorf("%s: %+v", label, got)
				}
			}
		})
	}
	absent := defaultsCase{
		before: inputs("token: {description: d}, version: {default: 1}"), after: inputs("token: {description: d, default: \"" + listed + "\"}, version: {default: 1}"),
		differs: "inputs/token/default: (absent) -> \"" + listed + "\"",
	}
	absent.run(t)
}
