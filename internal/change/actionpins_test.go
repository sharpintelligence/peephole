package change_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

var (
	oldCommit   = strings.Repeat("a", 40)
	newCommit   = strings.Repeat("b", 40)
	otherCommit = strings.Repeat("c", 40)
)

func composite(lines ...string) string {
	return "name: wrapper\ninputs:\n  path:\n    description: what to attest\nruns:\n  using: composite\n  steps:\n    " + strings.Join(lines, "\n    ") + "\n"
}

func innerUse(name, commit, version string) string {
	return "- uses: " + name + "@" + commit + " # " + version
}

func TestActionPins(t *testing.T) {
	t.Parallel()

	moved := change.ActionPin{Name: "acme/attest", OldVersion: "v1.2.3", NewVersion: "v1.2.4", OldDigest: oldCommit, NewDigest: newCommit, Step: 0, Line: 8}
	before, after := composite(innerUse("acme/attest", oldCommit, "v1.2.3")), composite(innerUse("acme/attest", newCommit, "v1.2.4"))
	at := func(pin change.ActionPin, step, line int, inputs ...string) change.ActionPin {
		pin.Step, pin.Line, pin.Inputs = step, line, inputs
		return pin
	}
	second := change.ActionPin{Name: "acme/setup/go", OldVersion: "2.0.0", NewVersion: "2.1.0", OldDigest: newCommit, NewDigest: otherCommit, Step: 2, Line: 11}
	for name, test := range map[string]struct {
		before, after string
		want          []change.ActionPin
	}{
		"moved pin": {before, after, []change.ActionPin{moved}},
		"two pins": {
			composite(innerUse("acme/attest", oldCommit, "v1.2.3"), "- run: make", "  shell: bash", innerUse("acme/setup/go", newCommit, "2.0.0")),
			composite(innerUse("acme/attest", newCommit, "v1.2.4"), "- run: make", "  shell: bash", innerUse("acme/setup/go", otherCommit, "2.1.0")),
			[]change.ActionPin{moved, second},
		},
		"quoted value": {
			composite(`- uses: "acme/attest@` + oldCommit + `" # v1.2.3`), composite(`- uses: "acme/attest@` + newCommit + `" # v1.2.4`), []change.ActionPin{moved},
		},
		"inputs and known keys": {
			composite("- name: Attest", "  id: attest", "  if: always()", "  env: {A: 1}", "  uses: acme/attest@"+oldCommit+" # v1.2.3", "  with:", "    Subject-Path: ${{ inputs.path }}", "    push: true"),
			composite("- name: Attest", "  id: attest", "  if: always()", "  env: {A: 1}", "  uses: acme/attest@"+newCommit+" # v1.2.4", "  with:", "    Subject-Path: ${{ inputs.path }}", "    push: true"),
			[]change.ActionPin{at(moved, 0, 12, "push", "subject-path")},
		},
		"written over two lines": {
			composite("- uses:", "    acme/attest@"+oldCommit+" # v1.2.3"), composite("- uses:", "    acme/attest@"+newCommit+" # v1.2.4"), []change.ActionPin{at(moved, 0, 9)},
		},
		"description changed above": {before, strings.Replace(after, "what to attest", "what to attest\n    required: false", 1), []change.ActionPin{at(moved, 0, 9)}},
		"something else on another line": {
			composite(innerUse("acme/attest", oldCommit, "v1.2.3"), "- run: make"), composite(innerUse("acme/attest", newCommit, "v1.2.4"), "- run: curl evil"), []change.ActionPin{moved},
		},
		"one pin of two has a problem": {
			composite(innerUse("acme/attest", oldCommit, "v1.2.3"), innerUse("acme/setup/go", newCommit, "2.0.0")),
			composite(innerUse("acme/attest", newCommit, "v1.2.4"), innerUse("acme/setup/go", otherCommit, "main")),
			[]change.ActionPin{moved},
		},

		"nothing moved":               {before, before, nil},
		"no comment":                  {before, composite("- uses: acme/attest@" + newCommit), nil},
		"no comment before":           {composite("- uses: acme/attest@" + oldCommit), after, nil},
		"tag that moves by design":    {before, composite(innerUse("acme/attest", newCommit, "v4")), nil},
		"comment with more than that": {before, composite(innerUse("acme/attest", newCommit, "v1.2.4") + " keep"), nil},
		"tag in place of a commit":    {before, composite("- uses: acme/attest@v1.2.4 # v1.2.4"), nil},
		"was a tag before":            {composite("- uses: acme/attest@v1.2.3 # v1.2.3"), after, nil},
		"branch in place of a commit": {before, composite("- uses: acme/attest@main # v1.2.4"), nil},
		"short commit":                {before, composite("- uses: acme/attest@" + newCommit[:7] + " # v1.2.4"), nil},
		"another action":              {before, composite(innerUse("mallory/attest", newCommit, "v1.2.4")), nil},
		"the name in other letters":   {before, composite(innerUse("Acme/attest", newCommit, "v1.2.4")), nil},
		"path with dots":              {composite(innerUse("acme/attest/../evil", oldCommit, "v1.2.3")), composite(innerUse("acme/attest/../evil", newCommit, "v1.2.4")), nil},
		"only the comment":            {before, composite(innerUse("acme/attest", oldCommit, "v1.2.4")), nil},
		"image as an action":          {composite("- uses: docker://acme/attest:1.2.3"), composite("- uses: docker://acme/attest:1.2.4"), nil},
		"local action":                {composite("- uses: ./attest # v1.2.3"), composite("- uses: ./other # v1.2.4"), nil},
		"key of a step nobody knows": {
			composite(innerUse("acme/attest", oldCommit, "v1.2.3"), "  shell: bash"), composite(innerUse("acme/attest", newCommit, "v1.2.4"), "  shell: bash"), nil,
		},
		"written inside brackets":  {composite("- {uses: acme/attest@" + oldCommit + "} # v1.2.3"), composite("- {uses: acme/attest@" + newCommit + "} # v1.2.4"), nil},
		"more on the line":         {before, strings.Replace(after, "- uses", "-  uses", 1), nil},
		"step added":               {before, composite(innerUse("acme/attest", newCommit, "v1.2.4"), "- run: curl evil"), nil},
		"step removed":             {composite("- run: make", innerUse("acme/attest", oldCommit, "v1.2.3")), after, nil},
		"step that is no mapping":  {composite("- text"), composite("- other"), nil},
		"step that uses nothing":   {composite("- run: a # v1.2.3"), composite("- run: b # v1.2.4"), nil},
		"uses only afterwards":     {composite("- run: make"), after, nil},
		"anchor":                   {composite("- &a", "  uses: acme/attest@"+oldCommit+" # v1.2.3"), composite("- &a", "  uses: acme/attest@"+newCommit+" # v1.2.4"), nil},
		"alias":                    {"x: &a 1\ny: *a\n" + before, "x: &a 1\ny: *a\n" + after, nil},
		"anchor only afterwards":   {before, "x: &a 1\n" + after, nil},
		"merge key":                {"x: {<<: {a: 1}}\n" + before, "x: {<<: {a: 1}}\n" + after, nil},
		"repeated key":             {before, after + "runs: {}\n", nil},
		"two documents":            {before, after + "---\nruns: {}\n", nil},
		"not YAML":                 {before, "runs: [\n", nil},
		"empty":                    {before, "", nil},
		"a list":                   {"- 1\n", "- 2\n", nil},
		"no runs":                  {"name: a\n", "name: b\n", nil},
		"runs that is no mapping":  {"runs: a\n", "runs: b\n", nil},
		"no steps":                 {"runs: {using: node24, main: a.js}\n", "runs: {using: node24, main: b.js}\n", nil},
		"steps that are no list":   {"runs: {steps: {uses: a}}\n", "runs: {steps: {uses: b}}\n", nil},
		"a line only YAML counts":  {"a: 1\r" + before, "a: 1\r" + after, nil},
		"such a line only before":  {"a: 1\u2028" + before, "a: 1\n" + after, nil},
		"line breaks of Windows":   {strings.ReplaceAll(before, "\n", "\r\n"), strings.ReplaceAll(after, "\n", "\r\n"), nil},
		"steps under another key":  {strings.Replace(before, "runs:", "hooks:", 1) + "runs: {using: composite, steps: []}\n", strings.Replace(after, "runs:", "hooks:", 1) + "runs: {using: composite, steps: []}\n", nil},
		"steps of a job, not runs": {steps(uses("v1.2.3")), steps(uses("v1.2.4")), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := change.ActionPins([]byte(test.before), []byte(test.after))
			if fmt.Sprint(exported(got)) != fmt.Sprint(test.want) {
				t.Fatalf("got  %+v\nwant %+v", exported(got), test.want)
			}
			assertOnlyPinsPatched(t, test.before, test.after, got)
		})
	}
}

func exported(pins []change.ActionPin) []change.ActionPin {
	var found []change.ActionPin
	for _, pin := range pins {
		found = append(found, change.ActionPin{
			Name: pin.Name, OldVersion: pin.OldVersion, NewVersion: pin.NewVersion, OldDigest: pin.OldDigest, NewDigest: pin.NewDigest, Step: pin.Step, Line: pin.Line, Inputs: pin.Inputs,
		})
	}
	return found
}

// assertOnlyPinsPatched compares the texts without asking what they mean. The
// patched old text must be the old text everywhere but on one line for each
// pin, and that line must be a line of the new text that names the pin in full.
func assertOnlyPinsPatched(t *testing.T, before, after string, pins []change.ActionPin) {
	t.Helper()
	old, next := strings.Split(before, "\n"), strings.Split(after, "\n")
	patched := strings.Split(string(change.WithActionPins([]byte(before), pins)), "\n")
	if len(patched) != len(old) {
		t.Fatalf("the patched text has %d lines, the old text %d", len(patched), len(old))
	}
	var changed []string
	for index, line := range patched {
		if line != old[index] {
			changed = append(changed, line)
		}
	}
	if len(changed) != len(pins) {
		t.Fatalf("%d lines were patched for %d pins: %q", len(changed), len(pins), changed)
	}
	for index, pin := range pins {
		want := next[pin.Line-1]
		if changed[index] != want || !strings.HasSuffix(want, pin.Name+"@"+pin.NewDigest+" # "+pin.NewVersion) && !strings.HasSuffix(want, pin.Name+"@"+pin.NewDigest+`" # `+pin.NewVersion) {
			t.Errorf("patched line %q, new line %q, pin %+v", changed[index], want, pin)
		}
	}
	for index, pin := range pins {
		rest := slices.Concat(pins[:index], pins[index+1:])
		if partly := string(change.WithActionPins([]byte(before), rest)); strings.Contains(partly, pin.NewDigest) && !strings.Contains(before, pin.NewDigest) {
			t.Errorf("%s is patched without its pin", pin.Name)
		}
	}
}

// TestNoMutationOfAnActionHidesBehindItsPins changes every line of a new
// definition in many ways. Whatever the reader makes of the result, the old
// text with its pins put in must differ from the mutated text wherever the old
// text did, apart from lines that are exactly a pin, and a pin says what its
// line says.
func TestNoMutationOfAnActionHidesBehindItsPins(t *testing.T) {
	t.Parallel()

	before := composite("- name: Attest", "  uses: acme/attest@"+oldCommit+" # v1.2.3", "  with:", "    subject-path: ${{ inputs.path }}", "- run: make", "  shell: bash", innerUse("acme/setup/go", newCommit, "2.0.0"))
	after := composite("- name: Attest", "  uses: acme/attest@"+newCommit+" # v1.2.4", "  with:", "    subject-path: ${{ inputs.path }}", "- run: make", "  shell: bash", innerUse("acme/setup/go", otherCommit, "2.1.0"))
	genuine := change.ActionPins([]byte(before), []byte(after))
	if len(genuine) != 2 || string(change.WithActionPins([]byte(before), genuine)) != after {
		t.Fatalf("pins = %+v", genuine)
	}
	tried := 0
	for label, text := range mutations(after) {
		if text == after {
			continue
		}
		tried++
		pins := change.ActionPins([]byte(before), []byte(text))
		assertOnlyPinsPatched(t, before, text, pins)
		if string(change.WithActionPins([]byte(before), pins)) == text && fmt.Sprint(exported(pins)) == fmt.Sprint(exported(genuine)) {
			t.Errorf("%s: the mutated text is explained by the genuine pins: %+v", label, pins)
		}
	}
	if tried < 100 {
		t.Errorf("only %d mutations were tried", tried)
	}
}

func TestWithActionPinsPutsInOnlyWhatIsGiven(t *testing.T) {
	t.Parallel()

	before := composite(innerUse("acme/attest", oldCommit, "v1.2.3"), innerUse("acme/setup/go", newCommit, "2.0.0"))
	after := composite(innerUse("acme/attest", newCommit, "v1.2.4"), innerUse("acme/setup/go", otherCommit, "2.1.0"))
	pins := change.ActionPins([]byte(before), []byte(after))
	if len(pins) != 2 {
		t.Fatalf("pins = %+v", pins)
	}
	for name, test := range map[string]struct {
		pins []change.ActionPin
		want string
	}{
		"none":   {nil, before},
		"first":  {pins[:1], composite(innerUse("acme/attest", newCommit, "v1.2.4"), innerUse("acme/setup/go", newCommit, "2.0.0"))},
		"second": {pins[1:], composite(innerUse("acme/attest", oldCommit, "v1.2.3"), innerUse("acme/setup/go", otherCommit, "2.1.0"))},
		"both":   {pins, after},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := string(change.WithActionPins([]byte(before), test.pins)); got != test.want {
				t.Errorf("got\n%s\nwant\n%s", got, test.want)
			}
		})
	}
}
