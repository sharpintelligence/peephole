package miselock_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
)

var (
	quill  = miselocktest.Tool{Name: "quill", Repository: "acme-example/quill", Version: "1.2.3", Attested: true}
	anvil  = miselocktest.Tool{Name: "anvil", Repository: "acme-example/anvil", Version: "0.9.1"}
	needle = miselocktest.Tool{Name: "needle-lint", Repository: "acme-example/needle", Version: "2026.5.0"}
	listed = []string{"quill", "anvil"}
)

func filesOf(tools ...miselocktest.Tool) miselock.Files {
	return miselock.Files{Config: []byte(miselocktest.Config(tools...)), Lock: []byte(miselocktest.Lock(tools...))}
}

func problemsOf(result miselock.Result) string {
	var lines []string
	for _, problem := range result.Problems {
		lines = append(lines, problem.File+": "+problem.Text)
	}
	return strings.Join(lines, "\n")
}

func sourced(tool miselocktest.Tool) miselocktest.Tool {
	tool.Sourced = true
	return tool
}

func TestToolsThatMove(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, after []miselocktest.Tool
		want          []string
	}{
		"one":                           {[]miselocktest.Tool{anvil, needle, quill}, []miselocktest.Tool{anvil, needle, quill.At("1.2.4")}, []string{"quill 1.2.3 1.2.4"}},
		"two":                           {[]miselocktest.Tool{anvil, needle, quill}, []miselocktest.Tool{anvil.At("0.10.0"), needle, quill.At("2.0.0")}, []string{"anvil 0.9.1 0.10.0", "quill 1.2.3 2.0.0"}},
		"to a lower version":            {[]miselocktest.Tool{quill}, []miselocktest.Tool{quill.At("1.2.2")}, []string{"quill 1.2.3 1.2.2"}},
		"gains the origin of checksums": {[]miselocktest.Tool{anvil, needle}, []miselocktest.Tool{sourced(anvil).At("0.9.2"), needle}, []string{"anvil 0.9.1 0.9.2"}},
		"keeps the origin of checksums": {[]miselocktest.Tool{sourced(anvil), needle}, []miselocktest.Tool{sourced(anvil).At("0.9.2"), needle}, []string{"anvil 0.9.1 0.9.2"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := filesOf(test.before...), filesOf(test.after...)
			result := miselock.Compare(before, after, listed)
			var got []string
			for _, moved := range result.Moved {
				got = append(got, strings.Join([]string{moved.Name, moved.OldVersion, moved.NewVersion}, " "))
				tool := test.after[slices.IndexFunc(test.after, func(tool miselocktest.Tool) bool { return tool.Name == moved.Name })]
				if want := artifactsOf(tool); !slices.Equal(moved.Artifacts, want) {
					t.Errorf("artifacts = %+v\nwant %+v", moved.Artifacts, want)
				}
			}
			if problems := problemsOf(result); problems != "" || !slices.Equal(got, test.want) {
				t.Errorf("moved %q, want %q, problems %s", got, test.want, problems)
			}
			mustAgree(t, before, after, result)
		})
	}
}

func artifactsOf(tool miselocktest.Tool) []facts.LockedArtifact {
	var artifacts []facts.LockedArtifact
	for _, platform := range miselocktest.Platforms() {
		asset := tool.Asset(platform)
		artifacts = append(artifacts, facts.LockedArtifact{Platform: platform, URL: asset.URL, APIURL: asset.APIURL, Checksum: asset.Digest})
	}
	return artifacts
}

// TestWhatMayStandInMiseToml changes the two texts of mise.toml in the same way
// around the line that moves, or that line itself.
func TestWhatMayStandInMiseToml(t *testing.T) {
	t.Parallel()

	const (
		form   = "only the version of a tool may differ, written as three numbers in double quotes"
		placed = "is read only in the table [tools] at the start of the file"
	)
	replaced := func(pairs ...string) func(string) string { return strings.NewReplacer(pairs...).Replace }
	for name, test := range map[string]struct {
		old, next func(string) string
		problem   string
	}{
		"comments and empty lines above": {replaced("[tools]", "# tools of ours\n\n[tools]\n# pinned"), nil, ""},
		"another table below":            {replaced("[tool_alias]", "[env]\nMODE = \"local\"\n\n[tool_alias]"), nil, ""},
		"a table above":                  {replaced("[tools]", "[env]\nMODE = \"local\"\n\n[tools]"), nil, placed},
		"a setting above":                {replaced("[tools]", "min_version = \"2026.1.0\"\n\n[tools]"), nil, placed},
		"no table of tools":              {replaced("[tools]\n", ""), nil, placed},
		"another table":                  {replaced("[tools]", "[tasks]"), nil, placed},
		"two tables of tools above":      {replaced("anvil =", "[tools]\nanvil ="), nil, placed},
		"a tool with options above":      {replaced("anvil = \"0.9.1\"", "anvil = {version = \"0.9.1\"}"), nil, placed},
		"a list of versions above":       {replaced("anvil = \"0.9.1\"", "anvil = [\n\"0.9.1\",\n]"), nil, placed},
		"inside a text of several lines": {replaced("anvil = \"0.9.1\"", "anvil = \"\"\"\n0.9.1"), nil, placed},
		"an escape above":                {replaced("anvil = \"0.9.1\"", "anvil = \"0.9\\u002e1\""), nil, placed},
		"a carriage return in a comment": {replaced("[tools]", "[tools]\n# x\rquill = \"1\""), nil, placed},
		"a header with spaces":           {replaced("[tools]", "[ tools ]"), nil, placed},
		"nothing differs":                {nil, replaced("1.2.4", "1.2.3"), "no version of a tool differs"},
		"another tool on the line":       {nil, replaced("quill = \"1.2.4\"", "quilt = \"1.2.4\""), form},
		"a comment is added":             {nil, replaced("\"1.2.4\"", "\"1.2.4\" # now"), form},
		"a comment is there":             {replaced("\"1.2.3\"", "\"1.2.3\" # now", "\"1.2.4\"", "\"1.2.4\" # now"), nil, form},
		"other spaces":                   {nil, replaced("quill = ", "quill  = "), form},
		"single quotes":                  {nil, replaced("\"1.2.4\"", "'1.2.4'"), form},
		"a v":                            {nil, replaced("\"1.2.4\"", "\"v1.2.4\""), form},
		"two numbers":                    {nil, replaced("\"1.2.4\"", "\"1.3\""), form},
		"a suffix":                       {nil, replaced("\"1.2.4\"", "\"1.2.4-rc.1\""), form},
		"a zero in front":                {nil, replaced("\"1.2.4\"", "\"1.02.4\""), form},
		"a word":                         {nil, replaced("\"1.2.4\"", "\"latest\""), form},
		"a backend in front":             {replaced("quill = \"", "\"github:acme-example/quill\" = \""), nil, form},
		"another line":                   {nil, replaced("github:acme-example/anvil", "github:mallory/anvil"), form},
		"one more line":                  {nil, replaced("[tools]", "[tools]\nnew = \"1.0.0\""), "lines were added or removed"},
		"not text":                       {nil, replaced("quill", "quill\xff"), "it is not text"},
		"a zero byte":                    {nil, replaced("[tools]", "#\x00\n[tools]"), "it is not text"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := filesOf(anvil, quill), filesOf(anvil, quill.At("1.2.4"))
			if test.old != nil {
				before.Config, after.Config = []byte(test.old(string(before.Config))), []byte(test.old(string(after.Config)))
			}
			if test.next != nil {
				after.Config = []byte(test.next(string(after.Config)))
			}
			result := miselock.Compare(before, after, listed)
			if problems := problemsOf(result); (problems == "") != (test.problem == "") || !strings.Contains(problems, test.problem) || (len(result.Moved) == 1) != (test.problem == "") {
				t.Errorf("moved %v, problems %q, want %q", result.Moved, problems, test.problem)
			}
			if test.problem == "" {
				mustAgree(t, before, after, result)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()

	var before, after []miselocktest.Tool
	var names []string
	for number := range miselock.MaxMoved + 1 {
		tool := miselocktest.Tool{Name: fmt.Sprintf("tool%d", number), Repository: "acme-example/many", Version: "1.0.0"}
		before, after, names = append(before, tool), append(after, tool.At("1.0.1")), append(names, tool.Name)
	}
	if got := problemsOf(miselock.Compare(filesOf(before...), filesOf(after...), names)); got != "mise.toml: 11 tools move, more than the 10 that are compared" {
		t.Errorf("too many tools: %s", got)
	}
	if got := problemsOf(miselock.Compare(filesOf(before...), filesOf(after...), nil)); strings.Count(got, "mise_tools of the policy does not say which repository releases tool") != 10 {
		t.Errorf("the problems are not limited, or do not name the list: %s", got)
	}
	large := filesOf(quill)
	large.Lock = append(large.Lock, make([]byte, miselock.MaxBytes)...)
	if got := problemsOf(miselock.Compare(large, filesOf(quill.At("1.2.4")), listed)); got != "mise.lock: it is larger than 1048576 bytes" {
		t.Errorf("a large file: %s", got)
	}
}

func TestNamesThatAreRead(t *testing.T) {
	t.Parallel()

	for file, want := range map[string]bool{"mise.toml": true, "tools/mise.lock": true, ".mise.toml": false, "mise.local.toml": false, "mise.toml/x": false, "Mise.toml": false} {
		if miselock.Reads(file) != want {
			t.Errorf("%s is read: %t", file, !want)
		}
	}
	for name, want := range map[string]bool{"quill": true, "needle-lint": true, "7zip": true, "": false, "Quill": false, "npm:quill": false, "quill*": false, strings.Repeat("q", 65): false} {
		if miselock.ValidName(name) != want {
			t.Errorf("%q is a name: %t", name, !want)
		}
	}
}

// TestNothingButTheRecordedValuesMayDiffer changes every line of the new files
// in turn. What is accepted all the same has the change in what it records.
func TestNothingButTheRecordedValuesMayDiffer(t *testing.T) {
	t.Parallel()

	before, after := filesOf(anvil, quill, needle), filesOf(anvil, quill.At("1.2.4"), needle)
	want := miselock.Compare(before, after, listed)
	if len(want.Moved) != 1 {
		t.Fatalf("problems = %s", problemsOf(want))
	}
	changes := map[string]func(string) string{
		"gone":     nil,
		"twice":    func(line string) string { return line + "\n" + line },
		"longer":   func(line string) string { return line + " " },
		"a digit":  strings.NewReplacer("1", "2", "3", "4", "5", "6").Replace,
		"a letter": strings.NewReplacer("a", "b", "s", "t").Replace,
	}
	accepted := 0
	for _, file := range []string{facts.MiseConfig, facts.MiseLock} {
		content := after.Lock
		if file == facts.MiseConfig {
			content = after.Config
		}
		lines := strings.Split(string(content), "\n")
		for index, line := range lines {
			for name, change := range changes {
				changed := slices.Clone(lines)
				if change == nil {
					changed = slices.Delete(changed, index, index+1)
				} else if changed[index] = change(line); changed[index] == line {
					continue
				}
				other := after
				if text := []byte(strings.Join(changed, "\n")); file == facts.MiseConfig {
					other.Config = text
				} else {
					other.Lock = text
				}
				result := miselock.Compare(before, other, listed)
				if len(result.Problems) > 0 && len(result.Moved) == 0 {
					continue
				}
				accepted++
				isValue := strings.HasPrefix(line, "checksum = ") || strings.HasPrefix(line, "url_api = ")
				if !isValue || slices.Equal(result.Moved[0].Artifacts, want.Moved[0].Artifacts) {
					t.Errorf("%s, line %d (%s) %s is accepted and not recorded", file, index+1, line, name)
				}
			}
		}
	}
	if accepted == 0 {
		t.Error("no change of a value was accepted, so nothing was tried")
	}
}
