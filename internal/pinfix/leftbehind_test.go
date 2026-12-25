package pinfix

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const versionPatch = "@@ -1 +1 @@\n-GRYPE_VERSION: 0.122.1\n+GRYPE_VERSION: 0.124.0"

func TestLeftBehindReadsAFileByItsName(t *testing.T) {
	t.Parallel()
	dockerfileBase, dockerfileBot := recorded(t, "grype-0.124.0/base.txt"), recorded(t, "grype-0.124.0/bot.txt")
	roleBase, roleBot := recorded(t, "lego-5.6.0/base.yml"), recorded(t, "lego-5.6.0/bot.yml")
	workflowBase, workflowBot := recorded(t, "grype-0.124.0/workflow-base.yml"), recorded(t, "grype-0.124.0/workflow-bot.yml")
	otherFile, otherVersion := grypeRule(), grypeRule()
	otherFile.File, otherVersion.Version = "other.yml", "env.SYFT_VERSION"
	for name, test := range map[string]struct {
		file, patch   string
		before, after []byte
		rules         []Rule
		variable      string
		lines         []int
	}{
		"a Dockerfile":                           {"build/Dockerfile", "", dockerfileBase, dockerfileBot, nil, "GRYPE_VERSION", []int{57, 63}},
		"a Dockerfile with rules for YAML":       {"Dockerfile", "", dockerfileBase, dockerfileBot, []Rule{grypeRule()}, "GRYPE_VERSION", []int{57, 63}},
		"YAML paired by its mapping":             {legoDefaults, legoPatch, roleBase, roleBot, nil, "lego_version", []int{8, 11}},
		"YAML with a rule for another file":      {legoDefaults, legoPatch, roleBase, roleBot, []Rule{otherFile}, "lego_version", []int{8, 11}},
		"YAML whose patch adds no version":       {legoDefaults, "@@ -1 +1 @@\n-lego_version: 1\n+lego_port: 2", roleBase, roleBot, nil, "", nil},
		"YAML without a patch":                   {legoDefaults, "", roleBase, roleBot, nil, "", nil},
		"a workflow without a rule":              {scanWorkflow, versionPatch, workflowBase, workflowBot, nil, "", nil},
		"a workflow with its rule":               {scanWorkflow, versionPatch, workflowBase, workflowBot, []Rule{otherFile, grypeRule()}, "GRYPE_VERSION", []int{7, 8}},
		"a workflow with a rule for another key": {scanWorkflow, versionPatch, workflowBase, workflowBot, []Rule{otherVersion}, "", nil},
		"a file of another kind":                 {"versions.txt", versionPatch, dockerfileBase, dockerfileBot, nil, "", nil},
		"a Dockerfile that did not change":       {"Dockerfile", "", dockerfileBase, dockerfileBase, nil, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := LeftBehind(test.file, test.patch, test.before, test.after, test.rules)
			if err != nil {
				t.Fatal(err)
			}
			if test.variable == "" {
				if found != nil {
					t.Fatalf("found %+v", found)
				}
				return
			}
			var lines []int
			for _, pin := range found[0].Pins {
				lines = append(lines, pin.Line)
			}
			if len(found) != 1 || found[0].Path != test.file || found[0].Variable != test.variable || !reflect.DeepEqual(lines, test.lines) {
				t.Fatalf("found %+v", found)
			}
		})
	}
}

func TestLeftBehindReportsWhatItCannotPlace(t *testing.T) {
	t.Parallel()
	before := "ARG TOOL_VERSION=1\nARG TOOL_VERSION=1\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/acme/tool/releases/download/v${TOOL_VERSION}/tool /tool\n"
	after := strings.Replace(before, "=1", "=2", 1)
	if found, err := LeftBehind("Dockerfile", "", []byte(before), []byte(after), nil); !errors.Is(err, ErrUnplaced) || found != nil {
		t.Fatalf("found %+v, %v", found, err)
	}
}

func TestLeftBehindReadsNoFileOverTheLimit(t *testing.T) {
	t.Parallel()
	const limit = 256 << 10
	dockerfile := func(version string) string {
		return "ARG TOOL_VERSION=" + version + "\nADD --checksum=sha256:" + oldAMD64 + " https://github.com/acme/tool/releases/download/v$TOOL_VERSION/tool /tool\n"
	}
	role := func(version string) string {
		return "tool_version: " + version + "\ntool_url: https://github.com/acme/tool/releases/download/v{{ tool_version }}/tool\ntool_sha256: " + oldAMD64 + "\n"
	}
	padding := func(text string, size int) string { return "#" + strings.Repeat("x", size-len(text)-1) }
	for file, test := range map[string]struct {
		text  func(string) string
		other string
	}{
		"Dockerfile": {text: dockerfile, other: "RUN true "},
		"role.yml":   {text: role, other: "version: "},
	} {
		one, two, ten := test.text("1"), test.text("2"), test.text("10")
		full, over := padding(two, limit), padding(two, limit+1)
		rule := []Rule{{File: file, Version: "version"}}
		for name, test := range map[string]struct {
			before, after string
			rules         []Rule
			found         int
			err           error
		}{
			"as large as is read":                       {before: one + full, after: two + full, found: 1},
			"larger than is read":                       {before: one + over, after: two + over, err: ErrTooLarge},
			"larger than is read before":                {before: ten + full, after: two + full, err: ErrTooLarge},
			"larger than is read after":                 {before: two + full, after: ten + full, err: ErrTooLarge},
			"larger than is read, with new lines":       {before: one + over, after: two + over + "\n"},
			"larger than is read, unchanged":            {before: one + over, after: one + over},
			"larger than is read, another line changed": {before: test.other + "1\n" + one + over, after: test.other + "2\n" + two + over},
			"larger than is read, no version changed":   {before: test.other + "1\n" + one + over, after: test.other + "2\n" + one + over},
			"larger than is read, with a rule":          {before: one + over, after: two + over, rules: rule, err: ErrTooLarge},
		} {
			t.Run(file+" "+name, func(t *testing.T) {
				t.Parallel()
				found, err := LeftBehind(file, "+version", []byte(test.before), []byte(test.after), test.rules)
				if len(found) != test.found || !errors.Is(err, test.err) {
					t.Fatalf("found %d, %v", len(found), err)
				}
			})
		}
	}
}

func TestLeftBehindRefusesALargeFileWhoseRuleNamesAnyKey(t *testing.T) {
	t.Parallel()
	padding := "#" + strings.Repeat("x", maxFileBytes)
	before, after := []byte("version: 1\n"+padding), []byte("version: 2\n"+padding)
	for file, want := range map[string]error{"role.yml": ErrTooLarge, "other.yml": nil} {
		if found, err := LeftBehind("role.yml", "+version", before, after, []Rule{{File: file, Version: "version"}}); len(found) != 0 || !errors.Is(err, want) {
			t.Errorf("a rule for %s: found %+v, %v", file, found, err)
		}
	}
}

func TestRulesForARepositoryWhateverItsCase(t *testing.T) {
	t.Parallel()
	first, second := grypeRule(), grypeRule()
	second.Version = "env.SYFT_VERSION"
	rules := map[string][]Rule{"acme/shop": {first}, "Acme/Shop": {second}, "acme/other": {first}}
	if found := RulesFor(rules, "ACME/shop"); !reflect.DeepEqual(found, []Rule{second, first}) {
		t.Errorf("found %+v", found)
	}
	if found := RulesFor(rules, "acme/sho"); found != nil {
		t.Errorf("found %+v", found)
	}
	if found := RulesFor(nil, "acme/shop"); found != nil {
		t.Errorf("found %+v", found)
	}
}

func TestLeftBehindReadsAnyTextWithoutFailing(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 1<<20)
	deep := strings.Repeat("[", 20000)
	sum := "tool_sha256: " + oldAMD64 + "\n"
	for name, test := range map[string]struct{ before, after string }{
		"nothing before":                   {"", "tool_version: 2\n"},
		"nothing after":                    {"tool_version: 1\n", ""},
		"nothing at all":                   {"", ""},
		"only a line break":                {"\n", "\r"},
		"an empty document":                {"---\n", "...\n"},
		"empty documents":                  {"---\n---\n1\n", "---\n---\n2\n"},
		"several documents":                {"tool_version: 1\n---\ntool_version: 1\n" + sum, "tool_version: 2\n---\ntool_version: 1\n" + sum},
		"a document that is a list":        {"- tool_version: 1\n", "- tool_version: 2\n"},
		"a document that is one value":     {"1\n", "2\n"},
		"a very long value":                {"tool_version: 1\n", "tool_version: " + long + "\n"},
		"a very long key":                  {long + "_version: 1\n", long + "_version: 2\n"},
		"a very long address":              {"tool_version: 1\ntool_url: " + long + "{{ tool_version }}\n" + sum, "tool_version: 2\ntool_url: " + long + "{{ tool_version }}\n" + sum},
		"deep nesting":                     {"tool_version: 1\nlist: " + deep + "\n", "tool_version: 2\nlist: " + deep + "\n"},
		"text that is not YAML":            {"tool_version: 1\n\t{", "tool_version: 2\n\t{"},
		"bytes that are not text":          {"tool_version: 1\n\xff\xfe\x00", "tool_version: 2\n\xff\xfe\x00"},
		"a key that is a mapping":          {"? {tool_version: 1}\n: 1\n", "? {tool_version: 2}\n: 1\n"},
		"an alias for the version":         {"a: &v 1\ntool_version: *v\n", "a: &v 2\ntool_version: *v\n"},
		"a merge key":                      {"base: &b {tool_version: 1}\nrole:\n  <<: *b\n  tool_version: 1\n", "base: &b {tool_version: 1}\nrole:\n  <<: *b\n  tool_version: 2\n"},
		"an alias that names itself":       {"a: &a [*a]\ntool_version: 1\n", "a: &a [*a]\ntool_version: 2\n"},
		"characters wider than one byte":   {"tool_version: 1 # é\n", "tool_version: 2 # é\n"},
		"a carriage return as line break":  {"tool_version: 1\rtool_sha256: " + oldAMD64 + "\r", "tool_version: 2\rtool_sha256: " + oldAMD64 + "\r"},
		"a checksum on a line of its own":  {"tool_version: 1\ntool_url: x{{ tool_version }}\ntool_sha256:\n  " + oldAMD64 + "\n", "tool_version: 2\ntool_url: x{{ tool_version }}\ntool_sha256:\n  " + oldAMD64 + "\n"},
		"an argument without a value":      {"ARG TOOL_VERSION=\nADD --checksum=sha256:" + oldAMD64 + " https://${TOOL_VERSION} /x\n", "ARG TOOL_VERSION=2\nADD --checksum=sha256:" + oldAMD64 + " https://${TOOL_VERSION} /x\n"},
		"an address of nothing but a name": {"ARG A=1\nADD --checksum=sha256:" + oldAMD64 + " https://$A$B${C} /x\n", "ARG A=2\nADD --checksum=sha256:" + oldAMD64 + " https://$A$B${C} /x\n"},
		"a very long argument":             {"ARG A=1\n", "ARG A=" + long + "\n"},
	} {
		rule := Rule{Version: "tool_version", Checksums: map[string]string{"tool_sha256": "https://github.com/acme/tool/releases/download/v{version}/tool", "list.0.1": "https://github.com/acme/tool/releases/download/v{version}/other"}}
		for _, file := range []string{"Dockerfile", "role.yml", ".github/workflows/build.yaml"} {
			for _, rules := range [][]Rule{nil, {rule}} {
				t.Run(fmt.Sprintf("%s in %s with %d rules", name, file, len(rules)), func(t *testing.T) {
					t.Parallel()
					for index := range rules {
						rules[index].File = file
					}
					found, err := LeftBehind(file, "+tool_version", []byte(test.before), []byte(test.after), rules)
					for _, stale := range found {
						if err != nil || stale.Path != file || stale.Variable == "" || len(stale.Pins) == 0 {
							t.Errorf("found %+v, %v", stale, err)
						}
					}
				})
			}
		}
	}
}

func TestLeftBehindIsBoundedByTheFile(t *testing.T) {
	t.Parallel()
	add := func(address string) string {
		return "ADD --checksum=sha256:" + oldAMD64 + " https://github.com/acme/tool/releases/download/" + address + " /tool\n"
	}
	repeat := func(count int, line func(int) string) string {
		var text strings.Builder
		for index := range count {
			text.WriteString(line(index))
		}
		return text.String()
	}
	argument := func(index int) string { return fmt.Sprintf("ARG TOOL%d_VERSION=1\n", index) }
	download := func(index int) string { return add(fmt.Sprintf("v${TOOL%d_VERSION}/tool", index)) }
	key := func(index int) string {
		return fmt.Sprintf("tool%d_version: 1\ntool%d_url: https://github.com/acme/tool/releases/download/v{{ tool%d_version }}/tool\ntool%d_sha256: %s\n", index, index, index, index, oldAMD64)
	}
	stages := "ARG TOOL_VERSION=1\nFROM a\nARG TOOL_VERSION=1\nFROM b\nARG TOOL_VERSION=1\n" + add("v${TOOL_VERSION}/tool")
	repeated := repeat(1200, func(int) string { return "ARG TOOL_VERSION=1\n" }) + repeat(1200, func(index int) string { return add(fmt.Sprintf("v$TOOL_VERSION/tool-%d", index)) })
	both := "ARG A_VERSION=1\nARG B_VERSION=1\n" + add("v$A_VERSION/$B_VERSION/${A_VERSION}") + add("v$B_VERSION/tool")
	swollen := "ARG TOOL_VERSION=1\n" + add(strings.Repeat("$TOOL_VERSION", 2000))
	exact := "ARG TOOL_VERSION=1\n" + add(strings.Repeat("$TOOL_VERSION", 2))
	role := "tool_version: 1\ntool_url: https://github.com/acme/tool/releases/download/" + strings.Repeat("{{ tool_version }}", 2000) + "\ntool_sha256: " + oldAMD64 + "\n"
	moveAll := func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, "VERSION=1\n", "VERSION=2\n"), "version: 1\n", "version: 2\n")
	}
	grow := func(length int) func(string) string {
		return func(text string) string {
			return strings.ReplaceAll(moveAll(text), "=2\n", "="+strings.Repeat("9", length)+"\n")
		}
	}
	const addressBefore = len("https://github.com/acme/tool/releases/download/") + 2*len("$TOOL_VERSION")
	for name, test := range map[string]struct {
		file, before string
		move         func(string) string
		pins         []int
		unplaced     bool
	}{
		"an argument declared in three stages": {file: "Dockerfile", before: stages, move: moveAll, pins: []int{1}},
		"many repeated arguments and lines":    {file: "Dockerfile", before: repeated, move: moveAll, pins: []int{1200}},
		"a line that names two arguments":      {file: "Dockerfile", before: both, move: moveAll, pins: []int{1, 2}},
		"as many arguments as are read":        {file: "Dockerfile", before: repeat(25, argument) + repeat(25, download), move: moveAll, pins: slices.Repeat([]int{1}, 25)},
		"more arguments than are read":         {file: "Dockerfile", before: repeat(26, argument) + repeat(26, download), move: moveAll, unplaced: true},
		"as many keys as are read":             {file: "role.yml", before: repeat(25, key), move: moveAll, pins: slices.Repeat([]int{1}, 25)},
		"more keys than are read":              {file: "role.yml", before: repeat(26, key), move: moveAll, unplaced: true},
		"an address as long as is read":        {file: "Dockerfile", before: exact, move: grow((4096 - addressBefore) / 2), pins: []int{1}},
		"an address longer than is read":       {file: "Dockerfile", before: exact, move: grow((4096-addressBefore)/2 + 1), unplaced: true},
		"an argument that swells its address":  {file: "Dockerfile", before: swollen, move: grow(1 << 16), unplaced: true},
		"a key that swells its address": {file: "role.yml", before: role, move: func(text string) string {
			return strings.Replace(text, ": 1\n", ": "+strings.Repeat("9", 1<<16)+"\n", 1)
		}, unplaced: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := LeftBehind(test.file, "+version", []byte(test.before), []byte(test.move(test.before)), nil)
			if test.unplaced {
				if !errors.Is(err, ErrUnplaced) || found != nil {
					t.Fatalf("found %d, %v", len(found), err)
				}
				return
			}
			var pins []int
			for _, stale := range found {
				pins = append(pins, len(stale.Pins))
			}
			if err != nil || !reflect.DeepEqual(pins, test.pins) {
				t.Fatalf("pins %v, %v", pins, err)
			}
		})
	}
}
