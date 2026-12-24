package pinfix

import (
	"errors"
	"fmt"
	"reflect"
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
