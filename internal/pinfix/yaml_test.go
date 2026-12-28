package pinfix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	legoDefaults  = "roles/lego/defaults/main.yml"
	legoAMD64     = "https://github.com/go-acme/lego/releases/download/v5.6.0/lego_v5.6.0_linux_amd64.tar.gz"
	legoARM64     = "https://github.com/go-acme/lego/releases/download/v5.6.0/lego_v5.6.0_linux_arm64.tar.gz"
	legoOldAMD64  = "77cb4e0c37405e9349e8ea0889c497ca2c8b320a157231da5ca95501e2b25c40"
	legoOldARM64  = "9e699a85c20809eff387aa30ee48348da7bc015be1a0d17af0d53c244d36391d"
	legoNewAMD64  = "f02fc11b6f56b97e387fa7caa0268f86f5a336953b22458e6430e4651fea439a"
	legoNewARM64  = "34d87a6552d69390c4a4560237045c47713a8e148d899e16db0e97040894ed1f"
	scanWorkflow  = ".github/workflows/scan.yml"
	grypeTemplate = "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_"
)

func grypeRule() Rule {
	return Rule{File: scanWorkflow, Version: "env.GRYPE_VERSION", Checksums: map[string]string{
		"env.GRYPE_SHA256_AMD64": grypeTemplate + "amd64.tar.gz",
		"env.GRYPE_SHA256_ARM64": grypeTemplate + "arm64.tar.gz",
	}}
}

func TestFindTheLegoChecksumsOfAnAnsibleRole(t *testing.T) {
	t.Parallel()
	stale, err := FindYAML(legoDefaults, recorded(t, "lego-5.6.0/base.yml"), recorded(t, "lego-5.6.0/bot.yml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []Stale{{
		Path: legoDefaults, Variable: "lego_version", From: "5.5.0", To: "5.6.0",
		Pins: []Pin{
			{Line: 8, Sum: legoOldAMD64, URL: legoAMD64, Previous: strings.ReplaceAll(legoAMD64, "5.6.0", "5.5.0")},
			{Line: 11, Sum: legoOldARM64, URL: legoARM64, Previous: strings.ReplaceAll(legoARM64, "5.6.0", "5.5.0")},
		},
	}}
	if !reflect.DeepEqual(stale, want) {
		t.Fatalf("stale = %+v", stale)
	}
}

func TestFindTheGrypeChecksumsOfAWorkflowByItsRule(t *testing.T) {
	t.Parallel()
	before, after := recorded(t, "grype-0.124.0/workflow-base.yml"), recorded(t, "grype-0.124.0/workflow-bot.yml")
	if stale, err := FindYAML(scanWorkflow, before, after, nil); err != nil || stale != nil {
		t.Fatalf("found %+v, %v without a rule", stale, err)
	}
	stale, err := FindYAML(scanWorkflow, before, after, []Rule{grypeRule()})
	if err != nil {
		t.Fatal(err)
	}
	want := []Stale{{
		Path: scanWorkflow, Variable: "GRYPE_VERSION", From: "0.122.1", To: "0.124.0",
		Pins: []Pin{
			{Line: 7, Sum: oldAMD64, URL: grypeAMD64, Previous: strings.ReplaceAll(grypeAMD64, "0.124.0", "0.122.1")},
			{Line: 8, Sum: oldARM64, URL: grypeARM64, Previous: strings.ReplaceAll(grypeARM64, "0.124.0", "0.122.1")},
		},
	}}
	if !reflect.DeepEqual(stale, want) {
		t.Fatalf("stale = %+v", stale)
	}
}

const archMap = `---
grype_version: '%s'
grype_url:
  amd64: https://github.com/anchore/grype/releases/download/v{{ grype_version }}/grype_{{ grype_version }}_linux_amd64.tar.gz
  arm64: https://github.com/anchore/grype/releases/download/v{{ grype_version }}/grype_{{ grype_version }}_linux_arm64.tar.gz
grype_sha256:
  amd64: sha256:` + oldAMD64 + `
  arm64: sha256:` + oldARM64 + ` # linux
`

func TestFindAChecksumPerArchitecture(t *testing.T) {
	t.Parallel()
	stale, err := FindYAML("defaults.yaml", []byte(fmt.Sprintf(archMap, "0.122.1")), []byte(fmt.Sprintf(archMap, "0.124.0")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 1 || len(stale[0].Pins) != 2 || stale[0].Pins[0] != (Pin{Line: 7, Sum: oldAMD64, URL: grypeAMD64, Previous: strings.ReplaceAll(grypeAMD64, "0.124.0", "0.122.1")}) || stale[0].Pins[1].URL != grypeARM64 {
		t.Fatalf("stale = %+v", stale)
	}
	fixed, err := RewriteYAML([]byte(fmt.Sprintf(archMap, "0.124.0")), map[int]string{7: newAMD64, 8: newARM64})
	want := strings.ReplaceAll(strings.ReplaceAll(fmt.Sprintf(archMap, "0.124.0"), oldAMD64, newAMD64), oldARM64, newARM64)
	if err != nil || string(fixed) != want {
		t.Fatalf("rewrote %s, %v", fixed, err)
	}
}

const pinned = `tool_version: %s
tool_url: "https://github.com/o/tool/releases/download/v{{ tool_version }}/tool_{{tool_version}}.tgz"
tool_sha256: ` + oldAMD64 + `
other: 1
`

func TestFindYAMLOnlyWhenNothingButVersionsChanged(t *testing.T) {
	t.Parallel()
	before := fmt.Sprintf(pinned, "1.0.0")
	after := fmt.Sprintf(pinned, "1.1.0")
	for name, test := range map[string]struct {
		before, after string
		pins          int
	}{
		"only the version":                       {before, after, 1},
		"the checksum too":                       {before, strings.ReplaceAll(after, oldAMD64, newAMD64), 0},
		"another value":                          {before, strings.ReplaceAll(after, "other: 1", "other: 2"), 0},
		"a line added":                           {before, after + "more: 1\n", 0},
		"nothing":                                {before, before, 0},
		"a key renamed":                          {before, strings.ReplaceAll(before, "other: 1", "another: 1"), 0},
		"a version nobody uses":                  {"a_version: 1\nb: 2\n", "a_version: 2\nb: 2\n", 0},
		"a number that YAML reads as a fraction": {"tool_version: 1.9\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n" + "tool_sha256: " + oldAMD64 + "\n", "tool_version: 1.10\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n" + "tool_sha256: " + oldAMD64 + "\n", 0},
		"a whole number":                         {"tool_version: 9\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n" + "tool_sha256: " + oldAMD64 + "\n", "tool_version: 10\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n" + "tool_sha256: " + oldAMD64 + "\n", 1},
		"a quote added":                          {before, strings.ReplaceAll(after, "tool_version: 1.1.0", `tool_version: "1.1.0"`), 0},
		"a comment changed":                      {before + "# a\n", after + "# b\n", 0},
		"a value that is no key":                 {"tool_version: 1\nlist:\n  - 1\n", "tool_version: 1\nlist:\n  - 2\n", 0},
		"a script line":                          {"run: |\n  tool_version: 1\n", "run: |\n  tool_version: 2\n", 0},
		"a value on another line":                {"tool_version:\n  1\n", "tool_version:\n  2\n", 0},
		"not YAML":                               {"a_version: 1\n\tb: [\n", "a_version: 2\n\tb: [\n", 0},
		"a flow mapping":                         {"x: {tool_version: 1, y: 1}\n", "x: {tool_version: 2, y: 1}\n", 0},
		"a URL with no checksum":                 {strings.ReplaceAll(before, "tool_sha256", "tool_checksum"), strings.ReplaceAll(after, "tool_sha256", "tool_checksum"), 0},
		"another mapping":                        {"tool_version: 1\nnested:\n  tool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n  tool_sha256: " + oldAMD64 + "\n", "tool_version: 2\nnested:\n  tool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\n  tool_sha256: " + oldAMD64 + "\n", 0},
		"another document":                       {"a: 1\n---\n" + before, "a: 1\n---\n" + after, 1},
		"a merge key":                            {"base: &b {x: 1}\nm:\n  <<: *b\n  tool_version: 1\n", "base: &b {x: 1}\nm:\n  <<: *b\n  tool_version: 2\n", 0},
		"the version twice":                      {before + "tool_version: 1.0.0\n", after + "tool_version: 1.0.0\n", 0},
		"an anchored version":                    {strings.ReplaceAll(before, "tool_version: 1.0.0", "tool_version: &v 1.0.0"), strings.ReplaceAll(after, "tool_version: 1.1.0", "tool_version: &v 1.1.0"), 0},
		"a URL in upper case": {
			"TOOL_VERSION: 1\nTOOL_URL: https://github.com/o/t/releases/download/{{ TOOL_VERSION }}/t\nTOOL_SHA256: " + oldAMD64 + "\n",
			"TOOL_VERSION: 2\nTOOL_URL: https://github.com/o/t/releases/download/{{ TOOL_VERSION }}/t\nTOOL_SHA256: " + oldAMD64 + "\n", 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stale, err := FindYAML("defaults.yml", []byte(test.before), []byte(test.after), nil)
			if err != nil {
				t.Fatal(err)
			}
			pins := 0
			for _, moved := range stale {
				pins += len(moved.Pins)
			}
			if pins != test.pins {
				t.Fatalf("found %+v", stale)
			}
		})
	}
}

func TestFindYAMLRefusesAddressesItCannotWorkOut(t *testing.T) {
	t.Parallel()
	sum := "tool_sha256: " + oldAMD64 + "\n"
	for name, test := range map[string]struct {
		file  string
		rules []Rule
	}{
		"another variable":     {file: "tool_version: %s\ntool_arch: amd64\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t_{{ tool_arch }}\n" + sum},
		"a filter":             {file: "tool_version: %s\ntool_url: https://github.com/o/t/releases/download/{{ tool_version | default('1') }}/t\n" + sum},
		"two maps that differ": {file: "tool_version: %s\ntool_url:\n  amd64: https://github.com/o/t/releases/download/{{ tool_version }}/a\ntool_sha256:\n  arm64: " + oldAMD64 + "\n"},
		"a map and a value":    {file: "tool_version: %s\ntool_url:\n  amd64: https://github.com/o/t/releases/download/{{ tool_version }}/a\n" + sum},
		"no SHA-256":           {file: "tool_version: %s\ntool_url: https://github.com/o/t/releases/download/{{ tool_version }}/t\ntool_sha256: abc\n"},
		"a quoted key":         {file: "tool_version: %s\ntool_url:\n  amd64: https://github.com/o/t/releases/download/{{ tool_version }}/a\ntool_sha256:\n  \"amd64\": " + oldAMD64 + "\n"},
		"a rule's missing key": {file: "env:\n  GRYPE_VERSION: %s\n  GRYPE_SHA256_AMD64: " + oldAMD64 + "\n", rules: []Rule{grypeRule()}},
		"a rule's two documents": {
			file: "env:\n  GRYPE_VERSION: %s\n  GRYPE_SHA256_AMD64: " + oldAMD64 + "\n---\na: 1\n", rules: []Rule{grypeRule()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before, after := fmt.Sprintf(test.file, "1"), fmt.Sprintf(test.file, "2")
			if stale, err := FindYAML(scanWorkflow, []byte(before), []byte(after), test.rules); !errors.Is(err, ErrUnplaced) {
				t.Fatalf("found %+v, %v", stale, err)
			}
		})
	}
}

func TestFindYAMLByRuleOnlyForItsVersion(t *testing.T) {
	t.Parallel()
	before, after := recorded(t, "grype-0.124.0/workflow-base.yml"), recorded(t, "grype-0.124.0/workflow-bot.yml")
	other := Rule{File: scanWorkflow, Version: "env.SYFT_VERSION", Checksums: map[string]string{"env.SYFT_SHA256": grypeTemplate + "amd64.tar.gz"}}
	if stale, err := FindYAML(scanWorkflow, before, after, []Rule{other}); err != nil || stale != nil {
		t.Fatalf("found %+v, %v", stale, err)
	}
}

func TestRewriteYAMLChangesOnlyTheChecksum(t *testing.T) {
	t.Parallel()
	fixed, err := RewriteYAML(recorded(t, "lego-5.6.0/bot.yml"), map[int]string{8: legoNewAMD64, 11: legoNewARM64})
	if err != nil || string(fixed) != string(recorded(t, "lego-5.6.0/fixed.yml")) {
		t.Fatalf("rewrote %s, %v", fixed, err)
	}
	for name, sums := range map[int]string{0: newAMD64, 6: newAMD64, 8: "not hex", 99: newAMD64} {
		if _, err := RewriteYAML(recorded(t, "lego-5.6.0/bot.yml"), map[int]string{name: sums}); err == nil {
			t.Errorf("line %d: rewrote %q", name, sums)
		}
	}
}

func TestValidateRules(t *testing.T) {
	t.Parallel()
	if err := grypeRule().Validate(); err != nil || len(grypeRule().Hosts()) != 0 {
		t.Fatal(err)
	}
	elsewhere := Rule{File: "x.yml", Version: "v", Checksums: map[string]string{
		"a": "https://get.example/{version}/r-amd64", "b": "https://get.example/{version}/r-arm64", "c": "https://dl.example/r-{version}", "d": grypeTemplate,
	}}
	if err := elsewhere.Validate(); err != nil || !slices.Equal(elsewhere.Hosts(), []string{"dl.example", "get.example"}) {
		t.Fatalf("hosts = %v, %v", elsewhere.Hosts(), err)
	}
	for name, rule := range map[string]Rule{
		"no file":          {Version: "v", Checksums: map[string]string{"s": grypeTemplate}},
		"a file outside":   {File: "../x.yml", Version: "v", Checksums: map[string]string{"s": grypeTemplate}},
		"an absolute file": {File: "/x.yml", Version: "v", Checksums: map[string]string{"s": grypeTemplate}},
		"not YAML":         {File: "Dockerfile", Version: "v", Checksums: map[string]string{"s": grypeTemplate}},
		"YAML in capitals": {File: "x.YML", Version: "v", Checksums: map[string]string{"s": grypeTemplate}},
		"no version":       {File: "x.yml", Checksums: map[string]string{"s": grypeTemplate}},
		"no checksums":     {File: "x.yml", Version: "v"},
		"a bad key":        {File: "x.yml", Version: "v", Checksums: map[string]string{"a..b": grypeTemplate}},
		"the version key":  {File: "x.yml", Version: "v", Checksums: map[string]string{"v": grypeTemplate}},
		"no {version}":     {File: "x.yml", Version: "v", Checksums: map[string]string{"s": "https://github.com/o/r/releases/download/v1/r"}},
		"another variable": {File: "x.yml", Version: "v", Checksums: map[string]string{"s": grypeTemplate + "${ARCH}"}},
		"plain http":       {File: "x.yml", Version: "v", Checksums: map[string]string{"s": "http://get.example/{version}/r"}},
		"a moving host":    {File: "x.yml", Version: "v", Checksums: map[string]string{"s": "https://v{version}.get.example/r"}},
		"a query":          {File: "x.yml", Version: "v", Checksums: map[string]string{"s": "https://get.example/r?version={version}"}},
	} {
		if err := rule.Validate(); !errors.Is(err, ErrRule) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type yamlFiles struct {
	path, base, bot, patch string
}

func (f yamlFiles) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return github.Comparison{MergeBase: pullBase, Files: []change.File{{Path: f.path, SHA: "bot", Status: "modified", Patch: f.patch}}}, nil
}

func (f yamlFiles) Tree(context.Context, string, string) ([]github.TreeEntry, error) {
	return []github.TreeEntry{{Path: f.path, Mode: github.ModeFile, Type: "blob", SHA: "base"}}, nil
}

func (f yamlFiles) Blob(_ context.Context, _, sha string) ([]byte, error) {
	switch sha {
	case "base":
		return []byte(f.base), nil
	case "bot":
		return []byte(f.bot), nil
	}
	return nil, fmt.Errorf("no blob %s", sha)
}

func legoResolver(t *testing.T) Resolver {
	t.Helper()
	releases := map[string]github.Release{}
	for _, tag := range []string{"v5.6.0", "v5.5.0"} {
		var release github.Release
		if err := json.Unmarshal(recorded(t, "lego-5.6.0/release-"+tag+".json"), &release); err != nil {
			t.Fatal(err)
		}
		releases["go-acme/lego@"+tag] = release
	}
	downloads := recordedDownloads{files: map[string][]byte{
		"https://github.com/go-acme/lego/releases/download/v5.6.0/lego_5.6.0_checksums.txt": recorded(t, "lego-5.6.0/lego_5.6.0_checksums.txt"),
	}, digests: map[string]string{}}
	for line := range strings.Lines(string(recorded(t, "lego-5.6.0/downloads.txt"))) {
		sum, address, _ := strings.Cut(strings.TrimSpace(line), "  ")
		downloads.digests[address] = sum
	}
	return Resolver{Releases: recordedReleases{releases: releases, branch: "master"}, Downloads: downloads, Signatures: Sigstore{}}
}

func TestPlanTheLegoFixOfAnAnsibleRole(t *testing.T) {
	t.Parallel()
	files := yamlFiles{path: legoDefaults, base: string(recorded(t, "lego-5.6.0/base.yml")), bot: string(recorded(t, "lego-5.6.0/bot.yml")), patch: legoPatch}
	proposal, planned, err := (Planner{Files: files, Resolver: legoResolver(t), Prefix: "agent/peephole/"}).Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	if got := proposal.Changes[0]; got.Path != legoDefaults || string(got.After) != string(recorded(t, "lego-5.6.0/fixed.yml")) {
		t.Fatalf("the fix is wrong:\n%s", got.After)
	}
	evidence := proposal.Resolutions[0].Evidence
	if len(evidence) != 2 || evidence[0].Signer != nil || !evidence[0].GitHubDigest || evidence[1].New != legoNewARM64 {
		t.Fatalf("evidence = %+v", evidence)
	}
	if body := proposal.Body(); !strings.Contains(body, "**A checksum file is not signed.**") || !strings.Contains(body, "| `"+legoDefaults+"` | 11 |") {
		t.Fatalf("body = %s", body)
	}
	if message := proposal.Message(); !strings.Contains(message, "moved lego_version from 5.5.0 to 5.6.0 in "+legoDefaults) {
		t.Fatalf("message = %s", message)
	}
}

const legoPatch = "@@ -3,7 +3,7 @@\n # renovate: datasource=github-releases\n-lego_version: \"5.5.0\"\n+lego_version: \"5.6.0\""

func TestPlanNoYAMLWhosePatchAddsNoVersion(t *testing.T) {
	t.Parallel()
	for _, patch := range []string{"", "@@ -1 +1 @@\n-lego_version: 1\n+lego_port: 2", "@@ -1 +1 @@\n-lego_version: 1\n lego_version: 1"} {
		files := yamlFiles{path: legoDefaults, base: string(recorded(t, "lego-5.6.0/base.yml")), bot: string(recorded(t, "lego-5.6.0/bot.yml")), patch: patch}
		if _, planned, err := (Planner{Files: files, Resolver: legoResolver(t)}).Plan(t.Context(), grypePull()); planned != NotFixable || err != nil {
			t.Errorf("patch %q: planned %v, %v", patch, planned, err)
		}
	}
}

func TestPlanRefusesALegoReleaseThatWasSignedBefore(t *testing.T) {
	t.Parallel()
	resolver := legoResolver(t)
	old := resolver.Releases.(recordedReleases).releases["go-acme/lego@v5.5.0"]
	old.Assets = append(old.Assets, github.Asset{Name: "lego_5.5.0_checksums.txt.sigstore.json"})
	resolver.Releases.(recordedReleases).releases["go-acme/lego@v5.5.0"] = old
	files := yamlFiles{path: legoDefaults, base: string(recorded(t, "lego-5.6.0/base.yml")), bot: string(recorded(t, "lego-5.6.0/bot.yml")), patch: legoPatch}
	if _, _, err := (Planner{Files: files, Resolver: resolver}).Plan(t.Context(), grypePull()); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestPlanTheGrypeFixOfAWorkflowByItsRule(t *testing.T) {
	t.Parallel()
	files := yamlFiles{path: scanWorkflow, base: string(recorded(t, "grype-0.124.0/workflow-base.yml")), bot: string(recorded(t, "grype-0.124.0/workflow-bot.yml")), patch: "@@ -6 +6 @@\n-  GRYPE_VERSION: 0.122.1\n+  GRYPE_VERSION: 0.124.0"}
	if _, planned, err := (Planner{Files: files, Resolver: grypeResolver(t)}).Plan(t.Context(), grypePull()); planned != NotFixable || err != nil {
		t.Fatalf("without a rule: planned %v, %v", planned, err)
	}
	for name, rules := range map[string]map[string][]Rule{
		"another repository": {"acme/other": {grypeRule()}},
		"another file":       {"acme/shop": {{File: "other.yml", Version: grypeRule().Version, Checksums: grypeRule().Checksums}}},
	} {
		if _, planned, err := (Planner{Files: files, Resolver: grypeResolver(t), Rules: rules}).Plan(t.Context(), grypePull()); planned != NotFixable || err != nil {
			t.Fatalf("%s: planned %v, %v", name, planned, err)
		}
	}
	planner := Planner{Files: files, Resolver: grypeResolver(t), Rules: map[string][]Rule{"Acme/Shop": {grypeRule()}}}
	proposal, planned, err := planner.Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	if got := proposal.Changes[0]; string(got.After) != string(recorded(t, "grype-0.124.0/workflow-fixed.yml")) {
		t.Fatalf("the fix is wrong:\n%s", got.After)
	}
	if evidence := proposal.Resolutions[0].Evidence; len(evidence) != 2 || evidence[0].Signer == nil || evidence[0].New != newAMD64 {
		t.Fatalf("evidence = %+v", evidence)
	}
}

func TestPlanRefusesTwoDownloadsForOneChecksum(t *testing.T) {
	t.Parallel()
	files := yamlFiles{path: scanWorkflow, base: string(recorded(t, "grype-0.124.0/workflow-base.yml")), bot: string(recorded(t, "grype-0.124.0/workflow-bot.yml")), patch: "+  GRYPE_VERSION: 0.124.0"}
	crossed := Rule{File: scanWorkflow, Version: "env.GRYPE_VERSION", Checksums: map[string]string{"env.GRYPE_SHA256_AMD64": grypeTemplate + "arm64.tar.gz"}}
	planner := Planner{Files: files, Resolver: grypeResolver(t), Rules: map[string][]Rule{"acme/shop": {grypeRule()}, "Acme/Shop": {crossed}}}
	if proposal, _, err := planner.Plan(t.Context(), grypePull()); !errors.Is(err, ErrMismatch) {
		t.Fatalf("planned %+v, %v", proposal, err)
	}
}
