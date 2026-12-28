package material_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

func TestOnlyAPathOnGitHubNamesTheRepositoryOfAModule(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]policy.ReleaseSource{
		"github.com/acme/lib":           {Repository: "acme/lib", ReleaseTag: "v{version}"},
		"github.com/acme/lib/v5":        {Repository: "acme/lib", ReleaseTag: "v{version}"},
		"github.com/acme/lib/sub":       {Repository: "acme/lib", ReleaseTag: "sub/v{version}"},
		"github.com/acme/lib/sub/v2":    {Repository: "acme/lib", ReleaseTag: "sub/v{version}"},
		"github.com/acme/lib/a/b":       {Repository: "acme/lib", ReleaseTag: "a/b/v{version}"},
		"github.com/acme/lib/v2/sub":    {Repository: "acme/lib", ReleaseTag: "v2/sub/v{version}"},
		"github.com/Acme/Lib.go":        {Repository: "Acme/Lib.go", ReleaseTag: "v{version}"},
		"github.com/acme/lib/v1":        {},
		"github.com/acme":               {},
		"github.com/acme/v2":            {},
		"github.com":                    {},
		"gopkg.in/yaml.v3":              {},
		"golang.org/x/mod":              {},
		"go.example.org/lib":            {},
		"github.com.evil.example/a/b":   {},
		"www.github.com/acme/lib":       {},
		"GitHub.com/acme/lib":           {},
		"github.com/acme/lib/../other":  {},
		"github.com/acme/lib/./sub":     {},
		"github.com/acme//lib":          {},
		"github.com/-acme/lib":          {},
		"github.com/ac_me/lib":          {},
		"github.com/acme/lib.git":       {},
		"github.com/acme/lib/{version}": {},
		"github.com/acme/lib/sub*":      {},
		"github.com/acme/lib/s?b":       {},
		"github.com/acme/lib/[ab]":      {},
		"github.com/acme/lib/sub v1":    {},
		"github.com/acme/lib/":          {},
		"/github.com/acme/lib":          {},
		"https://github.com/acme/lib":   {},
		"":                              {},
	} {
		found, known := material.ModuleSource(path)
		if want.Repository == "" {
			if known {
				t.Errorf("%q has the source %+v", path, found)
			}
			continue
		}
		want.Image, want.ImageTag = path, "v{version}"
		if !known || found != want {
			t.Errorf("%q: source = %+v, %t, want %+v", path, found, known, want)
		}
	}
}

// TestTheTagsOfAModuleAreOnlyThoseOfItsDirectory reads tags the way the notes
// are collected: listed by prefix, then each read for its version.
func TestTheTagsOfAModuleAreOnlyThoseOfItsDirectory(t *testing.T) {
	t.Parallel()

	tags := []string{"v1.2.3", "sub/v1.2.3", "other/sub/v1.2.3", "sub/extra/v1.2.3", "subv1.2.3", "sub/1.2.3", "sub/v1.2.3-rc.1", "sub/v1.2.3+meta", "v1.2.3-rc.1", "othersub/v1.2.3", "1.2.3"}
	for path, want := range map[string]string{"github.com/acme/lib": "v1.2.3", "github.com/acme/lib/sub": "sub/v1.2.3", "github.com/acme/lib/sub/v2": "sub/v1.2.3", "github.com/acme/lib/sub/extra": "sub/extra/v1.2.3"} {
		source, known := material.ModuleSource(path)
		if !known {
			t.Fatalf("%s has no source", path)
		}
		if strings.ContainsAny(strings.Replace(source.ReleaseTag, "{version}", "", 1), "*?[]{}") {
			t.Errorf("%s: the tags %q can mean more than one name", path, source.ReleaseTag)
		}
		if found, plain := source.VersionOfImage("v1.2.3"); found != "1.2.3" || !plain {
			t.Errorf("%s: version = %q, %t", path, found, plain)
		}
		prefixes := source.ReleasePrefixes("1.2")
		var read []string
		for _, tag := range tags {
			listed := slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(tag, prefix) })
			if found, plain := source.VersionOfRelease(tag); listed && plain && found == "1.2.3" {
				read = append(read, tag)
			}
		}
		if !slices.Equal(read, []string{want}) {
			t.Errorf("%s reads the tags %q, want %q", path, read, want)
		}
	}
}

func TestVersionsOfAModuleThatHaveNoReleaseOfTheirOwn(t *testing.T) {
	t.Parallel()

	source, _ := material.ModuleSource("github.com/acme/lib")
	for _, name := range []string{"v1.2.3-rc.1", "v1.2.3-0.20260101000000-abcdefabcdef", "v0.0.0-20260101000000-abcdefabcdef", "v2.0.0+incompatible", "1.2.3", "v1.2.3-beta", ""} {
		if found, plain := source.VersionOfImage(name); plain {
			t.Errorf("%q is read as the release %q", name, found)
		}
	}
}

// repositoryOfModules is a git repository with a module at its root and some
// below, as the go command finds it under the path of its root.
type repositoryOfModules struct {
	directory string
	settings  string
	cache     string
}

func (r repositoryOfModules) git(t *testing.T, args ...string) string {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // the arguments are written in this test
	command.Dir = r.directory
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

// versions asks the go command, which reads the repository itself and no proxy.
func (r repositoryOfModules) versions(t *testing.T, path string) []string {
	t.Helper()
	command := exec.CommandContext(t.Context(), "go", "list", "-m", "-versions", path) //nolint:gosec // the arguments are written in this test
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+r.settings, "GIT_CONFIG_NOSYSTEM=1", "GOENV=off", "GOPROXY=direct", "GOSUMDB=off", "GOPRIVATE=", "GONOPROXY=", "GOINSECURE=", "GOVCS=",
		"GOFLAGS=-modcacherw", "GOWORK=off", "GOTOOLCHAIN=local", "GO111MODULE=on", "GOMODCACHE="+r.cache)
	output, err := command.Output()
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		t.Fatalf("go list %s: %s", path, failed.Stderr)
	}
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(output))
	if len(fields) == 0 || fields[0] != path {
		t.Fatalf("go list %s: %q", path, output)
	}
	return fields[1:]
}

// newRepositoryOfModules has the go command find a repository at the address
// that stands for its root.
func newRepositoryOfModules(t *testing.T, address string, modules map[string]string, tags []string) repositoryOfModules {
	t.Helper()
	made := repositoryOfModules{directory: t.TempDir(), settings: filepath.Join(t.TempDir(), "gitconfig"), cache: t.TempDir()}
	for directory, path := range modules {
		if err := os.MkdirAll(filepath.Join(made.directory, directory), 0o750); err != nil {
			t.Fatal(err)
		}
		for file, content := range map[string]string{"go.mod": "module " + path + "\n\ngo 1.21\n", "code.go": "package code\n"} {
			if err := os.WriteFile(filepath.Join(made.directory, directory, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	made.git(t, "init", "--quiet", "--initial-branch=main", ".")
	made.git(t, "add", ".")
	made.git(t, "commit", "--quiet", "--message=modules")
	for _, tag := range tags {
		made.git(t, "tag", tag)
	}
	settings := fmt.Sprintf("[url \"file://%s\"]\n\tinsteadOf = https://%s\n", filepath.ToSlash(made.directory), address)
	if err := os.WriteFile(made.settings, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	return made
}

// TestTheGoCommandFindsAModuleUnderTheSameTags lets the go command say which
// tags of a repository are versions of each module in it. The tags that are
// read for release notes must be exactly those. A path that ends in .git before
// the directory tells the go command itself where the repository is, on any host.
func TestTheGoCommandFindsAModuleUnderTheSameTags(t *testing.T) {
	t.Parallel()

	elsewhere, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\nmodule_sources: [{module: go.example.org/lib.git, repository: acme/lib}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	tags := []string{"v1.2.3", "v1.3.0", "sub/v1.4.0", "sub/v2.0.1", "sub/extra/v1.5.0", "other/v1.6.0", "othersub/v1.7.0", "subv1.8.0", "sub/1.9.0", "lib/v1.10.0", "1.11.0"}
	for _, test := range []struct {
		root, address string
		sourceOf      func(string) (policy.ReleaseSource, bool)
	}{
		{"github.com/acme/lib", "github.com/acme/lib", material.ModuleSource},
		{"go.example.org/lib.git", "go.example.org/lib", elsewhere.ModuleSource},
	} {
		modules := map[string]string{
			".": test.root, "sub": test.root + "/sub", "sub/v2": test.root + "/sub/v2", "sub/extra": test.root + "/sub/extra", "other": test.root + "/other",
		}
		repository := newRepositoryOfModules(t, test.address, modules, tags)
		listed := strings.Fields(repository.git(t, "tag", "--list"))
		for _, path := range modules {
			t.Run(path, func(t *testing.T) {
				t.Parallel()

				source, known := test.sourceOf(path)
				if !known || source.Repository != "acme/lib" {
					t.Fatalf("source = %+v, %t", source, known)
				}
				_, major, _ := module.SplitPathVersion(path)
				var read []string
				for _, tag := range listed {
					if found, plain := source.VersionOfRelease(tag); plain && module.CheckPathMajor("v"+found, major) == nil {
						read = append(read, "v"+found)
					}
				}
				want := repository.versions(t, path)
				slices.Sort(read)
				slices.Sort(want)
				if len(want) == 0 || !slices.Equal(read, want) {
					t.Errorf("read the versions %q, the go command finds %q", read, want)
				}
			})
		}
	}
}

func lib(path, from, to string) facts.Update {
	return facts.Update{Datasource: facts.Go, Package: path, OldVersion: from, NewVersion: to, OldDigest: "h1:old", NewDigest: "h1:new", Files: []string{"go.mod", "go.sum"}}
}

func released(tags ...string) map[string]string {
	releases := map[string]string{}
	for _, tag := range tags {
		releases["acme/lib@"+tag] = "notes of " + tag
	}
	return releases
}

func versionsOf(notes []review.ReleaseNote) string {
	var versions []string
	for _, note := range notes {
		versions = append(versions, note.Version)
	}
	return strings.Join(versions, " ")
}

func TestNotesOfAModuleComeFromTheRepositoryItsPathOrThePolicyNames(t *testing.T) {
	t.Parallel()

	everywhere := released("release-1.2.3", "release-1.2.4", "release-1.2.5", "v1.2.3", "v1.2.4", "v1.2.5", "v1.3.0", "v2.0.0", "v5.1.0", "v5.2.0", "sub/v1.2.4", "sub/v1.2.5", "sub/v2.1.0", "other/v1.2.5", "othersub/v1.2.5")
	for name, test := range map[string]struct {
		update facts.Update
		want   string
	}{
		"every release after the old one": {lib("github.com/acme/lib", "v1.2.3", "v1.2.5"), "v1.2.5 v1.2.4"},
		"a major version in the path":     {lib("github.com/acme/lib/v5", "v5.1.0", "v5.2.0"), "v5.2.0"},
		"a module in a directory":         {lib("github.com/acme/lib/sub", "v1.2.3", "v1.2.5"), "sub/v1.2.5 sub/v1.2.4"},
		"a major version in a directory":  {lib("github.com/acme/lib/sub/v2", "v2.0.0", "v2.1.0"), "sub/v2.1.0"},
		"another host":                    {lib("go.acme.example/lib", "v1.2.3", "v1.2.5"), "v1.2.5 v1.2.4"},
		"another host, a major version":   {lib("go.acme.example/lib/v5", "v5.1.0", "v5.2.0"), "v5.2.0"},
		"another host, a directory":       {lib("go.acme.example/lib/sub/v2", "v2.0.0", "v2.1.0"), "sub/v2.1.0"},
		"released with the root":          {lib("go.acme.example/lib/joint", "v1.2.3", "v1.2.5"), "v1.2.5 v1.2.4"},
		"under tags the policy gives":     {lib("go.acme.example/named", "v1.2.3", "v1.2.5"), "release-1.2.5 release-1.2.4"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := &fakeGitHub{releases: everywhere}
			found := collect(t, gitHub, test.update)
			if found.obstacles != "" || versionsOf(found.ReleaseNotes) != test.want || !slices.Equal(gitHub.asked, []string{"acme/lib"}) {
				t.Errorf("notes of %q, obstacles %q, asked about %q", versionsOf(found.ReleaseNotes), found.obstacles, gitHub.asked)
			}
			if len(found.Unbuilt) != 0 || found.decision.Outcome == policy.NeedsPerson {
				t.Errorf("unbuilt %v, decision %+v", found.Unbuilt, found.decision)
			}
		})
	}
}

func TestNotesOfAModuleThatCannotBeComplete(t *testing.T) {
	t.Parallel()

	const (
		elsewhere = "the module is not on github.com"
		noRelease = "is not a plain release such as v1.2.3"
		pseudo    = "v1.2.4-0.20260101000000-abcdefabcdef"
	)
	root := func(from, to string) facts.Update { return lib("github.com/acme/lib", from, to) }
	mapped := func(from, to string) facts.Update { return lib("go.acme.example/lib", from, to) }
	good := released("v1.2.3", "v1.2.4", "v1.2.5")
	many := map[string]string{}
	for patch := range 20 {
		many[fmt.Sprintf("acme/lib@v1.2.%d", patch)] = "x"
	}
	for name, test := range map[string]struct {
		update facts.Update
		gitHub *fakeGitHub
		want   string
		asked  bool
	}{
		"another host":                  {lib("golang.org/x/mod", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, elsewhere, false},
		"a host that forwards":          {lib("gopkg.in/yaml.v3", "v3.0.1", "v3.0.2"), &fakeGitHub{releases: good}, elsewhere, false},
		"a host that looks like GitHub": {lib("github.com.evil.example/acme/lib", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, elsewhere, false},
		"only an owner":                 {lib("github.com/acme", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, elsewhere, false},
		"beside a name in the policy":   {lib("go.acme.example/library", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, elsewhere, false},
		"below a module with its tags":  {lib("go.acme.example/named/sub", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, "module_sources names no repository for it", false},
		"named, tags without releases":  {mapped("v1.2.4", "v1.2.5"), &fakeGitHub{extra: []string{"acme/lib@v1.2.4", "acme/lib@v1.2.5"}}, "no release for the new version", true},
		"named, one without a release":  {mapped("v1.2.3", "v1.2.5"), &fakeGitHub{releases: released("v1.2.5"), extra: []string{"acme/lib@v1.2.4"}}, "has a tag and no release (go.acme.example/lib 1.2.4)", true},
		"named, only root releases":     {lib("go.acme.example/lib/sub", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, "no release for the new version", true},
		"named, other tags":             {lib("go.acme.example/named", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, "no release for the new version", true},
		"named, pre-release":            {mapped("v1.2.3", "v1.2.5-rc.1"), &fakeGitHub{releases: good}, noRelease, true},
		"named, version without a tag":  {mapped("v1.2.3", pseudo), &fakeGitHub{releases: good}, noRelease, true},
		"named, renamed":                {mapped("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, renamed: map[string]string{"acme/lib": "later/lib"}}, "has another name today", true},
		"named, private":                {mapped("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, private: map[string]bool{"acme/lib": true}}, "the repository of the module is not public", true},
		"named, gone":                   {mapped("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"public": fmt.Errorf("gone: %w", github.ErrNotFound)}}, "the repository of the module is not public", true},
		"named, too many releases":      {mapped("v1.2.1", "v1.2.19"), &fakeGitHub{releases: many}, "too many releases", true},
		"new pre-release":               {root("v1.2.3", "v1.2.5-rc.1"), &fakeGitHub{releases: good}, noRelease, true},
		"old pre-release":               {root("v1.2.3-rc.1", "v1.2.5"), &fakeGitHub{releases: good}, noRelease, true},
		"new version without a tag":     {root("v1.2.3", pseudo), &fakeGitHub{releases: good}, noRelease, true},
		"old version without a tag":     {root(pseudo, "v1.2.5"), &fakeGitHub{releases: good}, noRelease, true},
		"new version of another major":  {root("v1.2.3", "v2.0.0+incompatible"), &fakeGitHub{releases: good}, noRelease, true},
		"old version of another major":  {root("v2.0.0+incompatible", "v2.0.1"), &fakeGitHub{releases: good}, noRelease, true},
		"no old version":                {root("", "v1.2.5"), &fakeGitHub{releases: good}, noRelease, true},
		"renamed":                       {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, renamed: map[string]string{"acme/lib": "later/lib"}}, "has another name today", true},
		"answered without a name":       {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, renamed: map[string]string{"acme/lib": " "}}, "has another name today", true},
		"private":                       {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, private: map[string]bool{"acme/lib": true}}, "the repository of the module is not public", true},
		"gone":                          {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"public": fmt.Errorf("gone: %w", github.ErrNotFound)}}, "the repository of the module is not public", true},
		"a tag without a release":       {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: released("v1.2.5"), extra: []string{"acme/lib@v1.2.4"}}, "has a tag and no release (github.com/acme/lib 1.2.4)", true},
		"no release of the new version": {root("v1.2.3", "v1.2.5"), &fakeGitHub{releases: released("v1.2.4"), extra: []string{"acme/lib@v1.2.5"}}, "no release for the new version", true},
		"releases of the root only":     {lib("github.com/acme/lib/sub", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: good}, "no release for the new version", true},
		"releases of another directory": {lib("github.com/acme/lib/sub", "v1.2.3", "v1.2.5"), &fakeGitHub{releases: released("othersub/v1.2.5", "other/sub/v1.2.5")}, "no release for the new version", true},
		"empty notes":                   {root("v1.2.4", "v1.2.5"), &fakeGitHub{releases: map[string]string{"acme/lib@v1.2.5": " "}}, "a release has no notes", true},
		"long notes":                    {root("v1.2.4", "v1.2.5"), &fakeGitHub{releases: map[string]string{"acme/lib@v1.2.5": strings.Repeat("x", 40<<10)}}, "the notes of a release are cut", true},
		"too many releases":             {root("v1.2.1", "v1.2.19"), &fakeGitHub{releases: many}, "too many releases", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := collect(t, test.gitHub, test.update)
			if !strings.Contains(found.obstacles, "the release notes: ") || !strings.Contains(found.obstacles, test.want) || strings.Contains(found.obstacles, "image") {
				t.Errorf("obstacles = %q, want %q", found.obstacles, test.want)
			}
			if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.ReviewImpossible || last.Outcome != policy.NeedsPerson {
				t.Errorf("reason = %+v", last)
			}
			if asked := len(test.gitHub.asked) > 0; asked != test.asked {
				t.Errorf("GitHub was asked about %q", test.gitHub.asked)
			}
		})
	}
}

func TestNotesOfAModuleAreReadOnlyFromGitHubItself(t *testing.T) {
	t.Parallel()

	rules, err := policy.Parse([]byte(policyText))
	if err != nil {
		t.Fatal(err)
	}
	const refusal = "the release notes: release notes of a module are read only from github.com itself, and peephole is set up for another GitHub "
	for _, test := range []struct {
		path      string
		gitHubCom bool
		want      string
	}{
		{"github.com/acme/lib", true, ""},
		{"github.com/acme/lib", false, refusal + "(github.com/acme/lib v1.2.5)"},
		{"go.acme.example/lib", true, ""},
		{"go.acme.example/lib", false, refusal + "(go.acme.example/lib v1.2.5)"},
	} {
		updates := []facts.Update{lib(test.path, "v1.2.4", "v1.2.5")}
		snapshot := facts.Snapshot{Updates: updates, Advisories: plainScan(updates)}
		gitHub := &fakeGitHub{releases: released("v1.2.4", "v1.2.5"), archive: pack(t, nil)}
		reviews := &fakeStore{state: missing}
		desk := &material.Desk{GitHub: gitHub, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: test.gitHubCom}
		decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		var details []string
		for _, obstacle := range reviews.obstacles {
			details = append(details, obstacle.Detail)
		}
		if got := strings.Join(details, "\n"); got != test.want || (decision.Outcome == policy.NeedsPerson) == test.gitHubCom || (len(gitHub.asked) > 0) != test.gitHubCom {
			t.Errorf("%s, on github.com %t: obstacles %q, outcome %q, asked about %q", test.path, test.gitHubCom, got, decision.Outcome, gitHub.asked)
		}
	}
}

const unbuiltPolicy = policyText + `
unbuilt_modules_need_no_rule: [Acme/Shop]
`

func offerIn(t *testing.T, repository string, gitHub *fakeGitHub, updates ...facts.Update) (*fakeStore, policy.Decision) {
	t.Helper()
	rules, err := policy.Parse([]byte(unbuiltPolicy))
	if err != nil {
		t.Fatal(err)
	}
	gitHub.archive = pack(t, nil)
	reviews := &fakeStore{state: missing}
	desk := &material.Desk{GitHub: gitHub, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
	snapshot := facts.Snapshot{Subject: facts.Subject{Repository: repository}, Updates: updates, Advisories: plainScan(updates)}
	decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return reviews, decision
}

func TestAModuleThatIsNeverBuiltNeedsNoNotes(t *testing.T) {
	t.Parallel()

	unbuilt := lib("go.example.org/only/chosen", "v1.2.3", "v1.2.5-rc.1")
	unbuilt.NotBuilt = true
	built := lib("github.com/acme/lib", "v1.2.4", "v1.2.5")
	t.Run("in a listed repository", func(t *testing.T) {
		t.Parallel()

		gitHub := &fakeGitHub{releases: released("v1.2.5")}
		reviews, decision := offerIn(t, "acme/shop", gitHub, built, unbuilt)
		if len(reviews.added) != 1 || len(reviews.obstacles) != 0 || decision.Outcome == policy.NeedsPerson {
			t.Fatalf("added %d, obstacles %+v, decision %+v", len(reviews.added), reviews.obstacles, decision)
		}
		found := reviews.added[0]
		if !slices.Equal(found.Unbuilt, []int{2}) || versionsOf(found.ReleaseNotes) != "v1.2.5" || len(found.Rebuilt) != 0 || len(found.Findings) != 0 || !slices.Equal(gitHub.asked, []string{"acme/lib"}) {
			t.Errorf("unbuilt %v, notes %q, rebuilt %v, findings %+v, asked %q", found.Unbuilt, versionsOf(found.ReleaseNotes), found.Rebuilt, found.Findings, gitHub.asked)
		}
	})
	t.Run("in any other repository", func(t *testing.T) {
		t.Parallel()

		reviews, decision := offerIn(t, "acme/other", &fakeGitHub{releases: released("v1.2.5")}, built, unbuilt)
		if len(reviews.added) != 0 || len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, "the module is not on github.com") || decision.Outcome != policy.NeedsPerson {
			t.Errorf("added %d, obstacles %+v, decision %+v", len(reviews.added), reviews.obstacles, decision)
		}
	})
	t.Run("only the module that is not built", func(t *testing.T) {
		t.Parallel()

		elsewhere := lib("go.example.org/compiled", "v1.2.3", "v1.2.5")
		reviews, _ := offerIn(t, "acme/shop", &fakeGitHub{}, unbuilt, elsewhere)
		if len(reviews.added) != 0 || len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, "go.example.org/compiled") {
			t.Errorf("added %d, obstacles %+v", len(reviews.added), reviews.obstacles)
		}
	})
}

// TestAnUnbuiltModuleAnswersNothing has an image that is proven to be the same
// version beside a module that is not built. Code answers for the image only
// when every update is such an image, and the module is none.
func TestAnUnbuiltModuleAnswersNothing(t *testing.T) {
	t.Parallel()

	unbuilt := lib("go.example.org/only/chosen", "v1.2.3", "v1.2.5")
	unbuilt.NotBuilt = true
	rebuilt := image("quay.io/acme/web", "1.2.5", "1.2.5")
	rebuilt.NewDigest = "sha256:new"
	for name, test := range map[string]struct {
		updates  []facts.Update
		answered bool
	}{"the image alone": {[]facts.Update{rebuilt}, true}, "with the module": {[]facts.Update{rebuilt, unbuilt}, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reviews, _ := offerIn(t, "acme/shop", &fakeGitHub{extra: []string{"acme/web@v1.2.5"}}, test.updates...)
			if len(reviews.added) != 1 {
				t.Fatalf("added %d, obstacles %+v", len(reviews.added), reviews.obstacles)
			}
			found := reviews.added[0]
			if answered(found, review.Migrations) != test.answered || len(found.Rebuilt) != 0 || len(found.Unbuilt) != len(test.updates)-1 {
				t.Errorf("findings %+v, rebuilt %v, unbuilt %v", found.Findings, found.Rebuilt, found.Unbuilt)
			}
		})
	}
}

func TestTheChecksumsOfModulesAreSearchedLikeAnyOtherFile(t *testing.T) {
	t.Parallel()

	var sums strings.Builder
	for index := range 400 {
		_, _ = fmt.Fprintf(&sums, "example.org/m%d v1.0.%d h1:hash\nexample.org/m%d v1.0.%d/go.mod h1:hash\n", index, index, index, index)
	}
	sums.WriteString("github.com/acme/lib v1.2.5 h1:new\ngithub.com/acme/lib v1.2.5/go.mod h1:new\n")
	files := map[string]string{"go.mod": "module example.org/shop\n\nrequire github.com/acme/lib v1.2.5 // held for the importer\n", "go.sum": sums.String(), "main.go": "package main\n\nimport \"github.com/acme/lib\"\n"}
	changed := []change.File{{Path: "go.mod", Patch: "+x"}, {Path: "go.sum", Patch: "+y"}}
	module := lib("github.com/acme/lib", "v1.2.4", "v1.2.5")
	found := collect(t, &fakeGitHub{archive: pack(t, files), files: changed, releases: released("v1.2.5")}, module)
	shown := map[string]int{}
	for _, line := range found.Mentions {
		shown[line.Path]++
	}
	if found.obstacles != "" || shown["go.mod"] == 0 || shown["main.go"] == 0 || shown["go.sum"] == 0 || shown["go.sum"] > 100 {
		t.Errorf("obstacles %q, lines shown %v", found.obstacles, shown)
	}
	web := image("quay.io/acme/web", "1.2.4", "1.2.5")
	if found := collect(t, &fakeGitHub{archive: pack(t, files), files: changed, releases: map[string]string{"acme/web@v1.2.5": "five"}}, web); !strings.Contains(found.obstacles, "more lines than are shown (go.sum)") {
		t.Errorf("without a module, obstacles %q", found.obstacles)
	}
}

// TestAPackageOfPyPIHasNoNotes makes sure that nobody is asked where the
// releases of a package are, and that the gap is worded for a package.
func TestAPackageOfPyPIHasNoNotes(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: released("v3.4.0", "v3.4.1")}
	update := facts.Update{
		Datasource: facts.PyPI, Package: "acme-example-glob", OldVersion: "3.4.0", NewVersion: "3.4.1", NewDigest: "sha256:named", Files: []string{"uv.lock"},
		LockedFiles: []string{"https://files.pythonhosted.org/packages/acme_example_glob-3.4.1-py3-none-any.whl"},
	}
	found := collect(t, gitHub, update)
	if want := "the release notes: release notes of a package from pypi.org are not collected yet, so no reviewer can be asked about it (acme-example-glob 3.4.1)"; !strings.Contains(found.obstacles, want) || strings.Contains(found.obstacles, "image") {
		t.Errorf("obstacles = %q, want %q", found.obstacles, want)
	}
	if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.ReviewImpossible || last.Outcome != policy.NeedsPerson {
		t.Errorf("reason = %+v", last)
	}
	if len(gitHub.asked) > 0 {
		t.Errorf("GitHub was asked about %q", gitHub.asked)
	}
}

const someHash = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// TestOfTheChecksumsOnlyThoseOfTheModuleAreShown checks that what is left out
// of go.sum is about other modules, and that go.mod still shows what it lists.
func TestOfTheChecksumsOnlyThoseOfTheModuleAreShown(t *testing.T) {
	t.Parallel()

	sum := func(path, version string) string { return path + " " + version + " " + someHash }
	other, sibling := sum("example.org/other", "v1.2.4"), sum("github.com/acme/lib/sub", "v1.2.4")
	old, oldFile, now := sum("github.com/acme/lib", "v1.2.4"), sum("github.com/acme/lib", "v1.2.4/go.mod"), sum("github.com/acme/lib", "v1.2.5")
	client, fork := sum("github.com/acme/web", "v0.1.0"), sum("github.com/fork/lib", "v1.0.0")
	text := func(lines ...string) string { return strings.Join(lines, "\n") + "\n" }
	module := lib("github.com/acme/lib", "v1.2.4", "v1.2.5")
	web := image("quay.io/acme/web", "7.0.0", "7.0.1")
	for name, test := range map[string]struct {
		updates []facts.Update
		sums    string
		want    []string
	}{
		"the module alone":                {[]facts.Update{module}, text(other, client, old, oldFile, now, sibling, fork, other), []string{old, oldFile, now}},
		"a line that is no checksum":      {[]facts.Update{module}, text(other, "held for the importer", old), []string{other, "held for the importer", old}},
		"an empty line":                   {[]facts.Update{module}, text(other, old, "", now), []string{other, old, now}},
		"beside an image with its name":   {[]facts.Update{module, web}, text(other, client, old, sibling), []string{client, old}},
		"only the lines of other modules": {[]facts.Update{module}, text(other, sibling, fork), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requirements := "module example.org/shop\n\nrequire (\n\tgithub.com/acme/lib v1.2.5\n\tgithub.com/acme/lib/sub v1.2.4\n\tgithub.com/fork/lib v1.0.0\n)\n"
			files := map[string]string{"go.mod": requirements, "go.sum": test.sums, "tools/go.sum": test.sums}
			releases := released("v1.2.5")
			releases["acme/web@v7.0.1"] = "seven"
			found := collect(t, &fakeGitHub{archive: pack(t, files), files: []change.File{{Path: "go.mod", Patch: "+x"}, {Path: "go.sum", Patch: "+y"}}, releases: releases}, test.updates...)
			shown := map[string][]string{}
			for _, line := range found.Mentions {
				if line.Text != "" {
					shown[line.Path] = append(shown[line.Path], strings.TrimSpace(line.Text))
				}
			}
			if found.obstacles != "" || !slices.Equal(shown["go.sum"], test.want) || !slices.Equal(shown["tools/go.sum"], test.want) {
				t.Errorf("obstacles %q, go.sum %q, tools/go.sum %q", found.obstacles, shown["go.sum"], shown["tools/go.sum"])
			}
			for _, required := range []string{"github.com/acme/lib v1.2.5", "github.com/acme/lib/sub v1.2.4", "github.com/fork/lib v1.0.0"} {
				if !slices.Contains(shown["go.mod"], required) {
					t.Errorf("go.mod does not show %q: %q", required, shown["go.mod"])
				}
			}
		})
	}
}

// TestManyChecksumsNeedNoFurtherParts has a module with a name that many others
// share, whose lines do not fit one prompt.
func TestManyChecksumsNeedNoFurtherParts(t *testing.T) {
	t.Parallel()

	var sums strings.Builder
	_, _ = fmt.Fprintf(&sums, "github.com/acme/lib v1.2.4 %s\n", someHash)
	for index := range 2000 {
		_, _ = fmt.Fprintf(&sums, "github.com/acme/lib/service%d v1.2.4 %s\n", index, someHash)
	}
	found := collect(t, &fakeGitHub{archive: pack(t, map[string]string{"go.sum": sums.String()}), releases: released("v1.2.5")}, lib("github.com/acme/lib", "v1.2.4", "v1.2.5"))
	if found.obstacles != "" || len(found.OtherLines) != 0 || len(found.Mentions) != 1 || found.Mentions[0].Line != 1 {
		t.Errorf("obstacles %q, %d lines, %d other lines", found.obstacles, len(found.Mentions), len(found.OtherLines))
	}
}
