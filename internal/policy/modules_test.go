package policy_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const modulesText = sourcesText + `
module_sources:
  - {module: go.example.org/kit, repository: acme/kit}
  - {module: go.example.org/kit/joint, repository: acme/kit, release_tag: "v{version}"}
  - {module: go.example.org/kit/moved, repository: acme/moved}
  - {module: go.example.org/named, repository: acme/named, release_tag: "release-{version}"}
  - {module: go.example.org/major/v4, repository: acme/major}
  - {module: gopkg.in/quill.v3, repository: acme/quill}
`

func TestTheEntryThatCoversAModuleNamesItsSource(t *testing.T) {
	t.Parallel()

	parsed := parse(t, modulesText)
	for path, want := range map[string]policy.ReleaseSource{
		"go.example.org/kit":                 {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"go.example.org/kit/v3":              {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"go.example.org/kit/sub":             {Repository: "acme/kit", ReleaseTag: "sub/v{version}"},
		"go.example.org/kit/sub/v2":          {Repository: "acme/kit", ReleaseTag: "sub/v{version}"},
		"go.example.org/kit/v2/sub":          {Repository: "acme/kit", ReleaseTag: "v2/sub/v{version}"},
		"go.example.org/kit/joint":           {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"go.example.org/kit/joint/v2":        {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"go.example.org/kit/joint/below":     {Repository: "acme/kit", ReleaseTag: "joint/below/v{version}"},
		"go.example.org/kit/jointly":         {Repository: "acme/kit", ReleaseTag: "jointly/v{version}"},
		"go.example.org/kit/moved":           {Repository: "acme/moved", ReleaseTag: "v{version}"},
		"go.example.org/kit/moved/sub":       {Repository: "acme/moved", ReleaseTag: "sub/v{version}"},
		"go.example.org/named":               {Repository: "acme/named", ReleaseTag: "release-{version}"},
		"go.example.org/named/v2":            {Repository: "acme/named", ReleaseTag: "release-{version}"},
		"go.example.org/named/below":         {},
		"go.example.org/major":               {Repository: "acme/major", ReleaseTag: "v{version}"},
		"go.example.org/major/v5/sub":        {Repository: "acme/major", ReleaseTag: "v5/sub/v{version}"},
		"gopkg.in/quill.v3":                  {Repository: "acme/quill", ReleaseTag: "v{version}"},
		"gopkg.in/quill.v2":                  {Repository: "acme/quill", ReleaseTag: "v{version}"},
		"gopkg.in/quill.v3/sub":              {},
		"gopkg.in/quill/sub.v3":              {},
		"gopkg.in/quill":                     {},
		"go.example.org/kitten":              {},
		"go.example.org":                     {},
		"go.example.org/Kit":                 {},
		"sub.go.example.org/kit":             {},
		"go.example.org/kit/../other":        {},
		"go.example.org/kit/":                {},
		"go.example.org/kit/v1":              {},
		"go.example.org/kit/{version}":       {},
		"github.com/go.example.org/kit":      {},
		"https://go.example.org/kit":         {},
		"github.com/acme/kit":                {},
		"golang.org/x/mod":                   {},
		"":                                   {},
		"example.org/go.example.org/kit/sub": {},
	} {
		found, known := parsed.ModuleSource(path)
		if want.Repository != "" {
			want.Image, want.ImageTag = path, "v{version}"
		}
		if known != (want.Repository != "") || found != want {
			t.Errorf("%q: source = %+v, %t, want %+v", path, found, known, want)
		}
	}
	slices.Reverse(parsed.ModuleSources)
	if source, _ := parsed.ModuleSource("go.example.org/kit/moved/sub"); source.Repository != "acme/moved" {
		t.Errorf("in another order, source = %+v", source)
	}
}

func TestNoEntryAnswersForAPathOnGitHub(t *testing.T) {
	t.Parallel()

	unchecked := &policy.Policy{ModuleSources: []policy.ModuleSource{{Module: "github.com/acme/lib", Repository: "acme/other"}}}
	if source, known := unchecked.ModuleSource("github.com/acme/lib"); known {
		t.Errorf("source = %+v", source)
	}
}

func TestTheRepositoryOfAModuleIsNamedByItsPathOrByThePolicy(t *testing.T) {
	t.Parallel()

	parsed := parse(t, modulesText)
	for path, want := range map[string]string{
		"github.com/Acme/lib/sub/v2":     "Acme/lib",
		"go.example.org/kit/sub/v2":      "acme/kit",
		"go.example.org/kit/moved":       "acme/moved",
		"go.example.org/named":           "acme/named",
		"go.example.org/named/below":     "",
		"golang.org/x/mod":               "",
		"github.com/acme":                "",
		"github.com/go.example.org/kit/": "",
		"":                               "",
	} {
		if repository, known := parsed.ReleaseRepository(facts.Update{Datasource: facts.Go, Package: path}); repository != want || known != (want != "") {
			t.Errorf("%q: repository = %q, %t, want %q", path, repository, known, want)
		}
	}
}

func TestModuleSourcesAreValidated(t *testing.T) {
	t.Parallel()

	entry := func(fields string) string {
		return "[{module: go.example.org/kit, repository: acme/kit" + fields + "}]"
	}
	named := func(module string) string { return "[{module: \"" + module + "\", repository: acme/kit}]" }
	const fullPath, oneVersion = "must be the full path of a module", "release_tag needs {version} once"
	for name, test := range map[string]struct{ entries, want string }{
		"the shapes": {`
  - {module: go.example.org/kit, repository: acme/kit}
  - {module: go.example.org/kit/joint, repository: acme/kit, release_tag: "v{version}"}
  - {module: go.example.org/named/v2, repository: acme/named, release_tag: "cli/release-{version}"}
  - {module: gopkg.in/quill.v3, repository: acme/quill}
  - {module: example.org, repository: acme/site}`, ""},
		"an empty list":                 {"[]", ""},
		"on github.com":                 {named("github.com/acme/kit"), "github.com/acme/kit is on github.com"},
		"all of github.com":             {named("github.com"), "is on github.com"},
		"a pattern":                     {named("go.example.org/*"), fullPath},
		"no module":                     {"[{repository: acme/kit}]", fullPath},
		"a trailing slash":              {named("go.example.org/kit/"), fullPath},
		"an address":                    {named("https://go.example.org/kit"), fullPath},
		"a version":                     {named("go.example.org/kit@v1.2.3"), fullPath},
		"a package of the go command":   {named("net/http"), fullPath},
		"gopkg.in without a version":    {named("gopkg.in/quill"), fullPath},
		"listed twice":                  {"[{module: go.example.org/kit, repository: acme/kit}, {module: go.example.org/kit, repository: acme/other}]", "go.example.org/kit is listed twice"},
		"listed twice by major version": {"[{module: go.example.org/kit/v2, repository: acme/kit}, {module: go.example.org/kit/v3, repository: acme/kit}]", "go.example.org/kit is listed twice"},
		"no repository":                 {"[{module: go.example.org/kit}]", "not owner/name"},
		"a repository with its host":    {"[{module: go.example.org/kit, repository: github.com/acme/kit}]", "not owner/name"},
		"a repository as it is cloned":  {"[{module: go.example.org/kit, repository: acme/kit.git}]", "not owner/name"},
		"an open tag":                   {entry(", release_tag: \"v{version}*\""), oneVersion},
		"an underscored version":        {entry(", release_tag: \"v{version_}\""), oneVersion},
		"a tag without the version":     {entry(", release_tag: latest"), oneVersion},
		"a tag with two versions":       {entry(", release_tag: \"{version}-{version}\""), oneVersion},
		"a Forgejo host":                {entry(", forgejo: codeberg.org"), "forgejo"},
		"an image tag":                  {entry(", image_tag: \"{version}\""), "image_tag"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := policy.Parse([]byte(policyText + "module_sources: " + test.entries + "\n"))
			switch {
			case test.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case test.want != "" && (!errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want)):
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestSourcesDigestFollowsTheModuleSources ends open reviews when the list
// changes, and only then: a policy without it has the digest it always had.
func TestSourcesDigestFollowsTheModuleSources(t *testing.T) {
	t.Parallel()

	const (
		tools = "tool_inputs:\n  - {action: acme/setup-tool, input: tool-version, repository: acme/tool}\n"
		mise  = "mise_tools:\n  - {tool: tool, repository: acme/tool}\n"
		entry = "module_sources:\n  - {module: go.example.org/kit, repository: acme/kit"

		digestWithTools = "sha256:911e4910f19c3a387e77de1e6edfa86d2e31181dd727b361cfa0935aec7efb37"
	)
	digest := func(text string) string {
		found, err := parse(t, text).ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	for name, lists := range map[string]string{"sources": sourcesText, "sources and tools": sourcesText + tools, "all but modules": sourcesText + tools + mise} {
		if digest(lists) != digest(lists+"module_sources: []\n") {
			t.Errorf("%s: an empty list changes the digest", name)
		}
	}
	if got := digest(sourcesText + tools); got != digestWithTools {
		t.Errorf("the digest of a policy with tools is %s, want %s", got, digestWithTools)
	}
	seen := map[string]string{}
	for name, text := range map[string]string{
		"no list":                 sourcesText,
		"no list beside tools":    sourcesText + tools,
		"an entry":                sourcesText + entry + "}\n",
		"an entry beside tools":   sourcesText + tools + entry + "}\n",
		"no list beside mise":     sourcesText + tools + mise,
		"an entry beside mise":    sourcesText + tools + mise + entry + "}\n",
		"the default written out": sourcesText + entry + ", release_tag: \"v{version}\"}\n",
		"another tag":             sourcesText + entry + ", release_tag: \"{version}\"}\n",
		"another repository":      sourcesText + "module_sources:\n  - {module: go.example.org/kit, repository: acme/other}\n",
		"another module":          sourcesText + "module_sources:\n  - {module: go.example.org/kits, repository: acme/kit}\n",
		"one more":                sourcesText + entry + "}\n  - {module: go.example.org/other, repository: acme/kit}\n",
	} {
		found := digest(text)
		if other, taken := seen[found]; taken {
			t.Errorf("%s and %s have the same digest", name, other)
		}
		seen[found] = name
	}
}
