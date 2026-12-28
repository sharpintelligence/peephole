package policy_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const packagesText = sourcesText + `
package_sources:
  - {package: acme-kit, repository: acme/kit}
  - {package: Acme_Named.Tool, repository: acme/named, release_tag: "tool-{version}"}
  - {package: plain, repository: acme/plain, release_tag: "{version}"}
`

func TestAnEntryNamesTheSourceOfOnePackage(t *testing.T) {
	t.Parallel()

	parsed := parse(t, packagesText)
	for name, want := range map[string]policy.ReleaseSource{
		"acme-kit":        {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"Acme__Kit":       {Repository: "acme/kit", ReleaseTag: "v{version}"},
		"acme-named-tool": {Repository: "acme/named", ReleaseTag: "tool-{version}"},
		"plain":           {Repository: "acme/plain", ReleaseTag: "{version}"},
		"acme-kit-extra":  {},
		"acmekit":         {},
		"acme":            {},
		"acme/kit":        {},
		"":                {},
	} {
		found, known := parsed.PackageSource(name)
		if want.Repository != "" {
			want.Image, want.ImageTag = name, "{version}"
		}
		if known != (want.Repository != "") || found != want {
			t.Errorf("%q: source = %+v, %t, want %+v", name, found, known, want)
		}
	}
}

func TestOnlyAPlainVersionOfAPackageIsRead(t *testing.T) {
	t.Parallel()

	source, _ := parse(t, packagesText).PackageSource("acme-kit")
	for version, want := range map[string]bool{
		"1.2.3": true, "2.0": true, "2026.10.5": true, "1.2.3.4": true,
		"v1.2.3": false, "1.2.3rc1": false, "1.2.3.post1": false, "1.2.3.dev4": false, "1!2.0": false, "1.2.3+local": false, "": false,
	} {
		if found, plain := source.VersionOfImage(version); plain != want || plain && found != version {
			t.Errorf("%q is read as %q, %t", version, found, plain)
		}
	}
}

func TestPackageSourcesAreValidated(t *testing.T) {
	t.Parallel()

	entry := func(fields string) string { return "[{package: acme-kit, repository: acme/kit" + fields + "}]" }
	named := func(name string) string { return "[{package: \"" + name + "\", repository: acme/kit}]" }
	const oneName, oneVersion = "must be the name of one package", "release_tag needs {version} once"
	for name, test := range map[string]struct{ entries, want string }{
		"the shapes":                    {"[{package: acme-kit, repository: acme/kit}, {package: Acme.Other, repository: acme/kit, release_tag: \"other/v{version}\"}]", ""},
		"an empty list":                 {"[]", ""},
		"a pattern":                     {named("acme-*"), oneName},
		"no package":                    {"[{repository: acme/kit}]", oneName},
		"an address":                    {named("https://pypi.org/project/acme-kit"), oneName},
		"a version":                     {named("acme-kit==1.2.3"), oneName},
		"an extra":                      {named("acme-kit[postgres]"), oneName},
		"a name that ends in a hyphen":  {named("acme-kit-"), oneName},
		"listed twice":                  {"[{package: acme-kit, repository: acme/kit}, {package: acme-kit, repository: acme/other}]", "acme-kit is listed twice"},
		"listed twice in two spellings": {"[{package: acme-kit, repository: acme/kit}, {package: Acme_Kit, repository: acme/kit}]", "acme-kit is listed twice"},
		"no repository":                 {"[{package: acme-kit}]", "not owner/name"},
		"a repository with its host":    {"[{package: acme-kit, repository: github.com/acme/kit}]", "not owner/name"},
		"a repository as it is cloned":  {"[{package: acme-kit, repository: acme/kit.git}]", "not owner/name"},
		"an open tag":                   {entry(", release_tag: \"v{version}*\""), oneVersion},
		"an underscored version":        {entry(", release_tag: \"v{version_}\""), oneVersion},
		"a tag without the version":     {entry(", release_tag: latest"), oneVersion},
		"a tag with two versions":       {entry(", release_tag: \"{version}-{version}\""), oneVersion},
		"a Forgejo host":                {entry(", forgejo: codeberg.org"), "forgejo"},
		"a module":                      {"[{module: go.example.org/kit, repository: acme/kit}]", "module"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := policy.Parse([]byte(policyText + "package_sources: " + test.entries + "\n"))
			switch {
			case test.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case test.want != "" && (!errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want)):
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestSourcesDigestFollowsThePackageSources ends open reviews when the list
// says something else, and only then.
func TestSourcesDigestFollowsThePackageSources(t *testing.T) {
	t.Parallel()

	const (
		modules = "module_sources:\n  - {module: go.example.org/kit, repository: acme/kit}\n"
		entry   = "package_sources:\n  - {package: acme-kit, repository: acme/kit"
	)
	digest := func(text string) string {
		found, err := parse(t, text).ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	for name, texts := range map[string][2]string{
		"an empty list":                {sourcesText, sourcesText + "package_sources: []\n"},
		"an empty list beside modules": {sourcesText + modules, sourcesText + modules + "package_sources: []\n"},
		"the default written out":      {sourcesText + entry + "}\n", sourcesText + entry + ", release_tag: \"v{version}\"}\n"},
		"another spelling":             {sourcesText + entry + "}\n", sourcesText + "package_sources:\n  - {package: Acme_Kit, repository: acme/kit}\n"},
	} {
		if digest(texts[0]) != digest(texts[1]) {
			t.Errorf("%s changes the digest", name)
		}
	}
	seen := map[string]string{}
	for name, text := range map[string]string{
		"no list":                 sourcesText,
		"no list beside modules":  sourcesText + modules,
		"an entry":                sourcesText + entry + "}\n",
		"an entry beside modules": sourcesText + modules + entry + "}\n",
		"another tag":             sourcesText + entry + ", release_tag: \"{version}\"}\n",
		"another repository":      sourcesText + "package_sources:\n  - {package: acme-kit, repository: acme/other}\n",
		"another package":         sourcesText + "package_sources:\n  - {package: acme-kits, repository: acme/kit}\n",
	} {
		found := digest(text)
		if other, taken := seen[found]; taken {
			t.Errorf("%s and %s have the same digest", name, other)
		}
		seen[found] = name
	}
}

func TestTheRepositoryOfAPackageIsTheOneThePolicyNames(t *testing.T) {
	t.Parallel()

	parsed := parse(t, packagesText)
	for name, test := range map[string]struct {
		update facts.Update
		want   string
	}{
		"listed":                    {facts.Update{Datasource: facts.PyPI, Package: "Acme_Kit"}, "acme/kit"},
		"not listed":                {facts.Update{Datasource: facts.PyPI, Package: "acme-other"}, ""},
		"a module of that name":     {facts.Update{Datasource: facts.Go, Package: "acme-kit"}, ""},
		"an image of that name":     {facts.Update{Datasource: facts.Container, Package: "acme-kit"}, ""},
		"a package named as a path": {facts.Update{Datasource: facts.PyPI, Package: "github.com/acme/lib"}, ""},
	} {
		if repository, known := parsed.ReleaseRepository(test.update); repository != test.want || known != (test.want != "") {
			t.Errorf("%s: repository = %q, %t, want %q", name, repository, known, test.want)
		}
	}
}
