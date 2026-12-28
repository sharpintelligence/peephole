package policy_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/policy"
)

const sourcesText = policyText + `
release_sources:
  - {image: docker.io/library/nginx, repository: nginx/nginx, image_tag: "{version}-alpine*", release_tag: "release-{version}"}
  - {image: quay.io/acme/web, repository: acme/web}
`

func TestReleaseSourceOfAnImage(t *testing.T) {
	t.Parallel()

	parsed := parse(t, sourcesText)
	for _, name := range []string{"nginx", "docker.io/nginx", "index.docker.io/library/nginx"} {
		if source, found := parsed.ReleaseSource(name); !found || source.Repository != "nginx/nginx" {
			t.Errorf("%s: source = %+v", name, source)
		}
	}
	if _, found := parsed.ReleaseSource("docker.io/acme/nginx"); found {
		t.Error("another image has the same source")
	}
}

func TestVersionsInTags(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ pattern, tag, want string }{
		{"", "1.2.3", "1.2.3"},
		{"", "v1.2.3", "1.2.3"},
		{"", "1.2.3-alpine", ""},
		{"", "latest", ""},
		{"v{version}", "v1.2.3", "1.2.3"},
		{"v{version}", "1.2.3", ""},
		{"{version}-alpine", "1.2.3-alpine", "1.2.3"},
		{"{version}-alpine", "1.2.3-alpine3.22", ""},
		{"{version}-alpine*", "1.2.3-alpine3.22", "1.2.3"},
		{"{version}-alpine*", "1.2.3-alpine", "1.2.3"},
		{"{version}-alpine*", "1.2.3-slim", ""},
		{"{version}*", "1.2.3", "1.2.3"},
		{"{version}*", "1.2.3.", "1.2.3"},
		{"{version}*", "latest", ""},
		{"chart/{version}", "chart/1.2", "1.2"},
	} {
		source := policy.ReleaseSource{ImageTag: test.pattern}
		if got, found := source.VersionOfImage(test.tag); found != (test.want != "") || found && got != test.want {
			t.Errorf("%q in %q = %q, %t", test.pattern, test.tag, got, found)
		}
	}
}

func TestReleaseSourcesAreValidated(t *testing.T) {
	t.Parallel()

	const good = "{image: quay.io/acme/web, repository: acme/web}"
	for name, test := range map[string]struct{ entries, want string }{
		"short name":           {"[{image: nginx, repository: nginx/nginx}]", "canonical form"},
		"upper case":           {"[{image: quay.io/Acme/web, repository: acme/web}]", "canonical form"},
		"pattern":              {"[{image: \"quay.io/acme/*\", repository: acme/web}]", "canonical form"},
		"no name":              {"[{repository: acme/web}]", "canonical form"},
		"listed twice":         {"[" + good + ", " + good + "]", "listed twice"},
		"another host":         {"[{image: quay.io/acme/web, repository: \"https://example.com/acme/web\"}]", "not owner/name"},
		"one pattern":          {"[{image: quay.io/acme/web, repository: acme/web, image_tag: \"{version}-alpine\"}]", "belong together"},
		"no version":           {"[{image: quay.io/acme/web, repository: acme/web, image_tag: latest, release_tag: \"v{version}\"}]", "image_tag needs {version}"},
		"two versions":         {"[{image: quay.io/acme/web, repository: acme/web, image_tag: \"{version}\", release_tag: \"{version}-{version}\"}]", "release_tag needs {version}"},
		"star in the middle":   {"[{image: quay.io/acme/web, repository: acme/web, image_tag: \"*{version}\", release_tag: \"v{version}\"}]", "image_tag needs {version}"},
		"open release tag":     {"[{image: quay.io/acme/web, repository: acme/web, image_tag: \"{version}\", release_tag: \"v{version}*\"}]", "must not end in *"},
		"underscores in image": {"[{image: quay.io/acme/web, repository: acme/web, image_tag: \"{version_}\", release_tag: \"v{version}\"}]", "image_tag needs {version}"},
		"unknown field":        {"[{image: quay.io/acme/web, repository: acme/web, label: true}]", "label"},
		"host with a scheme":   {forgejoEntry("https://codeberg.org"), "only lowercase letters"},
		"host with a port":     {forgejoEntry("codeberg.org:443"), "only lowercase letters"},
		"host with a path":     {forgejoEntry("codeberg.org/forgejo"), "only lowercase letters"},
		"host in upper case":   {forgejoEntry("Codeberg.org"), "only lowercase letters"},
		"host with a pattern":  {forgejoEntry("\"*.codeberg.org\""), "only lowercase letters"},
		"host with a user":     {forgejoEntry("user@codeberg.org"), "only lowercase letters"},
		"host of six":          {forgejoEntry("\"[2001:db8::1]\""), "only lowercase letters"},
		"host of one label":    {forgejoEntry("localhost"), "not a full host name"},
		"host ending in a dot": {forgejoEntry("codeberg.org."), "not a full host name"},
		"host with a gap":      {forgejoEntry("codeberg..org"), "not a full host name"},
		"host label in dashes": {forgejoEntry("-codeberg.org"), "not a full host name"},
		"host that is numbers": {forgejoEntry("192.0.2.7"), "is an address"},
		"host of GitHub":       {forgejoEntry("github.com"), "not a Forgejo server"},
		"host below GitHub":    {forgejoEntry("api.github.com"), "not a Forgejo server"},
		"changelog and a host": {"[{image: quay.io/acme/web, repository: acme/web, forgejo: codeberg.org, changelog: NEWS}]", "changelog and forgejo exclude each other"},
		"changelog no path":    {"[{image: quay.io/acme/web, repository: acme/web, changelog: ../NEWS}]", "release_sources of quay.io/acme/web: changelog \"../NEWS\" must be the path of one file"},
		"host and a full path": {"[{image: quay.io/acme/web, repository: codeberg.org/acme/web, forgejo: codeberg.org}]", "not owner/name"},
	} {
		if _, err := policy.Parse([]byte(policyText + "release_sources: " + test.entries + "\n")); !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}
}

func TestAChangelogIsThePathOfOneFile(t *testing.T) {
	t.Parallel()

	longest := strings.Repeat("a", 200)
	for path, valid := range map[string]bool{
		"CHANGELOG.md": true, "docs/changes/v1.x_notes-2.md": true, "NEWS": true, ".github/CHANGES": true, "a..b/c": true, longest: true,
		longest + "a": false, "/CHANGELOG.md": false, "docs/": false, "docs//NEWS": false, "./NEWS": false, "docs/./NEWS": false, "docs/../NEWS": false, "..": false, ".": false,
		`docs\NEWS`: false, "docs/*.md": false, "NEWS?ref=main": false, "NEWS#1": false, "NEWS%2e": false, "my notes.md": false, "NEWS\n": false, "https://example.com/NEWS": false, "Änderungen": false,
	} {
		for list, entry := range map[string]string{
			"release_sources": "{image: quay.io/acme/web, repository: acme/web, changelog: %q}",
			"module_sources":  "{module: github.com/acme/web, changelog: %q}",
		} {
			parsed, err := policy.Parse([]byte(policyText + list + ": [" + fmt.Sprintf(entry, path) + "]\n"))
			if valid && err != nil || !valid && (!errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), "must be the path of one file")) {
				t.Errorf("%s, %q: error = %v", list, path, err)
			}
			if !valid {
				continue
			}
			source, known := parsed.ReleaseSource("quay.io/acme/web")
			if list == "module_sources" {
				source, known = parsed.ModuleSource("github.com/acme/web")
			}
			if !known || source.Changelog != path {
				t.Errorf("%s, %q: source = %+v, %t", list, path, source, known)
			}
		}
	}
}

func forgejoEntry(host string) string {
	return "[{image: quay.io/acme/web, repository: acme/web, forgejo: " + host + "}]"
}

func TestAReleaseSourceCanBeOnAForgejoHost(t *testing.T) {
	t.Parallel()

	for _, host := range []string{"codeberg.org", "code.forge-jo.example", "git.1a.example"} {
		parsed := parse(t, policyText+"release_sources: "+forgejoEntry(host)+"\n")
		source, found := parsed.ReleaseSource("quay.io/acme/web")
		if !found || source.Forgejo != host || source.Repository != "acme/web" || source.Key() != host+"/acme/web" {
			t.Errorf("%s: source = %+v with key %q", host, source, source.Key())
		}
	}
	if key := (policy.ReleaseSource{Repository: "acme/web"}).Key(); key != "acme/web" {
		t.Errorf("key on GitHub = %q", key)
	}
	for key, valid := range map[string]bool{
		"acme/web": true, "codeberg.org/acme/web": true, "code.forge.example/acme/web.git": true,
		"": false, "acme": false, "codeberg.org": false, "codeberg.org/acme": false, "codeberg/acme/web": false, "codeberg.org/acme/web/api": false,
		"github.com/acme/web": false, "codeberg.org:443/acme/web": false, "https://codeberg.org/acme/web": false, "Codeberg.org/acme/web": false, "192.0.2.7/acme/web": false,
	} {
		if policy.ValidSourceKey(key) != valid {
			t.Errorf("%q is a key: %t, want %t", key, !valid, valid)
		}
	}
}

// TestReleaseSourcesDigestStaysForListsWithoutAHost fixes the digest of a list
// from before sources could name a host. Another value would end every open
// review of every installation at its next start.
func TestReleaseSourcesDigestStaysForListsWithoutAHost(t *testing.T) {
	t.Parallel()

	const before = "sha256:ebbe9b5e08ff62e8fde1b3f544287eb04200b9756b16ca0c4ee4f957beb408ad"
	found, err := parse(t, sourcesText).ReleaseSourcesDigest()
	if err != nil || found != before {
		t.Errorf("digest = %s, %v, want %s", found, err, before)
	}
	named, err := parse(t, sourcesText+"  - {image: quay.io/acme/api, repository: acme/api, changelog: NEWS}\n").ReleaseSourcesDigest()
	if other, otherErr := parse(t, sourcesText+"  - {image: quay.io/acme/api, repository: acme/api, changelog: OLDS}\n").ReleaseSourcesDigest(); err != nil || otherErr != nil || named == other {
		t.Errorf("two changelog files have the digests %s and %s, %v, %v", named, other, err, otherErr)
	}
	onForgejo, err := parse(t, sourcesText+"  - {image: quay.io/acme/api, repository: acme/api, forgejo: codeberg.org}\n").ReleaseSourcesDigest()
	onGitHub, other := parse(t, sourcesText+"  - {image: quay.io/acme/api, repository: acme/api}\n").ReleaseSourcesDigest()
	if err != nil || other != nil || onForgejo == onGitHub || onGitHub == named || onForgejo == found {
		t.Errorf("digest with a host = %s, without = %s, %v, %v", onForgejo, onGitHub, err, other)
	}
}

func TestReleaseSourcesDigestFollowsTheList(t *testing.T) {
	t.Parallel()

	digest := func(text string) string {
		found, err := parse(t, text).ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if digest(sourcesText) != digest(sourcesText+"# a comment\n") || digest(sourcesText) == digest(policyText) {
		t.Error("the digest does not follow the list")
	}
}

func TestVersionsInReleaseTags(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		pattern, tag, version string
		plain                 bool
	}{
		{"", "v1.2.3", "1.2.3", true},
		{"", "1.2.3", "1.2.3", true},
		{"", "v1.2.3-hotfix1", "1.2.3", false},
		{"", "nightly", "", false},
		{"release-{version}", "release-1.2", "1.2", true},
		{"release-{version}", "v1.2", "", false},
		{"{version}-ce", "1.2-ce", "1.2", true},
		{"{version}-ce", "1.2-ee", "1.2", false},
		{"REL_{version_}", "REL_18_1", "18.1", true},
		{"REL_{version_}", "REL_18_BETA1", "18", false},
		{"go{version}", "go1.26rc1", "1.26", false},
	} {
		source := policy.ReleaseSource{ReleaseTag: test.pattern}
		if found, plain := source.VersionOfRelease(test.tag); found != test.version || plain != test.plain {
			t.Errorf("%q in %q = %q, %t", test.pattern, test.tag, found, plain)
		}
	}
	if prefixes := (policy.ReleaseSource{ReleaseTag: "REL_{version_}"}).ReleasePrefixes("18.1"); len(prefixes) != 1 || prefixes[0] != "REL_18_1" {
		t.Errorf("prefixes = %v", prefixes)
	}
	if prefixes := (policy.ReleaseSource{ReleaseTag: "release-{version}"}).ReleasePrefixes("1.2"); len(prefixes) != 1 || prefixes[0] != "release-1.2" {
		t.Errorf("prefixes = %v", prefixes)
	}
}

func TestSpellings(t *testing.T) {
	t.Parallel()

	for pattern, want := range map[string][]string{
		"": {""}, "v{version}": {"v{version}", "{version}"}, "{version}": {"{version}", "v{version}"},
		"release-v{version}-ce": {"release-v{version}-ce", "release-{version}-ce"}, "REL_{version_}": {"REL_{version_}", "REL_v{version_}"},
	} {
		var got []string
		for _, spelling := range (policy.ReleaseSource{Image: "web", Repository: "acme/web", ReleaseTag: pattern}).Spellings() {
			if spelling.Image != "web" || spelling.Repository != "acme/web" {
				t.Errorf("%q: another source %+v", pattern, spelling)
			}
			got = append(got, spelling.ReleaseTag)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: spellings %q, want %q", pattern, got, want)
		}
	}
}
