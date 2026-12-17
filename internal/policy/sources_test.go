package policy_test

import (
	"errors"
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
	} {
		if _, err := policy.Parse([]byte(policyText + "release_sources: " + test.entries + "\n")); !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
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

func TestOtherSpelling(t *testing.T) {
	t.Parallel()

	for pattern, want := range map[string]string{"": "", "v{version}": "{version}", "{version}": "v{version}", "release-v{version}-ce": "release-{version}-ce", "REL_{version_}": "REL_v{version_}"} {
		if got := (policy.ReleaseSource{ReleaseTag: pattern}).OtherSpelling().ReleaseTag; got != want {
			t.Errorf("%q: other spelling %q, want %q", pattern, got, want)
		}
	}
}
