package change_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestPins(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)
	for _, test := range []struct {
		name, path, text string
		want             change.Pin
	}{
		{"in prose", "notes.md", "We run `acme/web:1.2`.", change.Pin{Name: "acme/web", Tag: "1.2", Line: 1}},
		{"digest only", "Dockerfile", "#\nFROM web@" + digest, change.Pin{Name: "web", Digest: digest, Line: 2}},
		{"registry with a port", "x.txt", "reg.example:5000/a/b:1", change.Pin{Name: "reg.example:5000/a/b", Tag: "1", Line: 1}},
		{"separate keys", "v.yaml", "a:\n  registry: quay.io\n  repository: acme/web\n  tag: \"1.2\"", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 2}},
		{"digest in the tag", "v.yaml", "repository: web\ntag: 1.2@" + digest, change.Pin{Name: "web", Tag: "1.2", Digest: digest, Line: 1}},
		{"digest without its algorithm", "v.yaml", "name: web\ntag: 1.2\ndigest: " + strings.Repeat("a", 64), change.Pin{Name: "web", Tag: "1.2", Digest: digest, Line: 1}},
		{"registry twice, first reading", "v.yaml", "registry: a.example\nrepository: a.example/web\ntag: 1.2", change.Pin{Name: "a.example/web", Tag: "1.2", Line: 1}},
		{"registry twice, second reading", "v.yaml", "registry: a.example\nrepository: b.example/web\ntag: 1.2", change.Pin{Name: "a.example/b.example/web", Tag: "1.2", Line: 1}},
		{"two digests, first reading", "v.yaml", "repository: web\ntag: 1.2@" + digest + "\ndigest: sha256:" + strings.Repeat("b", 64), change.Pin{Name: "web", Tag: "1.2", Digest: digest, Line: 1}},
		{"two digests, second reading", "v.yaml", "repository: web\ntag: 1.2@sha256:" + strings.Repeat("b", 64) + "\ndigest: " + digest, change.Pin{Name: "web", Tag: "1.2", Digest: digest, Line: 1}},
		{"repository and image together", "v.yaml", "repository: quay.io/acme\nimage: web\ntag: 1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"repository and name together", "v.yaml", "repository: quay.io/acme\nname: web\ntag: 1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"name beside a repository", "v.yaml", "repository: mirror\nname: quay.io/acme/web\ntag: 1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"registry beside a whole image", "v.yaml", "registry: quay.io\nimage: acme/web:1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"registry beside a whole repository", "v.yaml", "registry: quay.io\nrepository: acme/web:1.2@" + digest, change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Digest: digest, Line: 1}},
		{"repository beside a whole image", "v.yaml", "repository: quay.io/acme\nimage: web:1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"registry with a slash", "v.yaml", "registry: quay.io/\nrepository: acme/web\ntag: 1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"repository with a slash", "v.yaml", "repository: quay.io/acme/\nname: web\ntag: 1.2", change.Pin{Name: "quay.io/acme/web", Tag: "1.2", Line: 1}},
		{"local registry twice", "v.yaml", "registry: mirror\nrepository: localhost/web\ntag: 1.2", change.Pin{Name: "localhost/web", Tag: "1.2", Line: 1}},
		{"tag that ends in @", "v.yaml", "repository: web\ntag: 1.2@", change.Pin{Name: "web", Tag: "1.2", Line: 1}},
		{"alias", "v.yaml", "v: &v \"1.2\"\na: {repository: web, tag: *v}", change.Pin{Name: "web", Tag: "1.2", Line: 2}},
		{"merged mapping", "v.yaml", "base: &base {repository: web}\na:\n  <<: *base\n  tag: \"1.2\"", change.Pin{Name: "web", Tag: "1.2", Line: 3}},
		{"merged mappings", "v.yaml", "a: &a {repository: web}\nb: &b {tag: \"9\"}\nc:\n  <<: [*a, *b]\n  tag: \"1.2\"", change.Pin{Name: "web", Tag: "1.2", Line: 4}},
		{"second document", "v.yml", "a: 1\n---\nnewName: web\nnewTag: v3", change.Pin{Name: "web", Tag: "v3", Line: 3}},
	} {
		if found := change.Pins(test.path, []byte(test.text)); !slices.Contains(found, test.want) {
			t.Errorf("%s: pins = %+v, want %+v", test.name, found, test.want)
		}
	}
	for name, text := range map[string]string{"template": "image:\n  repository: web\n  tag: {{ .Values.tag }}", "not YAML": "a: [", "no name": "tag: 1.2"} {
		for _, found := range change.Pins("x.yaml", []byte(text)) {
			if found.Name == "web" {
				t.Errorf("%s: found %+v", name, found)
			}
		}
	}
	if found := change.Pins("x.txt", []byte("repository: web\ntag: 1.2")); len(found) != 0 {
		t.Errorf("pins outside YAML = %+v", found)
	}
}

func TestPinsEndsOnAMappingThatContainsItself(t *testing.T) {
	t.Parallel()

	change.Pins("v.yaml", []byte("a: &a\n  <<: *a\n  repository: web\n  tag: 1.2\n"))
}
