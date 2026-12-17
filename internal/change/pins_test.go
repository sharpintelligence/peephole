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
