package usage_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestSettings(t *testing.T) {
	t.Parallel()

	const web = "registry.example/web"
	for name, test := range map[string]struct{ file, content, want string }{
		"container":                            {"a.yaml", "spec:\n  containers:\n    - name: web\n      image: registry.example/web:1@sha256:abc\n      args:\n        - --listen\n      readinessProbe:\n        httpGet: {port: 8080}\n    - name: side\n      image: registry.example/side:1\n      args: [x]\n  volumes: []\n", "3-8"},
		"last container, with text over lines": {"a.yaml", "containers:\n  - image: registry.example/web:1\n    command:\n      - |\n        one\n        two\n\nother: 1\n", "2-7"},
		"chart values":                         {"values.yaml", "web:\n  image:\n    repository: registry.example/web\n    tag: 1.2.3\n  env:\n    PORT: 80\napi:\n  env: {A: 1}\n", "2-6"},
		"registry on its own":                  {"values.yml", "web:\n  image: {registry: registry.example, repository: web, tag: 1.2.3}\n  port: 80\n", "2-3"},
		"compose":                              {"compose.yaml", "services:\n  web:\n    image: registry.example/web:1\n    environment:\n      A: 1\n  db:\n    image: db:1\n", "3-5"},
		"two documents":                        {"a.yaml", "a: 1\n---\nimage: registry.example/web:1\nargs: [x]\n---\nb: 1\n", "3-4"},
		"one line":                             {"a.yaml", "a: 1\nb: [{image: registry.example/web:1, args: [x]}, {image: other:1}]\nc: 1\n", "2"},
		"alias":                                {"a.yaml", "env: &env\n  - {name: A}\nx: 1\nweb:\n  image: registry.example/web:1\n  env: *env\ny: 1\n", "1-2,5-6"},
		"merged, in a circle":                  {"a.yaml", "base: &base\n  args: [x]\n  same: *base\nx: 1\nweb:\n  <<: *base\n  image: registry.example/web:1\n", "1-3,6-7"},
		"another image":                        {"a.yaml", "image: registry.example/website:1\nargs: [x]\n", ""},
		"a name in text":                       {"a.yaml", "description: registry.example/web\nargs: [x]\n", ""},
		"kustomize":                            {"kustomization.yaml", "images:\n  - {name: registry.example/web, newTag: '2'}\n", ""},
		"not YAML":                             {"a.sh", "image: registry.example/web:1\n", ""},
		"broken after the first object":        {"a.yaml", "image: registry.example/web:1\n---\na: [\n", "1-3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := ranges(usage.Settings(test.file, []byte(strings.TrimSuffix(test.content, "\n")), web)); got != test.want {
				t.Errorf("lines = %q, want %q", got, test.want)
			}
		})
	}
}

func ranges(lines []int) string {
	var parts []string
	for len(lines) > 0 {
		length := 1
		for length < len(lines) && lines[length] == lines[0]+length {
			length++
		}
		if length == 1 {
			parts = append(parts, strconv.Itoa(lines[0]))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", lines[0], lines[length-1]))
		}
		lines = slices.Clone(lines[length:])
	}
	return strings.Join(parts, ",")
}
