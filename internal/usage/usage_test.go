package usage_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestFind(t *testing.T) {
	t.Parallel()

	gone := []string{"curl", "/usr/bin/curl", "info", "python3", "/bin/sh", "date"}
	const workload = "apiVersion: v1\nkind: Pod\n"
	const container = workload + "spec:\n  containers:\n    - image: registry.example/web:1.2@sha256:abc\n"
	for _, test := range []struct {
		name, file, content string
		uses, unclear       string
		known               bool
	}{
		{"nothing", "a.yaml", container, "", "", true},
		{"command", "a.yaml", container + "      command: [python3, -m, app]\n", "python3:command", "", true},
		{"argument that only looks like a program", "a.yml", container + "      args: [--log-level, info]\n", "", "", true},
		{"argument of an entrypoint", "a.yaml", container + "      args: [date]\n", "date:args", "", true},
		{"absolute path in an argument", "a.yaml", container + "      args: [--shell=/bin/sh]\n", "/bin/sh:args", "", true},
		{"probe", "a.yaml", container + "      readinessProbe:\n        exec:\n          command: [sh, -c, 'curl -f localhost']\n", "curl:readinessProbe", "", true},
		{"hook", "a.yaml", container + "      lifecycle: {preStop: {exec: {command: [/usr/bin/curl, x]}}}\n", "/usr/bin/curl:lifecycle", "", true},
		{"another container", "a.yaml", workload + "a:\n  - image: registry.example/other:1\n    command: [python3]\n  - image: registry.example/web:2\n", "", "", true},
		{"script in the same file", "a.yaml", container + "---\ndata:\n  run.sh: |\n    #!/bin/sh\n    set -e\n    python3 x\n", "/bin/sh:a script python3:a script", "", true},
		{"compose", "compose.yaml", "services:\n  web:\n    image: registry.example/web\n    entrypoint: python3 app.py\n    healthcheck: {test: [CMD-SHELL, 'curl x || exit 1']}\n", "python3:entrypoint curl:healthcheck", "", true},
		{"chart values", "values-prod.yaml", "image: {registry: registry.example, repository: web, tag: '1'}\ncommand: [date]\n", "date:command", "", true},
		{"kind nobody knows", "a.yaml", "apiVersion: ci.example/v1\nkind: Pipeline\nsteps:\n  - image: registry.example/web:1\n    command: [python3]\n", "", "", false},
		{"anchor", "a.yaml", workload + "x: &c [python3]\na: {image: registry.example/web, command: *c}\n", "", "", false},
		{"named twice", "a.yaml", container + "      command: [python3, python3]\n---\n" + container + "      command: [python3]\n", "python3:command", "", true},
		{"image not found", "kustomization.yaml", "images:\n  - {name: registry.example/web, newTag: 2}\n", "", "", false},
		{"template", "a.yaml", container + "{{ if }}", "", "", false},
		{"Dockerfile", "Dockerfile", "FROM registry.example/web\nRUN make\ncmd [\"python3\", \\\n \"x\"]\nHEALTHCHECK --interval=5s CMD curl x\n", "python3:CMD curl:HEALTHCHECK", "", true},
		{"Dockerfile that installs it", "Dockerfile", "FROM registry.example/web\nRUN apk add python3\nENTRYPOINT python3 x\n", "", "python3:ENTRYPOINT", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result := usage.Find(test.file, []byte(test.content), "registry.example/web", gone)
			list := func(uses []usage.Use) string {
				var texts []string
				for _, use := range uses {
					texts = append(texts, fmt.Sprintf("%s:%s", use.Program, use.Place))
				}
				return strings.Join(texts, " ")
			}
			if got := list(result.Uses); got != test.uses || result.Known != test.known {
				t.Errorf("uses = %q, known = %t, want %q and %t", got, result.Known, test.uses, test.known)
			}
			if got := list(result.Unclear); got != test.unclear {
				t.Errorf("unclear = %q, want %q", got, test.unclear)
			}
		})
	}
}
