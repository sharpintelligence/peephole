package usage_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/usage"
)

func TestFind(t *testing.T) {
	t.Parallel()

	gone := []string{"curl", "/usr/bin/curl", "info", "python3", "/bin/sh", "date", "./server", "/app/server"}
	const workload = "apiVersion: v1\nkind: Pod\n"
	const container = workload + "spec:\n  containers:\n    - image: registry.example/web:1.2@sha256:abc\n"
	for _, test := range []struct {
		name, file, content string
		uses, unclear       string
		notUnderstood       string
		known               bool
	}{
		{"nothing", "a.yaml", container, "", "", "", true},
		{"command", "a.yaml", container + "      command: [python3, -m, app]\n", "python3:command", "", "", true},
		{"argument that only looks like a program", "a.yml", container + "      args: [--log-level, info]\n", "", "", "", true},
		{"argument of an entrypoint", "a.yaml", container + "      args: [date]\n", "date:args", "", "", true},
		{"absolute path in an argument", "a.yaml", container + "      args: [--shell=/bin/sh]\n", "/bin/sh:args", "", "", true},
		{"probe", "a.yaml", container + "      readinessProbe:\n        exec:\n          command: [sh, -c, 'curl -f localhost']\n", "curl:readinessProbe", "", "", true},
		{"hook", "a.yaml", container + "      lifecycle: {preStop: {exec: {command: [/usr/bin/curl, x]}}}\n", "/usr/bin/curl:lifecycle", "", "", true},
		{"another container", "a.yaml", workload + "a:\n  - image: registry.example/other:1\n    command: [python3]\n  - image: registry.example/web:2\n", "", "", "", true},
		{"script in the same file", "a.yaml", container + "---\ndata:\n  run.sh: |\n    #!/bin/sh\n    set -e\n    python3 x\n", "/bin/sh:a script python3:a script", "", "", true},
		{"compose", "compose.yaml", "services:\n  web:\n    image: registry.example/web\n    entrypoint: python3 app.py\n    healthcheck: {test: [CMD-SHELL, 'curl x || exit 1']}\n", "python3:entrypoint curl:healthcheck", "", "", true},
		{"chart values", "values-prod.yaml", "image: {registry: registry.example, repository: web, tag: '1'}\ncommand: [date]\n", "date:command", "", "", true},
		{"chart values with the digest in the tag", "values.yaml", "image: {repository: registry.example/web, tag: '1@sha256:abc'}\ncommand: [date]\n", "date:command", "", "", true},
		{"chart values with image and tag side by side", "values.yaml", "image: registry.example/web\ntag: '1'\ncommand: [date]\n", "date:command", "", "", true},
		{"chart values with registry and repository side by side", "values.yaml", "registry: registry.example\nrepository: web\ntag: '1'\ncommand: [date]\n", "date:command", "", "", true},
		{"chart values that name the image by its name", "values.yaml", "image: {name: registry.example/web, tag: '1'}\ncommand: [date]\n", "date:command", "", "", true},
		{"chart values that can be read in two ways", "values.yaml", "image: {registry: other.example, repository: registry.example/web, tag: '1'}\ncommand: [date]\n", "date:command", "", "", true},
		{"a name that is only a label", "values.yaml", "name: registry.example/web\ncommand: [date]\n", "", "", "", false},
		{"kind nobody knows", "a.yaml", "apiVersion: ci.example/v1\nkind: Pipeline\nsteps:\n  - image: registry.example/web:1\n    command: [python3]\n", "", "", "", false},
		{"anchor", "a.yaml", workload + "x: &c [python3]\na: {image: registry.example/web, command: *c}\n", "", "", "", false},
		{"named twice", "a.yaml", container + "      command: [python3, python3]\n---\n" + container + "      command: [python3]\n", "python3:command", "", "", true},
		{name: "relative to the image's directory", file: "a.yaml", content: container + "      command: [./server]\n", uses: "./server:command", known: true},
		{name: "relative in a shell", file: "a.yaml", content: container + "      command: [sh, -c, './server --x']\n", uses: "./server:command", known: true},
		{name: "relative to the container's directory", file: "a.yaml", content: container + "      command: [./server]\n      workingDir: /app\n", uses: "/app/server:command", known: true},
		{name: "another directory", file: "a.yaml", content: container + "      command: [./server]\n      workingDir: /srv\n", known: true},
		{name: "directory of Compose", file: "compose.yaml", content: "services: {a: {image: registry.example/web, command: ./server, working_dir: /app}}\n", uses: "/app/server:command", known: true},
		{name: "after a change of user", file: "a.yaml", content: container + "      command: [gosu, app, python3]\n", uses: "python3:command", known: true},
		{name: "after a change of directory", file: "a.yaml", content: container + "      command: [sh, -c, 'cd /x && ./server']\n", notUnderstood: "./server:command", known: true},
		{name: "in a variable", file: "a.yaml", content: container + "      command: [$(APP)]\n", notUnderstood: "$(APP):command", known: true},
		{name: "outside the directory", file: "a.yaml", content: container + "      command: [../server]\n", notUnderstood: "./../server:command", known: true},
		{name: "directory of a Dockerfile", file: "Dockerfile", content: "FROM registry.example/web\nWORKDIR /app\nCMD [\"./server\"]\n", uses: "/app/server:CMD", known: true},
		{name: "directory below an unknown one", file: "Dockerfile", content: "FROM registry.example/web\nWORKDIR app\nCMD [\"./server\"]\n", notUnderstood: "./server:CMD", known: true},
		{"image not found", "kustomization.yaml", "images:\n  - {name: registry.example/web, newTag: 2}\n", "", "", "", false},
		{"kustomize with a digest", "kustomization.yaml", "images:\n  - {name: registry.example/web, newTag: v2, digest: abc}\ncommand: [date]\n", "", "", "", false},
		{"template", "a.yaml", container + "{{ if }}", "", "", "", false},
		{"Dockerfile", "Dockerfile", "FROM registry.example/web\nRUN make\ncmd [\"python3\", \\\n \"x\"]\nHEALTHCHECK --interval=5s CMD curl x\n", "python3:CMD curl:HEALTHCHECK", "", "", true},
		{"Dockerfile that installs it", "Dockerfile", "FROM registry.example/web\nRUN apk add python3\nENTRYPOINT python3 x\n", "", "python3:ENTRYPOINT", "", true},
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
			if got := list(result.NotUnderstood); got != test.notUnderstood {
				t.Errorf("not understood = %q, want %q", got, test.notUnderstood)
			}
			if got := list(result.Unclear); got != test.unclear {
				t.Errorf("unclear = %q, want %q", got, test.unclear)
			}
		})
	}
}
