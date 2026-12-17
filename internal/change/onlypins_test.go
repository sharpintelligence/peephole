package change_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
)

func TestOnlyPins(t *testing.T) {
	t.Parallel()

	const digest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for line, want := range map[string]bool{
		"": true, "   ": true, "---": true,
		"      image: ghcr.io/acme/web:1.2.4" + digest: true, "  - image: 'web:1.2.4'": true, "image: web:1.2.4 # v1.2.4": true, "image: web:1.2.4 # renovate: datasource=docker": true,
		"repository: ghcr.io/acme/web": true, "registry: ghcr.io": true, "tag: 1.2.4": true, "digest: sha256:aa": true, "newTag: 1.2.4": true, "image:": true, "operatorImage: web:1.2.4": true,
		"image: {repository: ghcr.io/acme/web, tag: 1.2.4}": true, "- {name: web, image: web:1.2.4}": true, "- web:1.2.4" + digest: true,
		"FROM web:1.2.4": true, "from --platform=linux/amd64 web:1.2.4 AS build": true,
		"# renovate: datasource=docker": true, "  # v1.2.4": true, "#1.2.4": true,
		"- name: ghcr.io/acme/larder": true, "  - name: registry.example:5000/larder # v1.2.4": true, "- {name: ghcr.io/acme/larder, newTag: 1.2.4}": true,
		"# v1.2.4 is the last with SQLite": false, "- name: larder": false, "- name: postgres": false, "name: ghcr.io/acme/larder": true, "- name: ghcr.io/acme/larder # uses Postgres": false,
		"image: web:1.2.4 # keeps its data in Postgres": false, "- {image: web:1.2.4, args: [--store, postgres]}": false, "image: {repository: web, tag: 1.2.4, store: postgres}": false,
		"args: [--store, postgres]": false, "- {name: STORE, value: postgres}": false, "name: web-postgres": false, "# no SQLite": false, "store: postgres": false, "RUN make": false,
		"imagePullPolicy: Always": false, "- --store=postgres": false, "- postgres": false, "key: [": false, "The shop uses Postgres": false,
	} {
		if got := change.OnlyPins(line); got != want {
			t.Errorf("%q: only pins = %t, want %t", line, got, want)
		}
	}
}
