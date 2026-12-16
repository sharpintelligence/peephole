package change_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
)

var (
	oldDigest = "sha256:" + strings.Repeat("a", 64)
	newDigest = "sha256:" + strings.Repeat("b", 64)
	oldCommit = strings.Repeat("a", 40)
	newCommit = strings.Repeat("b", 40)
	oldHash   = strings.Repeat("c", 64)
	newHash   = strings.Repeat("d", 64)
	oldSum    = "h1:" + strings.Repeat("A", 43) + "="
	newSum    = "h1:" + strings.Repeat("B", 43) + "="
	newModSum = "h1:" + strings.Repeat("C", 43) + "="
	oldSRI    = "sha512-" + strings.Repeat("A", 86) + "=="
	newSRI    = "sha512-" + strings.Repeat("B", 86) + "=="

	values = strings.NewReplacer(
		"{old}", oldDigest, "{new}", newDigest, "{oldcommit}", oldCommit, "{newcommit}", newCommit, "{oldhash}", oldHash, "{newhash}", newHash,
		"{oldsum}", oldSum, "{newsum}", newSum, "{newmodsum}", newModSum, "{oldsri}", oldSRI, "{newsri}", newSRI,
	)
)

func modified(path, patch string) change.File {
	file := change.File{Path: path, Status: "modified", Patch: "@@ -1,9 +1,9 @@\n" + values.Replace(strings.Trim(patch, "\n"))}
	for _, text := range strings.Split(file.Patch, "\n")[1:] {
		switch {
		case strings.HasPrefix(text, "+"):
			file.Additions++
		case strings.HasPrefix(text, "-"):
			file.Deletions++
		}
	}
	return file
}

func summarize(update facts.Update) string {
	text := fmt.Sprintf("%s %s %s->%s %s", update.Datasource, update.Package, update.OldVersion, update.NewVersion, update.Kind)
	if update.Registry != "" {
		text += " from " + update.Registry
	}
	if update.NewDigest != "" {
		text += " digest"
	}
	if len(update.Hashes) > 0 {
		text += fmt.Sprintf(" hashes=%d", len(update.Hashes))
	}
	if update.Indirect {
		text += " indirect"
	}
	return text
}

type expectation struct {
	name       string
	files      []change.File
	updates    []string
	unexpected []string
}

func check(t *testing.T, tests []expectation) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			result := change.Analyze(test.files)
			var updates, unexpected []string
			for _, update := range result.Updates {
				updates = append(updates, summarize(update))
			}
			for _, line := range result.Unexpected {
				unexpected = append(unexpected, strings.TrimSpace(line.Text))
			}
			if !slices.Equal(updates, test.updates) {
				t.Errorf("updates =\n%s\nwant\n%s", strings.Join(updates, "\n"), strings.Join(test.updates, "\n"))
			}
			for index, text := range test.unexpected {
				test.unexpected[index] = values.Replace(text)
			}
			if !slices.Equal(unexpected, test.unexpected) {
				t.Errorf("unexpected =\n%s\nwant\n%s", strings.Join(unexpected, "\n"), strings.Join(test.unexpected, "\n"))
			}
			if len(result.Incomplete) > 0 {
				t.Errorf("incomplete = %v", result.Incomplete)
			}
		})
	}
}

func TestPins(t *testing.T) {
	t.Parallel()

	one := func(path, patch string) []change.File { return []change.File{modified(path, patch)} }
	check(t, []expectation{
		{"image with a digest", one("deploy/web.yaml", `
         containers:
-          image: registry.example/acme/web:1.2.3@{old}
+          image: registry.example/acme/web:1.2.4@{new}
`), []string{"docker registry.example/acme/web 1.2.3->1.2.4 patch digest"}, nil},
		{"new digest of the same tag", one("compose.yaml", `
-    image: "cache:8-alpine@{old}"
+    image: "cache:8-alpine@{new}"
`), []string{"docker cache 8-alpine->8-alpine digest digest"}, nil},
		{"Dockerfile", one("Dockerfile", `
-FROM --platform=$BUILDPLATFORM toolchain:1.27.4@{old} AS build
+FROM --platform=$BUILDPLATFORM toolchain:1.27.5@{new} AS build
`), []string{"docker toolchain 1.27.4->1.27.5 patch digest"}, nil},
		{"pinned image in a makefile", one("Makefile", `
-LINT = registry.example/lint:2.1.0@{old}
+LINT = registry.example/lint:2.2.0@{new}
`), []string{"docker registry.example/lint 2.1.0->2.2.0 minor digest"}, nil},
		{"image renamed", one("deploy/web.yaml", `
-  image: registry.example/acme/web:1.2.3
+  image: registry.example/mallory/web:1.2.4
`), nil, []string{"image: registry.example/mallory/web:1.2.4"}},
		{"argument changed next to an image", one("Dockerfile", `
-COPY --from=tools:1.0.0 /bin/a /bin/a
+COPY --from=tools:1.0.1 /bin/b /bin/a
`), nil, []string{"COPY --from=tools:1.0.1 /bin/b /bin/a"}},
		{"workflow action", one(".github/workflows/ci.yml", `
-      - uses: acme/checkout@{oldcommit} # v4.1.0
+      - uses: acme/checkout@{newcommit} # v4.2.0
`), []string{"github acme/checkout v4.1.0->v4.2.0 minor digest"}, nil},
		{"workflow action by tag", one(".github/workflows/ci.yml", `
-        uses: acme/tools/lint@v4
+        uses: acme/tools/lint@v5
`), []string{"github acme/tools v4->v5 major"}, nil},
		{"annotated version", one("Makefile", `
 # renovate: datasource=docker depName=acme/cue versioning=docker
-CUE_VERSION ?= 0.18.0@{old}
+CUE_VERSION ?= 0.18.1@{new}
`), []string{"docker acme/cue 0.18.0->0.18.1 patch digest"}, nil},
		{"annotation prefers the package name", one("tools.env", `
 # renovate: datasource=github-releases depName=tool packageName=acme/tool
-TOOL=v1.0.0
+TOOL=v1.0.1
`), []string{"github acme/tool v1.0.0->v1.0.1 patch"}, nil},
		{"annotation of an unknown datasource", one("tools.env", `
 # renovate: datasource=custom.thing depName=tool
-TOOL=v1.0.0
+TOOL=v1.0.1
`), []string{"unknown tools.env: TOOL v1.0.0->v1.0.1 patch"}, nil},
		{"changed annotation", one("tools.env", `
-# renovate: datasource=docker depName=acme/tool
-TOOL=v1.0.0
+# renovate: datasource=docker depName=mallory/tool
+TOOL=v1.0.1
`), []string{"unknown tools.env: TOOL v1.0.0->v1.0.1 patch"}, []string{"# renovate: datasource=docker depName=mallory/tool"}},
		{"kustomize tag and digest", one("kustomization.yaml", `
 images:
   - name: other
     newTag: 9.9.9
   - name: web
     newName: registry.example/acme/web
-    newTag: 1.2.3
-    digest: {old}
+    newTag: 1.2.4
+    digest: {new}
   - name: last
     newTag: 8.8.8
`), []string{"docker registry.example/acme/web 1.2.3->1.2.4 patch digest"}, nil},
		{"chart values", one("values.yaml", `
 image:
   registry: registry.example
   repository: acme/web
-  tag: v1.2.3
+  tag: v1.2.4
`), []string{"docker registry.example/acme/web v1.2.3->v1.2.4 patch"}, nil},
		{"OCI chart reference", one("release.yaml", `
     spec:
       url: oci://registry.example/charts/connect
       ref:
-        tag: 2.4.3
+        tag: 2.4.4
   interval: 1h
`), []string{"docker registry.example/charts/connect 2.4.3->2.4.4 patch"}, nil},
		{"chart application", one("app.yaml", `
   source:
     repoURL: https://charts.example/stable
     chart: ingress
-    targetRevision: 4.1.0
+    targetRevision: 4.1.1
`), []string{"helm ingress 4.1.0->4.1.1 patch from https://charts.example/stable"}, nil},
		{"git application", one("app.yaml", `
   source:
     repoURL: https://github.com/acme/manifests.git
-    targetRevision: v4.1.0
+    targetRevision: v4.1.1
`), []string{"github acme/manifests v4.1.0->v4.1.1 patch"}, nil},
		{"application from elsewhere", one("app.yaml", `
   source:
     repoURL: https://git.example/acme/manifests.git
-    targetRevision: v4.1.0
+    targetRevision: v4.1.1
`), []string{"unknown app.yaml: targetRevision v4.1.0->v4.1.1 patch"}, nil},
		{"chart dependency and its lock", []change.File{modified("Chart.yaml", `
 dependencies:
   - name: database
-    version: 1.0.0
+    version: 1.0.1
     repository: https://charts.example/db/
`), modified("Chart.lock", `
 dependencies:
 - name: database
   repository: https://charts.example/db/
-  version: 1.0.0
-digest: {old}
-generated: "2026-01-01T00:00:00.000000Z"
+  version: 1.0.1
+digest: {new}
+generated: "2026-02-01T00:00:00.000000+01:00"
`)}, []string{"helm database 1.0.0->1.0.1 patch from https://charts.example/db"}, nil},
		{"OCI chart dependency", one("Chart.yaml", `
   - name: database
     repository: oci://registry.example/charts
-    version: 1.0.0
+    version: 1.0.1
`), []string{"docker registry.example/charts/database 1.0.0->1.0.1 patch"}, nil},
		{"the chart's own version", one("Chart.yaml", `
 name: shop
-version: 1.0.0
+version: 1.0.1
`), []string{"unknown Chart.yaml: version 1.0.0->1.0.1 patch"}, nil},
		{"tag without an image", one("values.yaml", `
-tag: v1.0.0
+tag: v1.0.1
`), []string{"unknown values.yaml: tag v1.0.0->v1.0.1 patch"}, nil},
		{"tool version", one("mise.toml", `
-linter = "3.31.0"
+linter = "3.32.0"
`), []string{"unknown mise.toml: linter 3.31.0->3.32.0 minor"}, nil},
		{"download address", one("install.sh", `
-curl -O https://dl.example/v1.2.3/tool_1.2.3.tgz
+curl -O https://dl.example/v1.2.4/tool_1.2.4.tgz
`), []string{"unknown install.sh: curl -O https://dl.example/*/tool_*.tgz v1.2.3->v1.2.4 patch"}, nil},
		{"two versions moving apart", one("install.sh", `
-install a-1.2.3 b-2.0.0
+install a-1.2.4 b-2.1.0
`), nil, []string{"install a-1.2.4 b-2.1.0"}},
		{"two digests in one line", one("install.sh", `
-verify {oldhash} {oldcommit}
+verify {newhash} {newcommit}
`), nil, []string{"verify {newhash} {newcommit}"}},
		{"checksum", one("install.sh", `
-SUM={oldhash}
+SUM={newhash}
`), []string{"unknown install.sh: SUM -> digest digest"}, nil},
		{"IP address is not a version", one("config.yaml", `
-server: 10.0.0.1
+server: 203.0.113.9
`), nil, []string{"server: 203.0.113.9"}},
		{"plain number is not a version", one("config.yaml", `
-replicas: 3
+replicas: 0
`), nil, []string{"replicas: 0"}},
		{"line added", one("deploy/web.yaml", `
-  image: registry.example/acme/web:1.2.3
+  image: registry.example/acme/web:1.2.4
+  privileged: true
`), nil, []string{"image: registry.example/acme/web:1.2.3", "image: registry.example/acme/web:1.2.4", "privileged: true"}},
		{"line too long to name", one("data.txt", "-"+strings.Repeat("x", 130)+" 1.0.0\n+"+strings.Repeat("x", 130)+" 1.0.1"), nil, []string{strings.Repeat("x", 130) + " 1.0.1"}},
		{"nothing recognised around a match", one("data.txt", "-a\n+b"), nil, []string{"b"}},
	})
}

func TestWholeFileChangesAreUnexpected(t *testing.T) {
	t.Parallel()

	for _, status := range []string{"added", "removed", "renamed", "changed"} {
		result := change.Analyze([]change.File{{Path: "go.sum", Status: status, Patch: "@@ @@\n+x"}})
		if len(result.Unexpected) != 1 || !strings.Contains(result.Unexpected[0].Text, status) {
			t.Errorf("%s: unexpected = %v", status, result.Unexpected)
		}
	}
}

func TestIncompleteDiffs(t *testing.T) {
	t.Parallel()

	for name, file := range map[string]change.File{
		"no patch, as for binary or very large files": {Additions: 10},
		"fewer lines than GitHub counted":             {Patch: "@@ @@\n-a 1.0\n+a 1.1", Additions: 2, Deletions: 1},
		"text before the first hunk":                  {Patch: "+a 1.1", Additions: 1},
		"unknown line prefix":                         {Patch: "@@ @@\n?a 1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file.Path, file.Status = "deploy/web.yaml", "modified"
			result := change.Analyze([]change.File{file})
			if len(result.Incomplete) != 1 || len(result.Updates) != 0 {
				t.Errorf("result = %+v, want incomplete", result)
			}
		})
	}
}

func TestSecretsAreRecognisedByContent(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"  password: ENC[AES256_GCM,data:abc]", "$ANSIBLE_VAULT;1.1;AES256", "sops:", "kind: Secret", "kind: SealedSecret", "-----BEGIN AGE ENCRYPTED FILE-----"} {
		file := modified("deploy/web.yaml", " "+text+"\n-a: 1.0.0\n+a: 1.0.1")
		if got := change.Analyze([]change.File{file}).SecretFiles; len(got) != 1 {
			t.Errorf("%q was not recognised", text)
		}
	}
	if got := change.Analyze([]change.File{modified("deploy/web.yaml", " kind: SecretStore\n-a: 1.0.0\n+a: 1.0.1\n\\ No newline at end of file")}).SecretFiles; len(got) != 0 {
		t.Errorf("a SecretStore is not a secret: %v", got)
	}
}

func TestVersionsAgree(t *testing.T) {
	t.Parallel()

	updates := []facts.Update{
		{NewVersion: "v1.2.4"},
		{NewVersion: "21.0.13+9.0.LTS"},
		{NewDigest: newCommit},
		{NewVersion: "v0.0.0-20260102030405-dddddddddddd"},
		{NewDigest: newDigest},
	}
	for title, want := range map[string]bool{
		"Update web to v1.2.4":                   true,
		"Update web to 1.2.4":                    true,
		"Update web to v1":                       true,
		"Update web to v1.2":                     true,
		"Update web (1.2.3 → 1.2.4)":             true,
		"Update java (21.0.1 → 21.0.13+9.0.lts)": true,
		"Update all dependencies":                true,
		"Update action digest to bbbbbbb":        true,
		"Update module digest to ddddddd":        true,
		"Update module digest to ddddddde":       false,
		"Update web to v1.2.5":                   false,
		"Update web to v2":                       false,
		"Update action digest to ccccccc":        false,
	} {
		if got := change.VersionsAgree(title, updates); got != want {
			t.Errorf("%q: got %t, want %t", title, got, want)
		}
	}
}
