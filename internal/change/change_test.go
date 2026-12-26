package change_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func image(name, version string) string {
	return name + ":" + version + "@{" + name + ":" + version + "}"
}

func TestUpdates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		file    change.File
		outcome policy.Outcome
		updates []string
	}{
		{"same tag, new content", change.File{Path: "values.yaml", Status: "modified", Regular: true, Before: []byte("image: cache:8@sha256:" + strings.Repeat("a", 64)), After: []byte(fill("image: " + image("cache", "8")))}, policy.Merge, []string{"docker cache 8->8 digest digest in values.yaml"}},
		{"major update", edited("values.yaml", "image: "+image("web", "1.0.0"), "image: "+image("web", "2.0.0")), policy.NeedsPerson, []string{"docker web 1.0.0->2.0.0 major digest in values.yaml"}},
		{"downgrade", edited("values.yaml", "image: "+image("web", "1.2.0"), "image: "+image("web", "1.1.0")), policy.NeedsPerson, []string{"docker web 1.2.0->1.1.0 unknown digest in values.yaml"}},
		{"older build revision", edited("values.yaml", "image: "+image("web", "1.2.3-r5"), "image: "+image("web", "1.2.3-r4")), policy.NeedsPerson, []string{"docker web 1.2.3-r5->1.2.3-r4 unknown digest in values.yaml"}},
		{"another image", edited("values.yaml", "image: "+image("web", "1.0.0"), "image: "+image("evil", "1.0.1")), policy.NeedsPerson, nil},
		{"digest of another image", edited("values.yaml", "image: "+image("web", "1.0.0"), "image: web:1.0.1@{evil:1.0.1}"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"digest removed", edited("values.yaml", "image: "+image("web", "1.0.0"), "image: web:1.0.1"), policy.NeedsPerson, nil},
		{"tag only", edited("values.yaml", "image: web:1.0.0", "image: web:1.0.1"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch in values.yaml"}},
		{"digest only", edited("values.yaml", "image: web@{web:1}", "image: web@{web:2}"), policy.NeedsPerson, []string{"docker web -> digest digest in values.yaml"}},
		{"digest added", edited("values.yaml", "image: web:1.0.0", "image: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"tag only under another key", edited("values.yaml", "server: web:1.0.0", "server: web:1.0.1"), policy.NeedsPerson, nil},
		{"tag only in a list", edited("values.yaml", "- web:1.0.0", "- web:1.0.1"), policy.NeedsPerson, nil},
		{"image in an argument", edited("values.yaml", "- --image="+image("web", "1.0.0"), "- --image="+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"digest only under another key", edited("values.yaml", "server: web@{web:1}", "server: web@{web:2}"), policy.NeedsPerson, nil},
		{"unchanged images around the changed one", edited("values.yaml", "- "+image("api", "1.0.0")+"\n- "+image("web", "1.0.0")+"\n- image: "+image("api", "1.0.0"), "- "+image("api", "1.0.0")+"\n- "+image("web", "1.0.1")+"\n- image: "+image("api", "1.0.0")), policy.Merge, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"image beside a chart version", edited("values.yaml", "chart: c\nversion: 1.0.0\nimage: "+image("web", "1.0.0"), "chart: c\nversion: 1.0.1\nimage: "+image("web", "1.0.1")), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml", "helm c 1.0.0->1.0.1 patch in values.yaml"}},
		{"text becomes an image", edited("values.yaml", "a: b", "a: "+image("b", "1.0.0")), policy.NeedsPerson, nil},
		{"address", edited("values.yaml", "server: 10.0.0.1", "server: 10.0.0.2"), policy.NeedsPerson, nil},
		{"number", edited("values.yaml", "replicas: 1", "replicas: 2"), policy.NeedsPerson, nil},
		{"tag that YAML reads as a number", edited("values.yaml", "repository: web\ntag: 1.1\ndigest: {web:1.1}", "repository: web\ntag: 1.2\ndigest: {web:1.2}"), policy.NeedsPerson, nil},

		{"only the tag of a pinned image", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1\ndigest: {web:1.0.0}"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"tag without a digest", edited("values.yaml", "repository: web\ntag: 1.0.0", "repository: web\ntag: 1.0.1"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch in values.yaml"}},
		{"digest without a tag", edited("values.yaml", "repository: web\ndigest: {web:1.0.0}", "repository: web\ndigest: {web:1.0.1}"), policy.NeedsPerson, []string{"docker web -> digest digest in values.yaml"}},
		{"tag and digest of different places", edited("values.yaml", "a: {repository: web, tag: 1.0.0}\nb: {repository: web, digest: '{web:1.0.0}'}", "a: {repository: web, tag: 1.0.1}\nb: {repository: web, digest: '{web:1.0.1}'}"), policy.NeedsPerson, []string{"docker web -> digest digest in values.yaml", "docker web 1.0.0->1.0.1 patch in values.yaml"}},
		{"repository changed too", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: evil\ntag: 1.0.1\ndigest: {evil:1.0.1}"), policy.NeedsPerson, nil},
		{"tag without a repository", edited("values.yaml", "tag: 1.0.0", "tag: 1.0.1"), policy.NeedsPerson, nil},
		{"tag that is no tag", edited("values.yaml", "repository: web\ntag: 1.0.0", "repository: web\ntag: '1.0.1 evil'"), policy.NeedsPerson, nil},
		{"digest that is no digest", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1\ndigest: latest"), policy.NeedsPerson, nil},
		{"repository with a tag of its own", edited("values.yaml", "repository: web:2\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: web:2\ntag: 1.0.1\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"image beside its tag", edited("values.yaml", "image: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "image: web\ntag: 1.0.1\ndigest: {web:1.0.1}"), policy.Merge, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"new name of a kustomize image counts", edited("values.yaml", "- name: web\n  newName: web2\n  newTag: 1.0.0\n  digest: {web2:1.0.0}", "- name: web\n  newName: web2\n  newTag: 1.0.1\n  digest: {web:1.0.1}"), policy.NeedsPerson, []string{"docker web2 1.0.0->1.0.1 patch digest in values.yaml"}},

		{"digest added to the tag", edited("values.yaml", "repository: web\ntag: 1.0.0", "repository: web\ntag: 1.0.1@{web:1.0.1}"), policy.NeedsPerson, nil},
		{"digest moves from its key into the tag", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: '{web:1.0.0}'", "repository: web\ntag: 1.0.1@{web:1.0.1}\ndigest: ''"), policy.NeedsPerson, nil},
		{"digest in the tag removed", edited("values.yaml", "repository: web\ntag: 1.0.0@{web:1.0.0}", "repository: web\ntag: 1.0.1"), policy.NeedsPerson, nil},
		{"digest in the tag of another image", edited("values.yaml", "repository: web\ntag: 1.0.0@{web:1.0.0}", "repository: web\ntag: 1.0.1@{evil:1.0.1}"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"only a digest in the tag", edited("values.yaml", "repository: web\ntag: '@{web:1}'", "repository: web\ntag: '@{web:2}'"), policy.NeedsPerson, []string{"docker web -> digest digest in values.yaml"}},
		{"short digest in the tag", edited("values.yaml", "repository: web\ntag: 1.0.0@{web:1.0.0}", "repository: web\ntag: 1.0.1@sha256:abc"), policy.NeedsPerson, nil},
		{"tag and digest that disagree", edited("values.yaml", "repository: web\ntag: 1.0.0@{web:1.0.0}\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1@{web:1.0.1}\ndigest: {web:1.0.0}"), policy.NeedsPerson, nil},
		{"tag and digest that disagreed", edited("values.yaml", "repository: web\ntag: 1.0.0@{web:1.0.0}\ndigest: {web:9}", "repository: web\ntag: 1.0.1@{web:1.0.1}\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"whole image beside a tag", edited("values.yaml", "image: "+image("web", "1.0.0")+"\ntag: 1.0.0", "image: "+image("web", "1.0.1")+"\ntag: 1.0.0"), policy.NeedsPerson, nil},
		{"whole image beside a registry", edited("values.yaml", "registry: other.example\nimage: "+image("web", "1.0.0"), "registry: other.example\nimage: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"whole image beside a registry in parts", edited("values.yaml", "registry: {host: other.example}\nimage: "+image("web", "1.0.0"), "registry: {host: other.example}\nimage: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"digest beside a tag that YAML reads as a number", change.File{Path: "values.yaml", Status: "modified", Regular: true, Before: []byte("repository: web\ntag: 1.10\ndigest: sha256:" + strings.Repeat("a", 64)), After: []byte(fill("repository: web\ntag: 1.10\ndigest: {web:1.10}"))}, policy.NeedsPerson, nil},
		{"digest loses its algorithm", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1\ndigest: {bare|web:1.0.1}"), policy.NeedsPerson, nil},
		{"digest gets its algorithm", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {bare|web:1.0.0}", "repository: web\ntag: 1.0.1\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"digest appears in the tag beside its key", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.1}", "repository: web\ntag: 1.0.1@{web:1.0.1}\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"digest key is filled", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: ''", "repository: web\ntag: 1.0.1\ndigest: '{web:1.0.1}'"), policy.NeedsPerson, nil},
		{"tag is filled", edited("values.yaml", "repository: web\ntag: ''\ndigest: {web:1.0.0}", "repository: web\ntag: '1.0.1'\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"version disappears from the tag", edited("values.yaml", "repository: web\ntag: '1.0.0@{web:1.0.0}'", "repository: web\ntag: '@{web:1.0.1}'"), policy.NeedsPerson, nil},
		{"tag that ends in @", edited("values.yaml", "repository: web\ntag: 1.0.0\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1@\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"tag that always ended in @", edited("values.yaml", "repository: web\ntag: 1.0.0@\ndigest: {web:1.0.0}", "repository: web\ntag: 1.0.1@\ndigest: {web:1.0.1}"), policy.NeedsPerson, nil},
		{"kustomize with a digest without its algorithm", edited("values.yaml", "name: web\nnewTag: 1.0.0\ndigest: {bare|web:1.0.0}", "name: web\nnewTag: 1.0.1\ndigest: {bare|web:1.0.1}"), policy.NeedsPerson, nil},
		{"digest added in a Dockerfile", edited("Dockerfile", "FROM web:1.0.0", "FROM "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"tag added to a whole image", edited("values.yaml", "image: web@{web:1.0.0}", "image: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"chart version that YAML reads as a number", edited("values.yaml", "repoURL: https://charts.example\nchart: c\ntargetRevision: 1.1", "repoURL: https://charts.example\nchart: c\ntargetRevision: 1.2"), policy.NeedsPerson, nil},
		{"whole image beside another repository", edited("values.yaml", "repository: acme/other\nimage: "+image("web", "1.0.0"), "repository: acme/other\nimage: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"whole repository beside another image", edited("values.yaml", "image: acme/other\nrepository: "+image("web", "1.0.0"), "image: acme/other\nrepository: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"two whole images", edited("values.yaml", "image: "+image("api", "1.0.0")+"\nrepository: "+image("web", "1.0.0"), "image: "+image("api", "1.0.0")+"\nrepository: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"the same whole image twice", edited("values.yaml", "image: "+image("web", "1.0.0")+"\nrepository: "+image("web", "1.0.0"), "image: "+image("web", "1.0.1")+"\nrepository: "+image("web", "1.0.1")), policy.Merge, []string{"docker web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"whole image beside a digest of its own", edited("values.yaml", "digest: {web:9}\nimage: "+image("web", "1.0.0"), "digest: {web:9}\nimage: "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"whole image beside its label", edited("values.yaml", "name: web\nimage: "+image("acme/web", "1.0.0"), "name: web\nimage: "+image("acme/web", "1.0.1")), policy.Merge, []string{"docker acme/web 1.0.0->1.0.1 patch digest in values.yaml"}},
		{"registry changed too", edited("values.yaml", "registry: a.example\nrepository: web\ntag: 1.0.0@{a.example/web:1.0.0}", "registry: b.example\nrepository: web\ntag: 1.0.1@{b.example/web:1.0.1}"), policy.NeedsPerson, nil},
		{"tag and digest in another mapping", edited("values.yaml", "repository: web\nimage:\n  tag: 1.0.0@{web:1.0.0}", "repository: web\nimage:\n  tag: 1.0.1@{web:1.0.1}"), policy.NeedsPerson, nil},

		{"chart application", bumped("app.yaml", application).file(), policy.NeedsPerson, []string{"helm ingress 1.2.3->1.2.4 patch from https://charts.example/stable in app.yaml"}},
		{"chart dependency", bumped("Chart.yaml", chartFile).file(), policy.NeedsPerson, []string{"helm database 1.2.3->1.2.4 patch from https://charts.example/db in Chart.yaml"}},
		{"chart release", bumped("release.yaml", helmRelease).file(), policy.NeedsPerson, []string{"helm ingress 1.2.3->1.2.4 patch in release.yaml"}},
		{"the chart's own version", edited("Chart.yaml", chartFile, replace(chartFile, "0.1.0", "0.1.1")), policy.NeedsPerson, nil},
		{"chart and something else", edited("app.yaml", application, replace(application, "1.2.3", "1.2.4", "ingress", "egress")), policy.NeedsPerson, nil},
		{"chart renamed", edited("app.yaml", application, replace(application, "ingress", "egress")), policy.NeedsPerson, nil},
		{"text tag replaces a number", edited("values.yaml", "repository: web\ntag: 1.1\ndigest: {web:1.1}", "repository: web\ntag: 1.1.1\ndigest: {web:1.1.1}"), policy.NeedsPerson, nil},
		{"git revision", edited("app.yaml", "repoURL: https://git.example/a\ntargetRevision: v1.0.0", "repoURL: https://git.example/a\ntargetRevision: v1.0.1"), policy.NeedsPerson, nil},

		{"lower-case FROM", edited("Dockerfile", "from "+image("web", "1.0.0"), "from "+image("web", "1.0.1")), policy.NeedsPerson, nil},
		{"FROM without a digest", edited("Dockerfile.dev", "FROM web:1.0.0", "FROM web:1.0.1"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch in Dockerfile.dev"}},
		{"FROM another image", edited("Dockerfile", "FROM "+image("web", "1.0.0"), "FROM "+image("evil", "1.0.1")), policy.NeedsPerson, nil},
		{"FROM with another platform", edited("Dockerfile", "FROM --platform=a "+image("web", "1.0.0"), "FROM --platform=b "+image("web", "1.0.1")), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in Dockerfile"}},
		{"FROM with a variable", edited("Dockerfile", "FROM web:$A", "FROM web:$B"), policy.NeedsPerson, nil},
		{"unchanged FROM beside a changed one", edited("Dockerfile", "FROM "+image("api", "1.0.0")+"\nFROM "+image("web", "1.0.0"), "FROM "+image("api", "1.0.0")+"\nFROM "+image("web", "1.0.1")), policy.Merge, []string{"docker web 1.0.0->1.0.1 patch digest in Dockerfile"}},
		{"COPY from an image", edited("web.Dockerfile", "COPY --from="+image("web", "1.0.0")+" /a /a", "COPY --from="+image("web", "1.0.1")+" /a /a"), policy.NeedsPerson, nil},
		{"ARG", edited("Containerfile", "ARG VERSION=1.0.0", "ARG VERSION=1.0.1"), policy.NeedsPerson, nil},
		{"Dockerfile with a new line", edited("Dockerfile", "FROM "+image("web", "1.0.0"), "FROM "+image("web", "1.0.1")+"\nRUN evil"), policy.NeedsPerson, []string{"docker web 1.0.0->1.0.1 patch digest in Dockerfile"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			decision, result := judge(t, []change.File{test.file})
			var updates []string
			for _, update := range result.Updates {
				updates = append(updates, summarize(update))
			}
			if decision.CodeOutcome != test.outcome || !slices.Equal(updates, test.updates) {
				t.Errorf("outcome = %s, want %s with %q\n%s", decision.CodeOutcome, test.outcome, test.updates, explain(result))
			}
		})
	}
}

func TestIsDockerfile(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"Dockerfile": true, "images/app/Dockerfile": true, "Dockerfile.release": true, "Dockerfile.release.amd64": true, "app.Dockerfile": true, "web/app.Dockerfile": true,
		"Containerfile": true, "images/app/Containerfile": true, "Containerfile.release": true,
		"Dockerfile.yaml": false, "Dockerfile.yml": false, "Containerfile.yaml": false, "build/Containerfile.yml": false,
		"Dockerfile/README.md": false, "Dockerfile.d/notes": false, "Dockerfile.": false, ".Dockerfile": false, "Dockerfiles": false, "MyDockerfile": false,
		"dockerfile": false, "dockerfile.md": false, "app.Containerfile": false, "compose.yaml": false, "": false,
	} {
		if got := change.IsDockerfile(name); got != want {
			t.Errorf("IsDockerfile(%q) = %v", name, got)
		}
	}
}

func TestYAMLThatCouldMeanMoreThanItSays(t *testing.T) {
	t.Parallel()

	pin, next := "image: "+image("web", "1.0.0")+"\n", "image: "+image("web", "1.0.1")+"\n"
	for name, rest := range map[string]string{
		"repeated key": "x: {a: 1, a: 2}\n", "list as a key": "? [a]\n: 1\n", "invalid": "x: [\n",
		"anchor on a key": "&k x: 1\n", "alias as a key": "x: &k y\n*k : 1\n", "unknown anchor": "x: *a\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{edited("values.yaml", pin+rest, next+rest)}); decision.CodeOutcome != policy.NeedsPerson || len(result.Updates) != 0 {
				t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
			}
		})
	}
	for name, texts := range map[string][2]string{
		"block text":           {"a: |\n  image: " + image("web", "1.0.0") + "\n", "a: |\n  image: " + image("web", "1.0.1") + "\n"},
		"escaped character":    {"image: \"\\u0077eb:1.0.0@{web:1.0.0}\"\n", "image: \"\\u0077eb:1.0.1@{web:1.0.1}\"\n"},
		"document removed":     {pin + "---\na: 1\n", next},
		"document added":       {pin, next + "---\na: 1\n"},
		"quotes added":         {pin, "image: '" + image("web", "1.0.1") + "'\n"},
		"type named":           {pin, "image: !!str " + image("web", "1.0.1") + "\n"},
		"list instead of text": {"a: b\n" + pin, "a: [b]\n" + next},
		"key renamed":          {"a: b\n" + pin, "c: b\n" + next},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{edited("values.yaml", texts[0], texts[1])}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) == 0 {
				t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
			}
		})
	}
}

func TestLineBreaksOnlyYAMLKnows(t *testing.T) {
	t.Parallel()

	for name, around := range map[string][2]string{
		"past the last line":     {"a: 1\r", "\r"},
		"past the end of a line": {"a: 1\r", "\nb: 2\n"},
		"inside another line":    {"a: 1\r", "\nccccccccccccccccccccccccccc: 2\n"},
	} {
		before, after := around[0]+"image: "+image("web", "1.0.0")+around[1], around[0]+"image: "+image("web", "1.0.1")+around[1]
		if decision, result := judge(t, []change.File{edited("values.yaml", before, after)}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) == 0 {
			t.Errorf("%s: outcome = %s\n%s", name, decision.CodeOutcome, explain(result))
		}
	}
}

func TestExplanations(t *testing.T) {
	t.Parallel()

	const notRead = "the file is not YAML that peephole reads: it must be valid, and every key must be written out and stand once in its mapping"
	for name, test := range map[string]struct {
		before, after string
		want          []string
	}{
		"old text not read": {"&x a: 1", "a: 1", []string{notRead, "a: 1"}},
		"new text not read": {"a: 1", "&x a: 1", []string{notRead, "&x a: 1"}},
		"changed lines":     {"a: 1\nb: 2\nc: 3", "a: 1\nb: 3\nc: 4", []string{"b: 3", "c: 4"}},
		"new line":          {"a: 1", "a: 1\nb: 2", []string{"lines were added or removed"}},
	} {
		var got []string
		for _, line := range change.Analyze([]change.File{edited("values.yaml", test.before, test.after)}).Unexpected {
			got = append(got, line.Text)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

func TestOtherFilesNeedAPerson(t *testing.T) {
	t.Parallel()

	genuine := bumped("deploy/web.yaml", workload).file()
	for _, path := range []string{"go.mod", "web/package-lock.json", "uv.lock", "Chart.lock", "install.sh", "README.md", "Makefile", "deploy/web.yaml.tmpl", "deploy/values.json", "dockerfile"} {
		other := edited(path, "a 1.0.0", "a 1.0.1")
		if change.NeedsContent(other) {
			t.Errorf("%s would be read", path)
		}
		if decision, result := judge(t, []change.File{genuine, other}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) != 1 {
			t.Errorf("%s: outcome = %s\n%s", path, decision.CodeOutcome, explain(result))
		}
	}
	for _, status := range []string{"added", "removed", "renamed", "copied", "changed"} {
		other := edited("deploy/other.yaml", "image: "+image("web", "1.0.0"), "image: "+image("web", "1.0.1"))
		other.Status = status
		if decision, result := judge(t, []change.File{genuine, other}); decision.CodeOutcome != policy.NeedsPerson {
			t.Errorf("%s: outcome = %s\n%s", status, decision.CodeOutcome, explain(result))
		}
	}
}

func TestLinksAndModesAreSeen(t *testing.T) {
	t.Parallel()

	link := bumped("deploy/web.yaml", workload).file()
	link.Regular = false
	if decision, result := judge(t, []change.File{link}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) != 1 || len(result.Updates) != 0 {
		t.Errorf("link: outcome = %s\n%s", decision.CodeOutcome, explain(result))
	}
	same := edited("values-b.yaml", "a: 1", "a: 1")
	if decision, result := judge(t, []change.File{bumped("values.yaml", workload).file(), same}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) != 1 {
		t.Errorf("outcome = %s\n%s", decision.CodeOutcome, explain(result))
	}
}

func TestMissingContentIsIncomplete(t *testing.T) {
	t.Parallel()

	for name, drop := range map[string]func(*change.File){"old": func(f *change.File) { f.Before = nil }, "new": func(f *change.File) { f.After = nil }} {
		file := bumped("deploy/web.yaml", workload).file()
		drop(&file)
		if result := change.Analyze([]change.File{file}); len(result.Incomplete) != 1 || len(result.Updates) != 0 {
			t.Errorf("%s content missing: %s", name, explain(result))
		}
	}
}

func TestFilesAreJudgedOnTheirOwn(t *testing.T) {
	t.Parallel()

	file := func(path, before, after string) change.File {
		return edited(path, "image: "+image("web", before), "image: "+image("web", after))
	}
	for name, test := range map[string]struct {
		files   []change.File
		updates []string
	}{
		"several old versions": {[]change.File{file("values.yaml", "3.0.0", "3.1.0"), file("values-b.yaml", "2.0.0", "3.1.0")}, []string{"docker web 2.0.0->3.1.0 major digest in values-b.yaml", "docker web 3.0.0->3.1.0 minor digest in values.yaml"}},
		"versions swapped":     {[]change.File{file("values.yaml", "1.3.0", "1.2.0"), file("values-b.yaml", "1.2.0", "1.3.0")}, []string{"docker web 1.3.0->1.2.0 unknown digest in values.yaml", "docker web 1.2.0->1.3.0 minor digest in values-b.yaml"}},
	} {
		decision, result := judge(t, test.files)
		var updates []string
		for _, update := range result.Updates {
			updates = append(updates, summarize(update))
		}
		if decision.CodeOutcome != policy.NeedsPerson || !slices.Equal(updates, test.updates) {
			t.Errorf("%s: outcome = %s\n%s", name, decision.CodeOutcome, explain(result))
		}
	}
	if _, result := judge(t, []change.File{file("values.yaml", "1.0.0", "1.0.1"), file("values-b.yaml", "1.0.0", "1.0.1"), file("values-b.yaml", "1.0.0", "1.0.1")}); len(result.Updates) != 1 || len(result.Updates[0].Files) != 2 {
		t.Errorf("one move in two files:\n%s", explain(result))
	}
}

// TestSecurityUpdateWaitsLikeEverythingElse covers an update whose title and
// advisory name one image, while another one moves as well. Each young image
// is named as a reason to wait, also the one that fixes something.
func TestSecurityUpdateWaitsLikeEverythingElse(t *testing.T) {
	t.Parallel()

	files := []change.File{
		edited("values.yaml", "image: "+image("acme-forms", "1.2.3"), "image: "+image("acme-forms", "1.2.4")),
		edited("values-b.yaml", "image: "+image("acme-core", "2.0.0"), "image: "+image("acme-core", "2.0.1")),
	}
	const day = 24 * time.Hour
	for name, test := range map[string]struct {
		forms, core time.Duration
		want        string
	}{
		"only the other one is young": {8 * day, day, "acme-core 2.0.1 until 2026-05-26T00:00:00Z"},
		"both are young":              {day, day, "acme-core 2.0.1 until 2026-05-26T00:00:00Z; acme-forms 1.2.4 until 2026-05-26T00:00:00Z"},
		"both have soaked":            {8 * day, 8 * day, ""},
	} {
		decision, _ := judgeWith(t, files, func(snapshot *facts.Snapshot) {
			snapshot.Advisories.Updates[1].Fixed = []facts.Advisory{{ID: "TEST-0001", Severity: facts.Critical, Package: "acme-forms"}}
			for index, age := range []time.Duration{test.core, test.forms} {
				snapshot.Updates[index].Release.FirstSeenAt = judgedAt.Add(-age)
			}
		})
		var soaking []string
		for _, reason := range decision.Reasons {
			if reason.Code == policy.Soaking {
				soaking = append(soaking, reason.Detail)
			}
		}
		if strings.Join(soaking, "; ") != test.want || (decision.CodeOutcome == policy.Merge) != (test.want == "") {
			t.Errorf("%s: outcome = %s, soaking = %q, want %q", name, decision.CodeOutcome, soaking, test.want)
		}
	}
}

func TestSecretsAreRecognisedByContent(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"  password: ENC[AES256_GCM,data:abc]", "$ANSIBLE_VAULT;1.1;AES256", "sops:", "kind: Secret", "kind: SealedSecret", "-----BEGIN AGE ENCRYPTED FILE-----"} {
		for part, file := range map[string]change.File{"old": {Before: []byte("a: 1\n" + text)}, "new": {After: []byte("a: 1\n" + text)}, "diff": {Patch: "@@ @@\n a: 1\n+" + text}} {
			if got := change.Analyze([]change.File{file}).SecretFiles; len(got) != 1 {
				t.Errorf("%q was not recognised in the %s", text, part)
			}
		}
	}
	if got := change.Analyze([]change.File{{Patch: " kind: SecretStore"}}).SecretFiles; len(got) != 0 {
		t.Errorf("a SecretStore is not a secret: %v", got)
	}
}

func TestVersionsAgree(t *testing.T) {
	t.Parallel()

	updates := []facts.Update{{NewVersion: "v1.2.4"}, {NewVersion: "21.0.13-LTS"}, {NewDigest: "sha256:" + strings.Repeat("b", 64)}}
	for title, want := range map[string]bool{
		"Update web to v1.2.4":               true,
		"Update web to 1.2.4":                true,
		"Update web to v1":                   true,
		"Update web to v1.2":                 true,
		"Update web (1.2.3 → 1.2.4)":         true,
		"Update java (21.0.1 → 21.0.13-lts)": true,
		"Update all dependencies":            true,
		"Update image digest to bbbbbbb":     true,
		"Update web to v1.2.5":               false,
		"Update web to v2":                   false,
		"Update web to v1.2.4.1":             false,
		"Update java to 21.0.1":              false,
		"Update image digest to ccccccc":     false,
	} {
		if got := change.VersionsAgree(title, updates); got != want {
			t.Errorf("%q: got %t, want %t", title, got, want)
		}
	}
}
