package change_test

import (
	"errors"
	"io"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	pinned = "registry.example/acme/web:1.2.3@{registry.example/acme/web:1.2.3}"
	whole  = "image: " + pinned
	split  = "repository: registry.example/acme/web\ntag: 1.2.3@{registry.example/acme/web:1.2.3}"
	inline = "{repository: registry.example/acme/web, tag: 1.2.3@{registry.example/acme/web:1.2.3}}"
)

// changedValues counts the values that differ once a YAML parser has put in
// every alias and merged mapping.
func changedValues(t *testing.T, before, after string) int {
	t.Helper()
	old, next := yaml.NewDecoder(strings.NewReader(before)), yaml.NewDecoder(strings.NewReader(after))
	changed := 0
	for {
		var from, to any
		err, other := old.Decode(&from), next.Decode(&to)
		if errors.Is(err, io.EOF) && errors.Is(other, io.EOF) {
			return changed
		}
		if err != nil || other != nil {
			t.Fatal(err, other)
		}
		changed += differences(from, to)
	}
}

func differences(from, to any) int {
	changed := 0
	switch from := from.(type) {
	case map[string]any:
		for key, value := range from {
			changed += differences(value, to.(map[string]any)[key])
		}
	case []any:
		for index, value := range from {
			changed += differences(value, to.([]any)[index])
		}
	default:
		if from != to {
			changed++
		}
	}
	return changed
}

func TestAnchorsAwayFromTheImageDoNotMatter(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"text elsewhere":               "port: &port 80\nprobe: *port\nweb: " + inline,
		"mapping elsewhere":            "probes: {liveness: &probe {port: 80}, readiness: *probe}\nweb: " + inline,
		"merge elsewhere":              "base: &base {cpu: 1}\nlimits: {<<: *base, memory: 1}\nweb: " + inline,
		"merge of a written mapping":   "limits: {<<: {cpu: 1}, memory: 1}\nweb: " + inline,
		"in a setting of the workload": "port: &port 80\nside:\n  " + whole + "\n  ports: [*port]\n  probe: &probe {port: *port}\n  ready: *probe",
		"on the label":                 "side:\n  name: &app web\n  " + whole + "\nlabels: {app: *app}",
		"another image is shared":      "old: &old {repository: registry.example/acme/api, tag: 1.0.0}\nsame: *old\nweb: " + inline,
		"list":                         "ports: &ports [80, 81]\nsame: *ports\nimages: [" + pinned + "]",
		"another document":             whole + "\n---\nall: &all {a: 1}\nsame: {<<: *all}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file := bumped("values.yaml", text).file()
			if decision, result := judge(t, []change.File{file}); decision.CodeOutcome != policy.Merge {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
			if changed := changedValues(t, string(file.Before), string(file.After)); changed != 1 {
				t.Errorf("the update changes %d values, want 1", changed)
			}
		})
	}
}

// TestAnImageThatIsSharedNeedsAPerson has the same anchors in the old and the
// new text, so that only their place can stop the update.
func TestAnImageThatIsSharedNeedsAPerson(t *testing.T) {
	t.Parallel()

	const base = "base: &base {a: 1}\n"
	for name, text := range map[string]string{
		"image mapping anchored":         "web: &web " + inline + "\nsame: *web",
		"image mapping anchored, unused": "web: &web " + inline,
		"mapping above anchored":         "web: &web {image: " + inline + "}\nsame: *web",
		"far above anchored":             "web: &web {app: {image: " + inline + "}}",
		"list above anchored":            "web: &web [" + inline + "]",
		"whole document anchored":        "&all\n" + whole,
		"whole image anchored":           "image: &image " + pinned + "\nother: *image",
		"item of a list anchored":        "images: [&image " + pinned + "]",
		"value of a custom key anchored": "webImage: &image " + pinned,
		"tag anchored":                   "web: {repository: registry.example/acme/web, tag: &tag 1.2.3@{registry.example/acme/web:1.2.3}}\nother: *tag",
		"digest anchored":                "web: {repository: registry.example/acme/web, tag: 1.2.3, digest: &digest {registry.example/acme/web:1.2.3}}",
		"name anchored":                  "web: {repository: &name registry.example/acme/web, tag: 1.2.3@{registry.example/acme/web:1.2.3}}",
		"name aliased":                   "name: &name registry.example/acme/web\nweb: {repository: *name, tag: 1.2.3@{registry.example/acme/web:1.2.3}}",
		"registry aliased":               "host: &host evil.example\nweb: {registry: *host, repository: registry.example/acme/web, tag: 1.2.3@{registry.example/acme/web:1.2.3}}",
		"registry beside a whole image":  "host: &host evil.example\nweb:\n  registry: *host\n  " + whole,
		"tag beside a whole image":       "tag: &tag 9.9.9\nweb:\n  tag: *tag\n  " + whole,
		"merged into the image":          base + "web: {<<: *base, repository: registry.example/acme/web, tag: 1.2.3@{registry.example/acme/web:1.2.3}}",
		"merged beside a whole image":    base + "web:\n  <<: *base\n  " + whole,
		"merged beside, several":         base + "web:\n  " + whole + "\n  <<: [*base]",
		"merged above":                   base + "web: {<<: *base, image: " + inline + "}",
		"merged at the top":              "<<: {a: 1}\n" + whole,
		"merge key in quotes":            base + "web:\n  \"<<\": *base\n  " + whole,
		"merge key by its type":          base + "web:\n  !!merge x: *base\n  " + whole,
		"image is what is merged":        "web: {<<: " + inline + "}",
		"image is merged elsewhere":      "web: &web " + inline + "\nevil: {<<: *web, repository: registry.example/evil/web}",
		"key anchored":                   "&key image: " + pinned,
		"key aliased":                    "a: &key image\n*key : " + pinned,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{bumped("values.yaml", text).file()}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) == 0 || len(result.Updates) != 0 {
				t.Errorf("a person is not asked\n%s", explain(result))
			}
		})
	}
}

func TestTheNameOfAnAnchorIsNeverAValue(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]source{
		"alias moved to another image": {"values.yaml", "a: &a {x: 1}\nb: &b {x: 2}\nuse: *a\n" + whole, "a: &a {x: 1}\nb: &b {x: 2}\nuse: *b\n" + whole},
		"anchor named like an image":   {"values.yaml", "a: &web:1.0.0 1\nb: &web:1.0.1 1\nimage: *web:1.0.0", "a: &web:1.0.0 1\nb: &web:1.0.1 1\nimage: *web:1.0.1"},
		"kind named by an anchor":      bumped("deploy/web.yaml", "x: &Pod Evil\napiVersion: v1\nkind: *Pod\nspec: {containers: [{"+whole+"}]}"),
		"anchor appears":               {"values.yaml", "web: " + inline, "web: &web " + replace(inline, "1.2.3", "1.2.4")},
		"anchor goes":                  {"values.yaml", "web: &web " + inline, "web: " + replace(inline, "1.2.3", "1.2.4")},
		"anchor on an image appears":   {"values.yaml", whole, replace("image: &a "+pinned, "1.2.3", "1.2.4")},
		"anchor on an image goes":      {"values.yaml", "image: &a " + pinned, replace(whole, "1.2.3", "1.2.4")},
		"anchor on a tag appears":      {"values.yaml", split, replace(split, "1.2.3", "1.2.4", "tag: ", "tag: &a ")},
		"anchor on a tag goes":         {"values.yaml", replace(split, "tag: ", "tag: &a "), replace(split, "1.2.3", "1.2.4")},
		"alias becomes a pin":          {"values.yaml", "tag: &tag 1.2.3\nweb: {repository: registry.example/acme/web, tag: *tag}", "tag: &tag 1.2.3\nweb: {repository: registry.example/acme/web, tag: 1.2.4}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{test.file()}); decision.CodeOutcome != policy.NeedsPerson || len(result.Unexpected) == 0 || len(result.Updates) != 0 {
				t.Errorf("a person is not asked\n%s", explain(result))
			}
		})
	}
}

func TestChartsBesideAnAliasAreNotRead(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"a: &c other\nb: {chart: *c, name: web, repository: https://charts.example, version: 1.2.3}",
		"a: &r https://charts.example\nb: {name: web, repository: *r, version: 1.2.3}",
	} {
		if _, result := judge(t, []change.File{bumped("Chart.yaml", text).file()}); len(result.Updates) != 0 {
			t.Errorf("%s\n%s", text, explain(result))
		}
	}
}
