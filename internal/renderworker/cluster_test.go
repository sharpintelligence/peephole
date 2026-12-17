package renderworker_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/render"
)

type hiding struct {
	open  string
	close string
	more  files
}

func gatedChart(version string, changes files) files {
	chart := files{
		"c/Chart.yaml":         "apiVersion: v2\nname: c\nversion: " + version + "\nappVersion: 1.0.0\n",
		"c/values.yaml":        "web: {tag: 1.0.0}\ndb: {}\n",
		"c/templates/web.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: web, labels: {helm.sh/chart: 'c-{{ .Chart.Version }}'}}\n",
	}
	maps.Copy(chart, changes)
	return chart
}

// TestNothingIsHiddenBehindTheCluster hides a new major version of a database
// behind every kind of question to the cluster, and changes it in every way
// an update can. None of the combinations may look like an update without an
// effect. Every gate is combined with two changes and every change with three
// gates. The same questions in a template that the update does not touch
// must not matter.
func TestNothingIsHiddenBehindTheCluster(t *testing.T) {
	t.Parallel()

	const helpers = "c/templates/_helpers.tpl"
	gates := map[string]hiding{
		"API version":               {`{{ if .Capabilities.APIVersions.Has "db.example/v1" }}`, "{{ end }}", nil},
		"missing API version":       {`{{ if and (.Capabilities.APIVersions.Has "db.example/v1") (not (.Capabilities.APIVersions.Has "db.example/v2")) }}`, "{{ end }}", nil},
		"computed API version":      {`{{ if .Capabilities.APIVersions.Has (printf "%s/v1" "db.example") }}`, "{{ end }}", nil},
		"list of API versions":      {`{{ if has "db.example/v1" .Capabilities.APIVersions }}`, "{{ end }}", nil},
		"version of the cluster":    {`{{ if semverCompare "<1.20-0" .Capabilities.KubeVersion.Version }}`, "{{ end }}", nil},
		"resource in the cluster":   {`{{ if lookup "v1" "Secret" "shop" "db" }}`, "{{ end }}", nil},
		"all capabilities":          {`{{ with .Capabilities }}{{ if .APIVersions.Has "db.example/v1" }}`, "{{ end }}{{ end }}", nil},
		"capabilities by name":      {`{{ if (get . "Capabilities").APIVersions.Has "db.example/v1" }}`, "{{ end }}", nil},
		"question in a definition":  {`{{ if include "c.hasDatabase" . }}`, "{{ end }}", files{helpers: `{{ define "c.hasDatabase" }}{{ if lookup "v1" "Secret" "shop" "db" }}yes{{ end }}{{ end }}`}},
		"definition by a variable":  {`{{ $name := "c.hasDatabase" }}{{ if include $name . }}`, "{{ end }}", files{helpers: `{{ define "c.hasDatabase" }}{{ if semverCompare "<1.20-0" .Capabilities.KubeVersion.Version }}yes{{ end }}{{ end }}`}},
		"definition in another one": {`{{ if include "c.outer" . }}`, "{{ end }}", files{helpers: `{{ define "c.outer" }}{{ include "c.inner" . }}{{ end }}{{ define "c.inner" }}{{ if lookup "v1" "Secret" "shop" "db" }}yes{{ end }}{{ end }}`}},
	}
	database := func(gate hiding, image string) string {
		return gate.open + "\napiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db}\nspec: {template: {spec: {containers: [{name: db, image: 'db:" + image + "'}]}}}\n" + gate.close + "\n"
	}
	changes := map[string]func(gate hiding, version string) files{
		"text of the template": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, version)}
		},
		"own value": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, "{{ .Values.db.tag }}"), "c/values.yaml": "web: {tag: 1.0.0}\ndb: {tag: " + version + "}\n"}
		},
		"value of a parent": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, "{{ with .Values.db }}{{ .tag }}{{ end }}"), "c/values.yaml": "web: {tag: 1.0.0}\ndb: {tag: " + version + "}\n"}
		},
		"all values": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, `{{ index .Values "db" "tag" }}`), "c/values.yaml": "web: {tag: 1.0.0}\ndb: {tag: " + version + "}\n"}
		},
		"version of the application": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, "{{ .Chart.AppVersion }}"), "c/Chart.yaml": "apiVersion: v2\nname: c\nversion: " + version + "\nappVersion: " + version + "\n"}
		},
		"definition": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, `{{ include "c.image" . }}`), "c/templates/_image.tpl": `{{ define "c.image" }}` + version + `{{ end }}`}
		},
		"file": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, `{{ .Files.Get "version" }}`), "c/version": version}
		},
		"chart inside": func(gate hiding, version string) files {
			inside := files{"c/charts/db/Chart.yaml": "apiVersion: v2\nname: db\nversion: 1.0.0\n", "c/charts/db/templates/db.yaml": database(gate, "{{ .Values.tag }}"), "c/values.yaml": "web: {tag: 1.0.0}\ndb: {tag: " + version + "}\n"}
			return inside
		},
		"global value": func(gate hiding, version string) files {
			return files{"c/charts/db/Chart.yaml": "apiVersion: v2\nname: db\nversion: 1.0.0\n", "c/charts/db/templates/db.yaml": database(gate, "{{ .Values.global.tag }}"), "c/values.yaml": "global: {tag: " + version + "}\n"}
		},
		"file with more values": func(gate hiding, version string) files {
			return files{"c/templates/db.yaml": database(gate, "{{ .Values.db.tag }}"), "values.yaml": "db: {tag: " + version + "}\n"}
		},
	}
	unit := render.Unit{Kind: render.Chart, Directory: "c", Release: "c", Namespace: "shop", Values: []string{"values.yaml"}}
	for gateName, gate := range gates {
		for changeName, change := range changes {
			isCombined := slices.Contains([]string{"API version", "resource in the cluster", "definition in another one"}, gateName) || slices.Contains([]string{"text of the template", "own value"}, changeName)
			if !isCombined {
				continue
			}
			t.Run(gateName+"/"+changeName, func(t *testing.T) {
				t.Parallel()

				build := func(chartVersion, version string) files {
					return gatedChart(chartVersion, nil).with(files{"values.yaml": ""}).with(gate.more).with(change(gate, version))
				}
				if response := compare(t, newWorker(t), unit, build("1.0.0", "15.1"), build("1.0.1", "17.1")); len(response.Reasons) == 0 || response.Complete {
					t.Errorf("no reason: %+v", response)
				}
				if gateName != "resource in the cluster" && changeName != "own value" {
					return
				}
				untouched := build("1.0.1", "15.1")
				untouched["c/values.yaml"] = strings.Replace(untouched["c/values.yaml"], "\n", "\nunrelated: {key: value}\n", 1)
				if changeName == "version of the application" || changeName == "all values" {
					return
				}
				if response := compare(t, newWorker(t), unit, build("1.0.0", "15.1"), untouched); len(response.Reasons) > 0 || !response.Complete || response.Visible != 0 {
					t.Errorf("an update without effect: %+v", response)
				}
			})
		}
	}
}

func TestAQuestionThatIsNeverAskedDoesNotMatter(t *testing.T) {
	t.Parallel()

	unit := render.Unit{Kind: render.Chart, Directory: "c", Release: "c", Namespace: "shop"}
	template := func(text string) files {
		return files{"c/templates/api.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: api}\n{{ if .Values.web.reuse }}\nspec: {{ lookup \"v1\" \"Secret\" \"shop\" \"a\" | toJson }}\n{{ end }}\n" + text}
	}
	after := gatedChart("1.0.1", template("{{/* a comment with lookup */}}\n"))
	if response := compare(t, newWorker(t), unit, gatedChart("1.0.0", template("")), after); len(response.Reasons) > 0 || !response.Complete {
		t.Errorf("response = %+v", response)
	}
	reused := files{"c/values.yaml": "web: {reuse: true}\n"}
	if response := compare(t, newWorker(t), unit, gatedChart("1.0.0", template("")).with(reused), after.with(reused)); !strings.Contains(strings.Join(reasons(response), " "), "templates/api.yaml") {
		t.Errorf("response = %+v", response)
	}
	unit.KubeVersion = "1.34"
	asksVersion := func(text string) files {
		return files{"c/templates/api.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: api}\n{{ if semverCompare \">1.20-0\" .Capabilities.KubeVersion.Version }}{{ end }}\n" + text}
	}
	if response := compare(t, newWorker(t), unit, gatedChart("1.0.0", asksVersion("")), gatedChart("1.0.1", asksVersion("# more\n"))); len(response.Reasons) > 0 {
		t.Errorf("with a configured version: %+v", response)
	}
}

func TestHashingAnotherTemplateDoesNotMatter(t *testing.T) {
	t.Parallel()

	unit := render.Unit{Kind: render.Chart, Directory: "c", Release: "c", Namespace: "shop"}
	build := func(version string) files {
		return gatedChart(version, files{
			"c/templates/_helpers.tpl": "{{ define \"c.labels\" }}\nhelm.sh/chart: {{ include \"c.chart\" . }}\nchart: {{ include \"c.chart\" . }}\n{{ end }}{{ define \"c.chart\" }}{{ .Chart.Version }}{{ end }}",
			"c/templates/api.yaml":     "apiVersion: v1\nkind: Service\nmetadata: {name: api, annotations: {checksum/config: '{{ include (print $.Template.BasePath \"/web.yaml\") . | sha256sum }}'}, labels: {{ include \"c.labels\" . | fromYaml | toJson }}}\n{{ if semverCompare \">1.20-0\" .Capabilities.KubeVersion.Version }}{{ end }}\n",
		})
	}
	if response := compare(t, newWorker(t), unit, build("1.0.0"), build("1.0.1")); len(response.Reasons) > 0 || !response.Complete || response.Visible != 0 {
		t.Errorf("response = %+v", response)
	}
}

func TestValuesThatAskTheCluster(t *testing.T) {
	t.Parallel()

	unit := render.Unit{Kind: render.Chart, Directory: "c", Release: "c", Namespace: "shop"}
	asking := files{"c/values.yaml": "web: {extra: ['{{ lookup \"v1\" \"Secret\" \"shop\" \"a\" }}']}\n"}
	response := compare(t, newWorker(t), unit, gatedChart("1.0.0", asking), gatedChart("1.0.1", asking))
	if got := codes(response); len(got) != 1 || got[0] != facts.ClusterDependent {
		t.Errorf("codes = %v", got)
	}
}

func reasons(response render.Response) []string {
	var found []string
	for _, reason := range response.Reasons {
		found = append(found, string(reason.Code)+" "+reason.Detail)
	}
	return found
}
